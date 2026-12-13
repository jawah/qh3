"""
QPACK Stream Cancellation (RFC 9204 2.2.2.2) for reset and abandoned streams.
"""

from __future__ import annotations

import pytest

from qh3._hazmat import DecoderStreamError, QpackDecoder, QpackEncoder, StreamBlocked
from qh3.h3.connection import ErrorCode, FrameType, H3Connection, StreamType
from qh3.h3.events import HeadersReceived
from qh3.h3.events import StopSending as H3StopSending
from qh3.h3.events import StreamReset as H3StreamReset
from qh3.quic.configuration import QuicConfiguration
from qh3.quic.events import StopSendingReceived, StreamReset

from .test_h3 import QUIC_CONFIGURATION_OPTIONS, FakeQuicConnection
from .test_native_connection import (
    CLIENT_ADDR,
    SERVER_ADDR,
    drain_events,
    handshake,
    transfer,
)
from .test_native_connection import make_pair as make_native_pair

CANCELLED = ErrorCode.H3_REQUEST_CANCELLED

REQUEST = [
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"/"),
    (b"x-token", b"t" * 32),
]


class StreamControlQuicConnection(FakeQuicConnection):
    def __init__(self, configuration) -> None:
        super().__init__(configuration)
        self._remote_max_datagram_frame_size = 65536
        self.resets: list[tuple[int, int]] = []
        self.stops: list[tuple[int, int]] = []

    def reset_stream(self, stream_id: int, error_code: int) -> None:
        self.resets.append((stream_id, error_code))

    def stop_stream(self, stream_id: int, error_code: int) -> None:
        self.stops.append((stream_id, error_code))


def process(h3: H3Connection) -> list:
    http_events = []
    event = h3._quic.next_event()
    while event is not None:
        http_events.extend(h3.handle_event(event))
        event = h3._quic.next_event()
    return http_events


def deliver(sender: H3Connection, receiver: H3Connection, hold=()) -> list:
    """Move queued stream data to the receiver, except streams in `hold`."""
    queue = sender._quic.stream_queue
    receiver._quic._events.extend(e for e in queue if e.stream_id not in hold)
    held = [e for e in queue if e.stream_id in hold]
    queue[:] = held
    return process(receiver)


def decoder_bytes_since(h3: H3Connection, mark: int) -> bytes:
    return b"".join(
        event.data
        for event in h3._quic.stream_queue[mark:]
        if event.stream_id == h3._local_decoder_stream_id
    )


def make_pair() -> tuple[H3Connection, H3Connection]:
    client = H3Connection(
        StreamControlQuicConnection(
            QuicConfiguration(is_client=True, **QUIC_CONFIGURATION_OPTIONS)
        )
    )
    server = H3Connection(
        StreamControlQuicConnection(
            QuicConfiguration(is_client=False, **QUIC_CONFIGURATION_OPTIONS)
        )
    )
    # SETTINGS both ways, so each encoder may use the peer's dynamic table.
    deliver(client, server)
    deliver(server, client)
    return client, server


def block_request(client: H3Connection, server: H3Connection) -> list:
    """
    Leave request stream 4 QPACK-blocked on the server and return the
    withheld encoder stream data it is waiting for.
    """
    client.send_headers(0, REQUEST, end_stream=True)
    deliver(client, server)
    # The second time, the encoder references the entries it now inserts.
    client.send_headers(4, REQUEST, end_stream=True)
    encoder_stream = client._local_encoder_stream_id
    assert deliver(client, server, hold=(encoder_stream,)) == []
    assert 4 in server._blocked_stream_map
    held = list(client._quic.stream_queue)
    client._quic.stream_queue.clear()
    return held


def test_peer_reset_of_blocked_request_cancels_it_in_qpack() -> None:
    client, server = make_pair()
    held = block_request(client, server)

    mark = len(server._quic.stream_queue)
    assert server.handle_event(StreamReset(error_code=CANCELLED, stream_id=4)) == [
        H3StreamReset(stream_id=4, error_code=CANCELLED)
    ]
    # Stream Cancellation for stream 4 on the server's decoder stream.
    assert decoder_bytes_since(server, mark) == b"\x44"
    assert 4 not in server._blocked_stream_map
    assert not server._stream[4].blocked
    assert not server._stream[4].buffer

    # The inserts arrive late: nothing is resumed for the reset stream and
    # the decoder no longer holds its header block.
    server._quic._events.extend(held)
    assert process(server) == []
    with pytest.raises(DecoderStreamError):
        server._decoder.resume_header(4)

    # The client's encoder accepts the cancellation.
    deliver(server, client)
    assert client._quic.closed is None


def test_stop_sending_keeps_a_blocked_request() -> None:
    client, server = make_pair()
    held = block_request(client, server)

    assert server.handle_event(
        StopSendingReceived(error_code=CANCELLED, stream_id=4)
    ) == [H3StopSending(stream_id=4, error_code=CANCELLED)]
    assert 4 in server._blocked_stream_map

    # STOP_SENDING only concerns the response: the request is still delivered.
    server._quic._events.extend(held)
    headers = [e for e in process(server) if isinstance(e, HeadersReceived)]
    assert [(e.stream_id, e.headers) for e in headers] == [(4, REQUEST)]


def test_peer_reset_after_every_field_section_was_processed() -> None:
    client, server = make_pair()
    client.send_headers(0, REQUEST, end_stream=True)
    deliver(client, server)

    mark = len(server._quic.stream_queue)
    assert server.handle_event(StreamReset(error_code=CANCELLED, stream_id=0)) == [
        H3StreamReset(stream_id=0, error_code=CANCELLED)
    ]
    assert decoder_bytes_since(server, mark) == b""


def test_peer_reset_of_streams_the_connection_does_not_track() -> None:
    _, server = make_pair()
    mark = len(server._quic.stream_queue)

    # A request stream whose HEADERS never arrived may still hold references.
    server.handle_event(StreamReset(error_code=CANCELLED, stream_id=8))
    assert decoder_bytes_since(server, mark) == b"\x48"

    # An unidirectional stream of unknown type carries no field section.
    # (2, 6 and 10 are the client's critical streams.)
    server.handle_event(StreamReset(error_code=CANCELLED, stream_id=14))
    assert decoder_bytes_since(server, mark) == b"\x48"
    assert server._quic.closed is None


def test_peer_reset_of_push_and_webtransport_streams() -> None:
    client, _ = make_pair()
    mark = len(client._quic.stream_queue)

    push = client._get_or_create_stream(15)
    push.stream_type = StreamType.PUSH
    client.handle_event(StreamReset(error_code=CANCELLED, stream_id=15))
    assert decoder_bytes_since(client, mark) == b"\x4f"

    webtransport = client._get_or_create_stream(1)
    webtransport.frame_type = FrameType.WEBTRANSPORT_STREAM
    webtransport.session_id = 0
    client.handle_event(StreamReset(error_code=CANCELLED, stream_id=1))
    assert decoder_bytes_since(client, mark) == b"\x4f"
    assert client._quic.closed is None


def test_cancel_stream_resets_stops_and_cancels_in_qpack() -> None:
    client, server = make_pair()
    client.send_headers(0, REQUEST)

    mark = len(client._quic.stream_queue)
    client.cancel_stream(0)
    assert client._quic.resets == [(0, CANCELLED)]
    assert client._quic.stops == [(0, CANCELLED)]
    assert decoder_bytes_since(client, mark) == b"\x40"
    assert 0 not in client._stream

    # A response already on its way is discarded, never decoded nor
    # acknowledged, and no event is reported for the stream.
    deliver(client, server)
    server.send_headers(0, [(b":status", b"200")])
    server.send_data(0, b"late", end_stream=False)
    mark = len(client._quic.stream_queue)
    assert deliver(server, client) == []
    assert decoder_bytes_since(client, mark) == b""
    assert 0 not in client._stream
    assert client.handle_event(
        StopSendingReceived(error_code=CANCELLED, stream_id=0)
    ) == []

    # The peer's RESET_STREAM ends it.
    assert client.handle_event(StreamReset(error_code=CANCELLED, stream_id=0)) == []
    assert 0 not in client._cancelled_streams
    assert client._quic.closed is None


def test_cancel_stream_forgets_the_stream_on_peer_fin() -> None:
    client, server = make_pair()
    client.send_headers(0, REQUEST, end_stream=True)
    deliver(client, server)

    client.cancel_stream(0, error_code=ErrorCode.H3_NO_ERROR)
    # A complete request is reset too: it may still be queued or in flight.
    assert client._quic.resets == [(0, ErrorCode.H3_NO_ERROR)]
    assert client._quic.stops == [(0, ErrorCode.H3_NO_ERROR)]

    server.send_headers(0, [(b":status", b"200")], end_stream=True)
    assert deliver(server, client) == []
    assert 0 not in client._cancelled_streams


def test_cancel_stream_of_a_fully_received_request() -> None:
    client, server = make_pair()
    client.send_headers(0, REQUEST, end_stream=True)
    deliver(client, server)

    mark = len(server._quic.stream_queue)
    server.cancel_stream(0)
    # Only the response side is reset, and the request needs no cancellation.
    assert server._quic.resets == [(0, CANCELLED)]
    assert server._quic.stops == []
    assert 0 not in server._cancelled_streams
    assert decoder_bytes_since(server, mark) == b""
    assert 0 not in server._stream


def test_cancel_stream_of_a_peer_push_stream() -> None:
    client, _ = make_pair()
    push = client._get_or_create_stream(15)
    push.stream_type = StreamType.PUSH

    mark = len(client._quic.stream_queue)
    client.cancel_stream(15)
    # A peer-initiated unidirectional stream has no sending side to reset.
    assert client._quic.resets == []
    assert client._quic.stops == [(15, CANCELLED)]
    assert decoder_bytes_since(client, mark) == b"\x4f"


def test_cancel_stream_done_both_ways_but_still_blocked() -> None:
    client, _ = make_pair()
    stream = client._get_or_create_stream(0)
    stream.sending_ended = stream.receiving_ended = True
    stream.blocked = True  # e.g. trailers waiting on the encoder stream
    client._blocked_stream_map[0] = stream

    mark = len(client._quic.stream_queue)
    client.cancel_stream(0)
    assert client._quic.resets == []
    assert client._quic.stops == []
    assert decoder_bytes_since(client, mark) == b"\x40"
    assert 0 not in client._blocked_stream_map
    assert 0 not in client._cancelled_streams


def test_cancel_stream_over_quic_drops_a_queued_upload() -> None:
    client, server = make_native_pair()
    for connection in (client, server):
        connection.configuration.max_datagram_frame_size = 65536
    _, _, now = handshake(client, server)
    h3_client, h3_server = H3Connection(client), H3Connection(server)

    h3_client.send_headers(0, REQUEST)
    h3_client.send_data(0, b"x" * 300_000, end_stream=True)
    assert client.get_send_buffer_size(0) > 300_000

    h3_client.cancel_stream(0)
    assert client.get_send_buffer_size(0) == 0

    server_events = []
    for _ in range(10):
        transfer(client, server, CLIENT_ADDR, now)
        for event in drain_events(server):
            server_events.extend(h3_server.handle_event(event))
        transfer(server, client, SERVER_ADDR, now)
        for event in drain_events(client):
            assert h3_client.handle_event(event) == []
        now += 0.01
    assert H3StreamReset(stream_id=0, error_code=CANCELLED) in server_events
    assert H3StopSending(stream_id=0, error_code=CANCELLED) in server_events
    # The server's own reset, sent in answer to STOP_SENDING, ends the stream.
    assert 0 not in h3_client._cancelled_streams
    assert client._core.active_local_streams[0] == 0


def test_cancel_stream_rejects_critical_and_ignores_unknown_streams() -> None:
    client, _ = make_pair()
    with pytest.raises(ValueError, match="cannot be cancelled"):
        client.cancel_stream(client._local_control_stream_id)

    client.cancel_stream(8)
    assert client._quic.resets == []
    assert client._quic.stops == []


def test_qpack_cancellation_keeps_the_peer_encoder_compressing() -> None:
    headers = REQUEST[:-1] + [(b"cookie", b"session=" + b"7" * 32)]
    static_only = QpackEncoder()
    static_size = len(static_only.encode(0, headers)[1])

    encoder, decoder = QpackEncoder(), QpackDecoder(4096, 8)
    decoder.feed_encoder(encoder.apply_settings(4096, 4096, 8))
    sizes = []
    for index in range(60):
        stream_id = 4 * index
        stream_data, block = encoder.encode(stream_id, headers)
        decoder.feed_encoder(stream_data)
        if index < 40:
            # Abandoned before its HEADERS were processed.
            encoder.feed_decoder(decoder.cancel_stream(stream_id))
            continue
        acknowledgment, decoded = decoder.feed_header(stream_id, block)
        assert decoded == headers
        encoder.feed_decoder(acknowledgment)
        sizes.append(len(block))

    # Without the cancellations, the encoder can no longer reference its
    # dynamic table and every block falls back to literals.
    assert max(sizes) < static_size // 2


def test_qpack_cancel_stream_releases_a_blocked_header_block() -> None:
    encoder, decoder = QpackEncoder(), QpackDecoder(4096, 8)
    decoder.feed_encoder(encoder.apply_settings(4096, 4096, 8))
    decoder.feed_header(0, encoder.encode(0, REQUEST)[1])
    stream_data, block = encoder.encode(4, REQUEST)
    with pytest.raises(StreamBlocked):
        decoder.feed_header(4, block)

    assert decoder.cancel_stream(4) == b"\x44"
    decoder.feed_encoder(stream_data)
    with pytest.raises(DecoderStreamError):
        decoder.resume_header(4)

    assert QpackDecoder(0, 0).cancel_stream(4) == b""
    with pytest.raises(ValueError, match="62-bit"):
        decoder.cancel_stream(1 << 62)
