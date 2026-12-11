"""Training workload for profile-guided optimization (PGO) builds."""

from __future__ import annotations

import os
import sys
import time
from typing import Callable, Iterable

from qh3 import (
    CipherSuite,
    H3Connection,
    QuicConfiguration,
    QuicConnection,
    QuicProtocolVersion,
    h3_events,
)

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.join(os.path.dirname(HERE), "tests")
CA_FILE = os.path.join(TESTS, "pycacert.pem")
CERT_FILE = os.path.join(TESTS, "ssl_cert.pem")
KEY_FILE = os.path.join(TESTS, "ssl_key.pem")

CLIENT_ADDR = ("127.0.0.1", 50000)
SERVER_ADDR = ("127.0.0.1", 4433)

# One simulated network hop.
LATENCY = 0.0001

REQUEST_HEADERS: list[tuple[bytes, bytes]] = [
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"/"),
    (b"user-agent", b"qh3-pgo/1.0"),
    (b"accept", b"*/*"),
    (b"accept-encoding", b"gzip, deflate, br, zstd"),
]

RESPONSE_HEADERS: list[tuple[bytes, bytes]] = [
    (b":status", b"200"),
    (b"server", b"qh3-pgo"),
    (b"content-type", b"application/octet-stream"),
    (b"cache-control", b"no-store"),
]


class Stalled(RuntimeError):
    pass


class Pair:
    """A connected HTTP/3 client and server exchanging datagrams in memory."""

    def __init__(
        self,
        version: int,
        cipher_suite: CipherSuite,
        batch_receive: bool,
        drop_every: int,
    ) -> None:
        self.now = 1.0
        self.batch_receive = batch_receive
        # Drop one client-bound and one server-bound datagram out of
        # `drop_every` once the handshake is done (0 disables loss).
        self.drop_every = drop_every
        self._sent = 0
        self._lossy = False
        self._handshake_done = False

        client_configuration = QuicConfiguration(
            is_client=True,
            alpn_protocols=["h3"],
            max_datagram_frame_size=65536,
            server_name="localhost",
            supported_versions=[version],
            cipher_suites=[cipher_suite],
        )
        client_configuration.load_verify_locations(cafile=CA_FILE)
        self.client = QuicConnection(configuration=client_configuration)

        server_configuration = QuicConfiguration(
            is_client=False,
            alpn_protocols=["h3"],
            max_datagram_frame_size=65536,
            supported_versions=[version],
        )
        server_configuration.load_cert_chain(CERT_FILE, KEY_FILE)
        self.server = QuicConnection(
            configuration=server_configuration,
            original_destination_connection_id=(
                self.client.original_destination_connection_id
            ),
        )

        # stream id -> [headers seen, received body size, ended]
        self.responses: dict[int, list[int]] = {}
        # stream id -> (request headers, received body size)
        self.requests: dict[int, tuple[dict[bytes, bytes], int]] = {}

        self.client.connect(SERVER_ADDR, now=self.now)
        self.client_h3 = H3Connection(self.client)
        self.server_h3 = H3Connection(self.server)
        self.run_until(lambda: self._handshake_done)
        self._lossy = drop_every > 0

    def _deliver(
        self,
        sender: QuicConnection,
        receiver: QuicConnection,
        source: tuple[str, int],
    ) -> int:
        datagrams = sender.datagrams_to_send(now=self.now)
        if not datagrams:
            return 0
        payloads = []
        for data, _ in datagrams:
            self._sent += 1
            if self._lossy and self._sent % self.drop_every == 0:
                continue
            payloads.append(data)
        if not payloads:
            return len(datagrams)
        if self.batch_receive and self._handshake_done:
            size = len(payloads[0])
            if len(payloads) > 1 and all(len(p) == size for p in payloads[:-1]):
                # Same shape as a kernel GRO buffer: equal segments, the
                # last one possibly shorter.
                receiver.receive_gro_buffer(
                    b"".join(payloads), size, source, now=self.now
                )
            else:
                receiver.receive_many_datagrams(payloads, source, now=self.now)
        else:
            for data in payloads:
                receiver.receive_datagram(data, source, now=self.now)
        return len(datagrams)

    def _process_client_events(self) -> None:
        event = self.client.next_event()
        while event is not None:
            if type(event).__name__ == "HandshakeCompleted":
                self._handshake_done = True
            if type(event).__name__ == "ConnectionTerminated":
                raise Stalled(f"client connection terminated: {event!r}")
            for h3_event in self.client_h3.handle_event(event):
                if isinstance(h3_event, h3_events.HeadersReceived):
                    state = self.responses[h3_event.stream_id]
                    state[0] = 1
                    state[2] = int(h3_event.stream_ended)
                elif isinstance(h3_event, h3_events.DataReceived):
                    state = self.responses[h3_event.stream_id]
                    state[1] += len(h3_event.data)
                    state[2] = int(h3_event.stream_ended)
            event = self.client.next_event()

    def _process_server_events(self) -> None:
        event = self.server.next_event()
        while event is not None:
            if type(event).__name__ == "ConnectionTerminated":
                raise Stalled(f"server connection terminated: {event!r}")
            for h3_event in self.server_h3.handle_event(event):
                if isinstance(h3_event, h3_events.HeadersReceived):
                    self.requests[h3_event.stream_id] = (dict(h3_event.headers), 0)
                    if h3_event.stream_ended:
                        self._respond(h3_event.stream_id)
                elif isinstance(h3_event, h3_events.DataReceived):
                    headers, received = self.requests[h3_event.stream_id]
                    self.requests[h3_event.stream_id] = (
                        headers,
                        received + len(h3_event.data),
                    )
                    if h3_event.stream_ended:
                        self._respond(h3_event.stream_id)
            event = self.server.next_event()

    def _respond(self, stream_id: int) -> None:
        headers, received = self.requests.pop(stream_id)
        size = int(headers.get(b"x-response-size", b"0"))
        self.server_h3.send_headers(
            stream_id,
            RESPONSE_HEADERS
            + [
                (b"content-length", str(size).encode()),
                (b"x-received", str(received).encode()),
            ],
            end_stream=size == 0,
        )
        if size:
            self.server_h3.send_data(stream_id, bytes(size), end_stream=True)

    def step(self) -> int:
        moved = self._deliver(self.client, self.server, CLIENT_ADDR)
        self._process_server_events()
        moved += self._deliver(self.server, self.client, SERVER_ADDR)
        self._process_client_events()
        return moved

    def run_until(self, done: Callable[[], bool]) -> None:
        for _ in range(2000000):
            moved = self.step()
            if done():
                return
            if moved:
                self.now += LATENCY
                continue
            # Nothing on the wire: jump to the next pacing, ACK or loss timer.
            timers = [
                timer
                for timer in (self.client.get_timer(), self.server.get_timer())
                if timer is not None
            ]
            if not timers:
                raise Stalled("no progress and no timer armed")
            self.now = max(self.now + LATENCY, min(timers))
            for connection in (self.client, self.server):
                timer = connection.get_timer()
                if timer is not None and timer <= self.now:
                    connection.handle_timer(now=self.now)
        raise Stalled("workload did not converge")

    def start_request(
        self,
        response_size: int,
        upload_size: int = 0,
        extra_headers: Iterable[tuple[bytes, bytes]] = (),
    ) -> int:
        stream_id = self.client.get_next_available_stream_id()
        headers = list(REQUEST_HEADERS)
        if upload_size:
            headers[0] = (b":method", b"POST")
            headers.append((b"content-length", str(upload_size).encode()))
        headers.append((b"x-response-size", str(response_size).encode()))
        headers.extend(extra_headers)
        self.responses[stream_id] = [0, 0, 0]
        self.client_h3.send_headers(stream_id, headers, end_stream=upload_size == 0)
        if upload_size:
            self.client_h3.send_data(stream_id, bytes(upload_size), end_stream=True)
        return stream_id

    def wait(self, stream_ids: list[int], response_size: int) -> None:
        self.run_until(lambda: all(self.responses[s][2] for s in stream_ids))
        for stream_id in stream_ids:
            seen, received, _ = self.responses.pop(stream_id)
            if not seen or received != response_size:
                raise RuntimeError(
                    f"stream {stream_id}: expected {response_size} bytes, "
                    f"got {received}"
                )

    def request(
        self,
        response_size: int,
        upload_size: int = 0,
        extra_headers: Iterable[tuple[bytes, bytes]] = (),
    ) -> None:
        self.wait(
            [self.start_request(response_size, upload_size, extra_headers)],
            response_size,
        )

    def close(self) -> None:
        self.client.close()
        self.step()


def run_connection(
    version: int,
    cipher_suite: CipherSuite,
    batch_receive: bool = False,
    drop_every: int = 0,
    small_requests: int = 400,
    heavy: bool = True,
) -> None:
    pair = Pair(version, cipher_suite, batch_receive, drop_every)

    # The dominant case: sequential small requests on a warmed connection.
    for index in range(small_requests):
        pair.request(128 if index % 4 else 0)

    # Varying header values exercise the QPACK dynamic table.
    for index in range(64):
        pair.request(
            1024,
            extra_headers=[
                (b"x-request-id", b"%032d" % index),
                (b"cookie", b"session=" + b"%064d" % (index % 8)),
            ],
        )

    # Multiplexed requests.
    for _ in range(8):
        pair.wait([pair.start_request(4096) for _ in range(16)], 4096)

    if heavy:
        # Downloads, from a few packets to many flow-control windows.
        for size in (16 * 1024, 128 * 1024, 1024 * 1024, 8 * 1024 * 1024):
            pair.request(size)
        # Uploads.
        for size in (16 * 1024, 256 * 1024, 2 * 1024 * 1024):
            pair.request(128, upload_size=size)
        # Concurrent downloads competing for connection credit.
        pair.wait([pair.start_request(512 * 1024) for _ in range(4)], 512 * 1024)

    pair.close()


def main() -> None:
    started = time.time()
    v1 = QuicProtocolVersion.VERSION_1
    v2 = QuicProtocolVersion.VERSION_2
    aes128 = CipherSuite.AES_128_GCM_SHA256
    aes256 = CipherSuite.AES_256_GCM_SHA384
    chacha = CipherSuite.CHACHA20_POLY1305_SHA256

    # Receiving one datagram at a time, as a blocking socket does.
    run_connection(v1, aes128)
    run_connection(v1, aes256)
    # Receiving batches, as the asyncio transport does with GRO.
    run_connection(v1, aes128, batch_receive=True)
    run_connection(v1, chacha, batch_receive=True)
    run_connection(v2, aes128)
    # Loss recovery and retransmission.
    run_connection(v1, aes128, drop_every=29, small_requests=100)
    run_connection(v1, aes128, batch_receive=True, drop_every=53, small_requests=100)
    # Handshakes on their own: short-lived connections are common too.
    for index in range(24):
        run_connection(
            v1 if index % 3 else v2,
            (aes128, aes256, chacha)[index % 3],
            small_requests=4,
            heavy=False,
        )

    sys.stdout.write(f"qh3 PGO workload done in {time.time() - started:.1f}s\n")


if __name__ == "__main__":
    main()
