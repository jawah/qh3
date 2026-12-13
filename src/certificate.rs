use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, Error, RootCertStore};

use pyo3::types::PyBytesMethods;
use pyo3::types::PyListMethods;
use pyo3::types::{PyBytes, PyList, PyTuple, PyType};
use pyo3::{pyclass, pyfunction, Bound};
use pyo3::{pymethods, IntoPyObject};
use pyo3::{PyResult, Python};

use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

use std::sync::Arc;

use crate::CryptoError;
use bincode::{deserialize, serialize};
use pyo3::exceptions::PyException;
use serde::{Deserialize, Serialize};

pyo3::create_exception!(_hazmat, SelfSignedCertificateError, PyException);
pyo3::create_exception!(_hazmat, InvalidNameCertificateError, PyException);
pyo3::create_exception!(_hazmat, ExpiredCertificateError, PyException);
pyo3::create_exception!(_hazmat, UnacceptableCertificateError, PyException);

/// Enum for identifying certificate usage in TLS context.
#[pyclass(
    name = "TlsCertUsage",
    module = "qh3._hazmat",
    eq,
    eq_int,
    from_py_object
)]
#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub enum TlsCertUsage {
    ServerAuth = 0,
    ClientAuth = 1,
    Both = 2,
    Other = 3,
}

/// Identify the certificate usage for TLS (server, client, both, or other)
fn identify_tls_usage(cert: &X509Certificate) -> TlsCertUsage {
    if let Ok(Some(eku)) = cert.extended_key_usage() {
        match (eku.value.server_auth, eku.value.client_auth) {
            (true, true) => TlsCertUsage::Both,
            (true, false) => TlsCertUsage::ServerAuth,
            (false, true) => TlsCertUsage::ClientAuth,
            (false, false) => TlsCertUsage::Other,
        }
    } else {
        TlsCertUsage::Other
    }
}

#[pyclass(name = "Extension", module = "qh3._hazmat", from_py_object)]
#[derive(Clone, Serialize, Deserialize)]
pub struct Extension {
    oid: String,
    value: Vec<u8>,
}

#[pyclass(name = "Subject", module = "qh3._hazmat", from_py_object)]
#[derive(Clone, Serialize, Deserialize)]
pub struct Subject {
    oid: String,
    value: Vec<u8>,
}

#[pyclass(name = "Certificate", module = "qh3._hazmat", from_py_object)]
#[derive(Clone, Serialize, Deserialize)]
pub struct Certificate {
    version: u8,
    serial_number: String,
    raw_serial_number: Vec<u8>,
    not_valid_before: i64,
    not_valid_after: i64,
    extensions: Vec<Extension>,
    subject: Vec<Subject>,
    issuer: Vec<Subject>,
    public_bytes: Vec<u8>,
    public_key: Vec<u8>,
    self_signed: bool,
    is_ca: bool,
    usage: TlsCertUsage,
}

#[pymethods]
impl Certificate {
    #[new]
    pub fn py_new(certificate_der: Bound<'_, PyBytes>) -> PyResult<Self> {
        let res = X509Certificate::from_der(certificate_der.as_bytes());

        match res {
            Ok((rem, cert)) => {
                assert!(rem.is_empty());

                let mut subject = Vec::new();
                let mut issuer = Vec::new();
                let mut extensions: Vec<Extension> = Vec::new();

                for extension in cert.iter_extensions() {
                    match extension.parsed_extension() {
                        ParsedExtension::AuthorityInfoAccess(aia) => {
                            for ext_endpoint in &aia.accessdescs {
                                extensions.push(Extension {
                                    oid: ext_endpoint.access_method.to_string(),
                                    value: ext_endpoint.access_location.to_string().into(),
                                })
                            }
                        }
                        ParsedExtension::SubjectAlternativeName(san) => {
                            for name in &san.general_names {
                                extensions.push(Extension {
                                    oid: "2.5.29.17".to_string(),
                                    value: name.to_string().into(),
                                })
                            }
                        }
                        ParsedExtension::CRLDistributionPoints(cdp) => {
                            for ext_endpoint in &cdp.points {
                                #[allow(clippy::collapsible_match)]
                                if let Some(names) = &ext_endpoint.distribution_point {
                                    if let DistributionPointName::FullName(general_names) = names {
                                        for gn in general_names.iter() {
                                            if let GeneralName::URI(uri) = gn {
                                                extensions.push(Extension {
                                                    oid: "2.5.29.31".to_string(),
                                                    value: format!(
                                                        "crlDistributionEndpoint({})",
                                                        uri
                                                    )
                                                    .as_bytes()
                                                    .to_vec(),
                                                })
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ => (),
                    }
                }

                for item in cert.subject.iter() {
                    for sub_item in item.iter() {
                        subject.push(Subject {
                            oid: sub_item.attr_type().to_string(),
                            value: sub_item.attr_value().data.to_vec(),
                        })
                    }
                }

                for item in cert.issuer.iter() {
                    for sub_item in item.iter() {
                        issuer.push(Subject {
                            oid: sub_item.attr_type().to_string(),
                            value: sub_item.attr_value().data.to_vec(),
                        })
                    }
                }

                // Determine if the certificate is "self-issued" (RFC 5280 §6.1):
                // subject DN equals issuer DN. We deliberately do NOT perform
                // a signature verification here.
                let is_selfsigned =
                    cert.tbs_certificate.subject.as_raw() == cert.tbs_certificate.issuer.as_raw();

                Ok(Certificate {
                    version: match cert.version() {
                        X509Version::V1 => 0,
                        X509Version::V2 => 1,
                        X509Version::V3 => 2,
                        _ => 0xFF,
                    },
                    serial_number: cert.raw_serial_as_string(),
                    raw_serial_number: cert.raw_serial().to_vec(),
                    not_valid_before: cert.validity.not_before.timestamp(),
                    not_valid_after: cert.validity.not_after.timestamp(),
                    extensions,
                    subject,
                    issuer,
                    public_bytes: certificate_der.as_bytes().to_vec(),
                    public_key: match cert.public_key().parsed() {
                        Ok(PublicKey::EC(pts)) => pts.data().to_vec(),
                        Ok(PublicKey::DSA(cert_decoded)) => cert_decoded.to_vec(),
                        _ => cert.public_key().raw.to_vec(),
                    },
                    self_signed: is_selfsigned,
                    is_ca: cert.is_ca(),
                    usage: identify_tls_usage(&cert),
                })
            }
            _ => Err(CryptoError::new_err("x509 parsing failed")),
        }
    }

    #[getter]
    pub fn serial_number(&self) -> &String {
        &self.serial_number
    }

    pub fn raw_serial_number<'a>(&self, py: Python<'a>) -> Bound<'a, PyBytes> {
        PyBytes::new(py, &self.raw_serial_number)
    }

    #[getter]
    pub fn not_valid_before(&self) -> i64 {
        self.not_valid_before
    }

    #[getter]
    pub fn not_valid_after(&self) -> i64 {
        self.not_valid_after
    }

    #[getter]
    pub fn version(&self) -> u8 {
        self.version
    }

    #[getter]
    pub fn subject<'a>(&self, py: Python<'a>) -> Bound<'a, PyList> {
        let values = PyList::empty(py);

        for item in &self.subject {
            let oid_short = match item.oid.as_str() {
                "2.5.4.3" => "CN".to_string(),
                "2.5.4.7" => "L".to_string(),
                "2.5.4.8" => "ST".to_string(),
                "2.5.4.10" => "O".to_string(),
                "2.5.4.11" => "OU".to_string(),
                "2.5.4.6" => "C".to_string(),
                "2.5.4.9" => "STREET".to_string(),
                "0.9.2342.19200300.100.1.25" => "DC".to_string(),
                "0.9.2342.19200300.100.1.1" => "UID".to_string(),
                _ => "".to_string(),
            };

            let _ = values.append(
                PyTuple::new(
                    py,
                    [
                        item.clone().oid.into_pyobject(py).unwrap().into_any(),
                        oid_short.into_pyobject(py).unwrap().into_any(),
                        PyBytes::new(py, &item.value)
                            .into_pyobject(py)
                            .unwrap()
                            .into_any(),
                    ],
                )
                .unwrap(),
            );
        }

        values
    }

    #[getter]
    pub fn issuer<'a>(&self, py: Python<'a>) -> Bound<'a, PyList> {
        let values = PyList::empty(py);

        for item in &self.issuer {
            let oid_short = match item.oid.as_str() {
                "2.5.4.3" => "CN",
                "2.5.4.7" => "L",
                "2.5.4.8" => "ST",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                "2.5.4.6" => "C",
                "2.5.4.9" => "STREET",
                "0.9.2342.19200300.100.1.25" => "DC",
                "0.9.2342.19200300.100.1.1" => "UID",
                _ => "",
            };

            let _ = values.append(
                PyTuple::new(
                    py,
                    [
                        item.clone().oid.into_pyobject(py).unwrap().into_any(),
                        oid_short.into_pyobject(py).unwrap().into_any(),
                        PyBytes::new(py, &item.value)
                            .into_pyobject(py)
                            .unwrap()
                            .into_any(),
                    ],
                )
                .unwrap(),
            );
        }

        values
    }

    pub fn get_subject_alt_names<'a>(&self, py: Python<'a>) -> Bound<'a, PyList> {
        let values = PyList::empty(py);

        for item in &self.extensions {
            if item.oid == "2.5.29.17" {
                let _ = values.append(PyBytes::new(py, &item.value));
            }
        }

        values
    }

    pub fn get_ocsp_endpoints<'a>(&self, py: Python<'a>) -> Bound<'a, PyList> {
        let values = PyList::empty(py);

        for item in &self.extensions {
            if item.oid == "1.3.6.1.5.5.7.48.1" {
                let _ = values.append(PyBytes::new(py, &item.value));
            }
        }

        values
    }

    pub fn get_crl_endpoints<'a>(&self, py: Python<'a>) -> Bound<'a, PyList> {
        let values = PyList::empty(py);

        for item in &self.extensions {
            if item.oid == "2.5.29.31" {
                let _ = values.append(PyBytes::new(py, &item.value));
            }
        }

        values
    }

    pub fn get_issuer_endpoints<'a>(&self, py: Python<'a>) -> Bound<'a, PyList> {
        let values = PyList::empty(py);

        for item in &self.extensions {
            if item.oid == "1.3.6.1.5.5.7.48.2" {
                let _ = values.append(PyBytes::new(py, &item.value));
            }
        }

        values
    }

    pub fn public_bytes<'a>(&self, py: Python<'a>) -> Bound<'a, PyBytes> {
        PyBytes::new(py, &self.public_bytes)
    }

    pub fn public_key<'a>(&self, py: Python<'a>) -> Bound<'a, PyBytes> {
        PyBytes::new(py, &self.public_key)
    }

    #[getter]
    pub fn self_signed(&self) -> bool {
        self.self_signed
    }

    #[getter]
    pub fn is_ca(&self) -> bool {
        self.is_ca
    }

    #[getter]
    pub fn usage(&self) -> TlsCertUsage {
        self.usage.clone()
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.serial_number == other.serial_number
    }

    pub fn serialize<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &serialize(&self).unwrap()))
    }

    #[classmethod]
    pub fn deserialize(_cls: Bound<'_, PyType>, encoded: Bound<'_, PyBytes>) -> PyResult<Self> {
        Ok(deserialize(encoded.as_bytes()).unwrap())
    }
}

/// Bulk-classify a list of DER-encoded X.509 certificates into three buckets,
/// matching the logic of `qh3.tls._sort_cert_in_appropriate_list`.
#[pyfunction]
pub fn classify_certificates_der<'py>(
    py: Python<'py>,
    certificates_der: Vec<Bound<'py, PyBytes>>,
) -> PyResult<(Bound<'py, PyList>, Bound<'py, PyList>, Bound<'py, PyList>)> {
    let trust_anchors = PyList::empty(py);
    let intermediaries = PyList::empty(py);
    let others = PyList::empty(py);

    for der in certificates_der.iter() {
        let bytes = der.as_bytes();
        // Lenient: skip un-parseable entries rather than failing the whole
        // batch.  Matches the Python loop that simply iterates whatever
        // load_pem_x509_certificates yields.
        let parsed = match X509Certificate::from_der(bytes) {
            Ok((_, cert)) => cert,
            Err(_) => continue,
        };

        let self_issued =
            parsed.tbs_certificate.subject.as_raw() == parsed.tbs_certificate.issuer.as_raw();

        if self_issued {
            let usage = identify_tls_usage(&parsed);
            if usage != TlsCertUsage::Other {
                others.append(der)?;
            } else {
                trust_anchors.append(der)?;
            }
        } else {
            intermediaries.append(der)?;
        }
    }

    Ok((trust_anchors, intermediaries, others))
}

#[pyclass(name = "ServerVerifier", module = "qh3._hazmat")]
pub struct ServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

#[pymethods]
impl ServerVerifier {
    #[new]
    pub fn py_new(authorities: Vec<Bound<'_, PyBytes>>) -> PyResult<Self> {
        let mut root_cert_store = RootCertStore::empty();

        root_cert_store.add_parsable_certificates(
            authorities
                .iter()
                .map(|ca| CertificateDer::from(ca.as_bytes())),
        );
        // aws-lc-rs is the only crypto provider qh3 supports.
        let res = WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_cert_store),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build();

        match res {
            Ok(store) => Ok(ServerVerifier { inner: store }),
            Err(_) => Err(CryptoError::new_err(
                "Unable to create the X509 trust store",
            )),
        }
    }

    #[allow(unreachable_code)]
    pub fn verify<'a>(
        &mut self,
        peer: Bound<'a, PyBytes>,
        intermediaries: Vec<Bound<'a, PyBytes>>,
        server_name: String,
        ocsp_response: Bound<'a, PyBytes>,
    ) -> PyResult<()> {
        let peer_der = CertificateDer::from(peer.as_bytes());
        let mut intermediaries_der = Vec::new();

        for intermediary in intermediaries.iter().map(|el| el.as_bytes()) {
            intermediaries_der.push(CertificateDer::from(intermediary));
        }

        let parsed_name_res = ServerName::try_from(server_name);

        match parsed_name_res {
            Ok(parsed_name) => {
                let res = self.inner.verify_server_cert(
                    &peer_der,
                    &intermediaries_der,
                    &parsed_name,
                    ocsp_response.as_bytes(),
                    UnixTime::now(),
                );

                match res {
                    Ok(_) => Ok(()),
                    Err(Error::InvalidCertificate(err)) => match err {
                        CertificateError::UnknownIssuer => {
                            Err(SelfSignedCertificateError::new_err(
                                "unable to get local issuer certificate",
                            ))
                        }
                        CertificateError::NotValidForName => {
                            Err(InvalidNameCertificateError::new_err(
                                "invalid server name for certificate",
                            ))
                        }
                        CertificateError::Expired => Err(ExpiredCertificateError::new_err(
                            "server certificate expired",
                        )),
                        CertificateError::NotValidYet => Err(ExpiredCertificateError::new_err(
                            "server certificate is not yet valid",
                        )),
                        CertificateError::Revoked => Err(ExpiredCertificateError::new_err(
                            "server certificate is revoked",
                        )),
                        _ => Err(UnacceptableCertificateError::new_err(
                            "the server certificate is unacceptable",
                        )),
                    },
                    Err(_) => Err(CryptoError::new_err(
                        "the x509 certificate store encountered an error",
                    )),
                }
            }
            Err(_) => Err(InvalidNameCertificateError::new_err(
                "unparseable server name",
            )),
        }
    }
}
