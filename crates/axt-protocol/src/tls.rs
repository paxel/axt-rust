//! The TLS of a live connection on the local network (AXT `spec/transports.md`, section
//! 4.3): TLS 1.3 alone, with the crypto of `ring`; the ALPN id `axt/1`; no SNI; a
//! self-signed certificate of a new P-256 key for each listen, which is never stored; a
//! client that checks no trust anchor; no client certificate; no resumption and no 0-RTT.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::NoServerSessionStorage;
use rustls::{
    ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme, client::Resumption,
};
use sha2::{Digest, Sha256};

/// The ALPN id of section 4 of `spec/transports.md`.
pub(crate) const ALPN: &[u8] = b"axt/1";

/// The crypto provider of every connection: `ring`, never the process default.
#[expect(
    deprecated,
    reason = "rustls 0.23.48 deprecates the ring provider for its lack of post-quantum key exchange; ring is the provider chosen for axt-protocol, and AXT asks for no post-quantum group"
)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The failure to set up TLS, as an I/O error.
fn failure(e: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(format!("TLS: {e}"))
}

/// The TLS of one listen: the server's configuration, with a new self-signed certificate
/// of a new P-256 key, and the SHA-256 of that certificate's DER bytes.
///
/// # Errors
///
/// When the key or the certificate cannot be made.
pub(crate) fn server_config() -> std::io::Result<(Arc<ServerConfig>, [u8; 32])> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(failure)?;
    let params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(failure)?;
    let certificate = params.self_signed(&key).map_err(failure)?;
    let der = certificate.der().clone();
    let sha256: [u8; 32] = Sha256::digest(der.as_ref()).into();
    let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(failure)?
        .with_no_client_auth()
        .with_single_cert(vec![der], private)
        .map_err(failure)?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok((Arc::new(config), sha256))
}

/// The configuration of a client: TLS 1.3, `axt/1`, no SNI, no resumption, and a
/// verifier that checks no trust anchor.
///
/// # Errors
///
/// When the provider does not offer TLS 1.3, which `ring` does.
pub(crate) fn client_config() -> std::io::Result<Arc<ClientConfig>> {
    let provider = provider();
    let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(failure)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate { provider }))
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.enable_sni = false;
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

/// The server name of a client connection: its IP address, which carries no SNI.
pub(crate) fn server_name(address: std::net::IpAddr) -> ServerName<'static> {
    ServerName::IpAddress(address.into())
}

/// The client's view of the server's certificate (section 4.3): any certificate is
/// taken, whatever its names, dates and extensions, as only its SHA-256 matters to the
/// `HELLO`. The handshake signature is still verified with the certificate's key, which
/// proves that the server holds it, and only `ecdsa_secp256r1_sha256` is offered.
#[derive(Debug)]
struct AnyCertificate {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // TLS 1.2 is never negotiated.
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ECDSA_NISTP256_SHA256 {
            return Err(rustls::Error::General(
                "the handshake is not signed with ecdsa_secp256r1_sha256".into(),
            ));
        }
        let spki = subject_public_key_info(cert.as_ref()).ok_or_else(|| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// A DER element: its tag, its content, the whole element and the bytes after it.
type Element<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// The DER element at the start of `bytes`.
fn element(bytes: &[u8]) -> Option<Element<'_>> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let length = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (digits, after) = rest.split_at_checked(count)?;
        rest = after;
        digits.iter().try_fold(0usize, |n, &d| {
            n.checked_mul(256)?.checked_add(usize::from(d))
        })?
    };
    let header = bytes.len().checked_sub(rest.len())?;
    let (content, after) = rest.split_at_checked(length)?;
    let whole = bytes.get(..header.checked_add(length)?)?;
    Some((tag, content, whole, after))
}

/// The DER bytes of the `subjectPublicKeyInfo` of an X.509 certificate (RFC 5280,
/// section 4.1), read without looking at anything else of it.
fn subject_public_key_info(certificate: &[u8]) -> Option<&[u8]> {
    const SEQUENCE: u8 = 0x30;
    const VERSION: u8 = 0xa0;
    let (SEQUENCE, certificate, _, _) = element(certificate)? else {
        return None;
    };
    let (SEQUENCE, tbs, _, _) = element(certificate)? else {
        return None;
    };
    let mut rest = tbs;
    let (tag, _, _, after) = element(rest)?;
    if tag == VERSION {
        rest = after;
    }
    // The serial number, the signature algorithm, the issuer, the validity, the subject.
    for _ in 0..5 {
        let (_, _, _, after) = element(rest)?;
        rest = after;
    }
    match element(rest)? {
        (SEQUENCE, _, whole, _) => Some(whole),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The certificate of `spec/transports.md`, section 7.3.
    const CERTIFICATE: &str = concat!(
        "MIIBCTCBsaADAgECAgEBMAoGCCqGSM49BAMCMA4xDDAKBgNVBAMMA2F4dDAgFw0y",
        "NjAxMDEwMDAwMDBaGA85OTk5MTIzMTIzNTk1OVowDjEMMAoGA1UEAwwDYXh0MFkw",
        "EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEPPDFzWSLF/7CuSjstJN4zWXkAHeIKrch",
        "QcuyRqGmkH4IDgB0NIcrnpG4xLvrpGuaBjN33PYuEdE6b4J/7ZWfvjAKBggqhkjO",
        "PQQDAgNHADBEAiBCXhpD3Y2e+lgJ0kN39BJH+IhlS10Fgi/AjSMy42coxgIgUW+F",
        "hYIOt65jL6+IQRTAyg195pxGaswmU0gae55xQN8=",
    );

    fn base64(text: &str) -> Vec<u8> {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut bits = 0u32;
        let mut count = 0;
        let mut out = Vec::new();
        for c in text.bytes().filter(|&c| c != b'=') {
            bits = (bits << 6) | alphabet.iter().position(|&a| a == c).unwrap() as u32;
            count += 6;
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
            }
        }
        out
    }

    #[test]
    fn the_key_of_the_certificate_of_transports_md() {
        let der = base64(CERTIFICATE);
        assert_eq!(der.len(), 269);
        assert_eq!(
            crate::value::hex(&Sha256::digest(&der)),
            "9f72c64e8b1e4aac1b1259229b070f18b687c2ffa71448ec3f3dd9ac01e4d7b9"
        );
        let spki = subject_public_key_info(&der).unwrap();
        // A P-256 key: the algorithm and the 65 bytes of the uncompressed point.
        assert_eq!(spki.len(), 91);
        assert_eq!(&spki[..2], &[0x30, 0x59]);
        assert!(subject_public_key_info(&der[..100]).is_none());
    }

    #[test]
    fn each_listen_has_a_new_certificate() {
        let (_, first) = server_config().unwrap();
        let (_, second) = server_config().unwrap();
        assert_ne!(first, second);
        assert!(client_config().is_ok());
    }
}
