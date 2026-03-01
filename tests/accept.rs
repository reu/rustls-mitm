use std::sync::Arc;

use rustls_mitm::{CertificateAuthority, MitmCertResolver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn root_store(ca: &CertificateAuthority) -> rustls::RootCertStore {
    let pem = ca.cert_pem();
    let certs: Vec<_> = rustls_pemfile::certs(&mut pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let mut store = rustls::RootCertStore::empty();
    for cert in certs {
        store.add(cert).unwrap();
    }
    store
}

fn acceptor(ca: CertificateAuthority) -> TlsAcceptor {
    let config = MitmCertResolver::new(ca).into_server_config();
    TlsAcceptor::from(Arc::new(config))
}

#[test]
fn ca_generate_and_pem_roundtrip() {
    install_crypto_provider();
    let ca = CertificateAuthority::generate().unwrap();
    let cert_pem = ca.cert_pem();
    let key_pem = ca.key_pem();

    let ca2 = CertificateAuthority::from_pem(&cert_pem, &key_pem).unwrap();
    // from_pem re-signs (new signature), so PEM isn't byte-identical,
    // but the CA should still generate valid leaf certs.
    let (cert_der, key_der) = ca2.generate_cert("roundtrip.test").unwrap();
    assert!(!cert_der.is_empty());
    assert!(!key_der.secret_der().is_empty());
}

#[test]
fn ca_generate_with_cn() {
    install_crypto_provider();
    let ca = CertificateAuthority::generate_with_cn("Test CA").unwrap();
    assert!(!ca.cert_pem().is_empty());
}

#[test]
fn ca_generate_cert_for_hostname() {
    install_crypto_provider();
    let ca = CertificateAuthority::generate().unwrap();
    let (cert_der, key_der) = ca.generate_cert("example.com").unwrap();
    assert!(!cert_der.is_empty());
    assert!(!key_der.secret_der().is_empty());
}

#[tokio::test]
async fn accept_with_sni() {
    install_crypto_provider();
    let ca = CertificateAuthority::generate().unwrap();
    let store = root_store(&ca);
    let acceptor = acceptor(ca);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        let server_name = tls.get_ref().1.server_name().unwrap();
        assert_eq!(server_name, "localhost");
        let mut tls = tls;
        tls.write_all(b"hello").await.unwrap();
        tls.shutdown().await.unwrap();
    });

    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(store)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

    let stream = TcpStream::connect(addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(server_name, stream).await.unwrap();

    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"hello");

    server.await.unwrap();
}

#[tokio::test]
async fn distinct_certs_per_hostname() {
    install_crypto_provider();
    let ca = CertificateAuthority::generate().unwrap();
    let (cert1, _) = ca.generate_cert("a.example.com").unwrap();
    let (cert2, _) = ca.generate_cert("b.example.com").unwrap();
    assert_ne!(cert1.as_ref(), cert2.as_ref());
}

#[tokio::test]
async fn missing_sni_fails_handshake() {
    install_crypto_provider();
    let ca = CertificateAuthority::generate().unwrap();
    let acceptor = acceptor(ca);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        acceptor.accept(stream).await
    });

    let client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();

    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

    let stream = TcpStream::connect(addr).await.unwrap();
    let server_name =
        rustls::pki_types::ServerName::try_from("127.0.0.1".parse::<std::net::IpAddr>().unwrap())
            .unwrap();
    let result = connector.connect(server_name, stream).await;

    assert!(result.is_err() || server.await.unwrap().is_err());
}

#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
