//! The HTTP/3 health check the deploy helper runs (`arks-probe`): one GET over
//! QUIC to a fixed address, with SNI and certificate verification for the URL's
//! host against the trust roots given. There is no way to skip verification.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bytes::Buf;
use crypto_profile_awslc4::rustls;

use super::tls_profile;

/// The public web PKI roots compiled into the binary (webpki-roots), so the
/// result does not depend on the keychain of the user running the probe.
pub fn web_roots() -> rustls::RootCertStore {
    rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// GETs `url` over HTTP/3 from `ip` (the URL's port, default 443) and returns the
/// response status. The body is read and discarded.
pub async fn get_status(
    ip: IpAddr,
    url: &str,
    roots: rustls::RootCertStore,
) -> Result<u16, String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("bad URL {url:?}: {e}"))?;
    if uri.scheme_str() != Some("https") {
        return Err(format!("URL must be https: {url}"));
    }
    let host = uri.host().ok_or("URL has no host")?.to_string();
    let port = uri.port_u16().unwrap_or(443);

    let provider = tls_profile::crypto_provider(false).map_err(|e| format!("TLS: {e}"))?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let qcc = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;

    let local: SocketAddr = match ip {
        IpAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        IpAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let socket = std::net::UdpSocket::bind(local).map_err(|e| format!("UDP: {e}"))?;
    let mut endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| format!("UDP: {e}"))?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(qcc)));

    let result = async {
        let conn = endpoint
            .connect(SocketAddr::new(ip, port), &host)
            .map_err(|e| e.to_string())?
            .await
            .map_err(|e| format!("QUIC handshake: {e}"))?;
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .map_err(|e| format!("h3: {e}"))?;
        let drive = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let req = http::Request::builder()
            .method("GET")
            .uri(url)
            .body(())
            .map_err(|e| e.to_string())?;
        let mut stream = send
            .send_request(req)
            .await
            .map_err(|e| format!("h3 request: {e}"))?;
        stream
            .finish()
            .await
            .map_err(|e| format!("h3 request: {e}"))?;
        let resp = stream
            .recv_response()
            .await
            .map_err(|e| format!("h3 response: {e}"))?;
        while let Some(mut chunk) = stream
            .recv_data()
            .await
            .map_err(|e| format!("h3 body: {e}"))?
        {
            chunk.advance(chunk.remaining());
        }
        drop(send);
        drive.abort();
        Ok(resp.status().as_u16())
    }
    .await;
    endpoint.close(0u32.into(), b"done");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real h3 server (`run_h3_server`) with a self-signed certificate for
    /// `localhost`; returns its address and the certificate.
    async fn server() -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
        tls_profile::install_default_provider().unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        // One folder per server: the tests run in parallel in one process.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("arks-probe-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cert_path, ck.cert.pem()).unwrap();
        std::fs::write(&key_path, ck.key_pair.serialize_pem()).unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let app = axum::Router::new()
            .route("/ok", axum::routing::get(|| async { "ok" }))
            .route(
                "/teapot",
                axum::routing::get(|| async { (http::StatusCode::IM_A_TEAPOT, "no") }),
            );
        let (c, k) = (
            cert_path.to_str().unwrap().to_string(),
            key_path.to_str().unwrap().to_string(),
        );
        tokio::spawn(async move {
            let _ = super::super::h3::run_h3_server(socket, app, &c, &k, None).await;
        });
        (addr, ck.cert.der().clone())
    }

    fn trusting(cert: &rustls::pki_types::CertificateDer<'static>) -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        roots
    }

    #[tokio::test]
    async fn a_trusted_server_answers_with_its_status() {
        let (addr, cert) = server().await;
        let url = |path: &str| format!("https://localhost:{}{path}", addr.port());
        assert_eq!(
            get_status(addr.ip(), &url("/ok"), trusting(&cert)).await,
            Ok(200)
        );
        assert_eq!(
            get_status(addr.ip(), &url("/teapot"), trusting(&cert)).await,
            Ok(418)
        );
    }

    #[tokio::test]
    async fn an_untrusted_certificate_or_wrong_host_fails() {
        let (addr, cert) = server().await;
        // The web roots do not include the self-signed certificate
        let err = get_status(
            addr.ip(),
            &format!("https://localhost:{}/ok", addr.port()),
            web_roots(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("QUIC handshake"), "{err}");
        // A trusted certificate for another name
        let err = get_status(
            addr.ip(),
            &format!("https://example.com:{}/ok", addr.port()),
            trusting(&cert),
        )
        .await
        .unwrap_err();
        assert!(err.contains("QUIC handshake"), "{err}");
        // Not https
        assert!(
            get_status(addr.ip(), "http://localhost/ok", trusting(&cert))
                .await
                .is_err()
        );
    }
}
