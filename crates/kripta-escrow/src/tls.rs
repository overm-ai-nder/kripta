//! TLS integrato (rustls): il server non ha bisogno di nginx/IIS e funziona uguale su Windows,
//! macOS e Linux.
//!
//! * Certificato del server: autofirmato (generato da `init`) o aziendale; i client lo riconoscono
//!   dall'impronta SHA-256 scritta nel file di configurazione.
//! * Certificato del client: facoltativo nell'handshake. Ogni certificato presentato viene accettato
//!   a livello TLS (la firma dell'handshake ne dimostra il possesso della chiave), ma vale qualcosa
//!   solo se la sua impronta corrisponde a una postazione registrata e non revocata nel database.
//!   L'impronta viene passata agli handler come estensione [`PeerCert`].

use anyhow::{Context, Result};
use axum::extract::ConnectInfo;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tower::Service;

/// Impronta SHA-256 del certificato presentato dal client (None = nessun certificato / HTTP).
#[derive(Clone, Debug)]
pub struct PeerCert(pub Option<String>);

#[derive(Debug)]
struct AnyClientCert {
    algs: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for AnyClientCert {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        false
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(&self, _ee: &CertificateDer<'_>, _i: &[CertificateDer<'_>], _now: UnixTime) -> Result<ClientCertVerified, rustls::Error> {
        // L'autorizzazione avviene per impronta sul database (postazioni registrate).
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.algs)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

pub fn acceptor(cert_file: &Path, key_file: &Path) -> Result<TlsAcceptor> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_file)
        .with_context(|| format!("lettura certificato {}", cert_file.display()))?
        .collect::<Result<_, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_file).with_context(|| format!("lettura chiave TLS {}", key_file.display()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(AnyClientCert { algs: provider.signature_verification_algorithms });
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .context("certificato o chiave TLS non validi")?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Impronta del certificato del server (primo certificato del file PEM).
pub fn cert_fingerprint(cert_file: &Path) -> Result<String> {
    let pem = std::fs::read_to_string(cert_file)?;
    kripta_core::identity::fingerprint_pem(&pem).context("certificato non valido")
}

async fn serve_conn<I>(io: I, app: Router, addr: SocketAddr, peer: PeerCert)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
        req.extensions_mut().insert(ConnectInfo(addr));
        req.extensions_mut().insert(peer.clone());
        let mut app = app.clone();
        async move { app.call(req).await }
    });
    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new()).serve_connection(io, svc).await;
}

/// Accetta connessioni su `listener` finché `stop` non diventa `true`.
pub async fn run_listener(listener: TcpListener, tls: Option<TlsAcceptor>, app: Router, mut stop: watch::Receiver<bool>) {
    loop {
        let (tcp, addr) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            },
            _ = stop.changed() => if *stop.borrow() { break } else { continue },
        };
        let app = app.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            match tls {
                Some(acc) => {
                    let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(15), acc.accept(tcp)).await else {
                        return;
                    };
                    let fp = stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .map(|c| kripta_core::identity::fingerprint_der(c.as_ref()));
                    serve_conn(TokioIo::new(stream), app, addr, PeerCert(fp)).await;
                }
                None => serve_conn(TokioIo::new(tcp), app, addr, PeerCert(None)).await,
            }
        });
    }
}
