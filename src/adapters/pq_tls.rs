//! Post-quantum P2P channel security (PROTOCOL.md §10).
//!
//! TCP and Circuit Relay v2 connections use libp2p TLS 1.3 (`/tls/1.0.0`) only, and this
//! upgrade refuses any session whose key exchange is not the hybrid X25519MLKEM768. Noise is
//! not offered at all: the security protocol is chosen by unauthenticated multistream-select,
//! so offering a classical alternative would let an active attacker strip TLS and record a
//! classical session to decrypt later.
//!
//! The certificate verification stays libp2p-tls's own; the check runs after the handshake and
//! before any application byte. QUIC uses the same rustls configurations (hybrid first on both
//! sides) but `libp2p-quic` exposes no hook to enforce the group; [`tests`] pins the preference.

use crate::adapters::observability::QtreexoMetrics;
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo};
use libp2p::futures::future::BoxFuture;
use libp2p::futures::{AsyncRead, AsyncWrite, FutureExt};
use libp2p::{PeerId, identity, tls};
use rustls::NamedGroup;
use std::ffi::OsString;
use std::sync::Arc;

/// The only key exchange accepted on TCP and relayed connections.
pub const REQUIRED_KX_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// Environment variable through which rustls's `KeyLogFile` (set by libp2p-tls on every P2P
/// session, QUIC included) dumps session secrets.
pub const TLS_KEY_LOG_ENV: &str = "SSLKEYLOGFILE";

#[derive(Debug, thiserror::Error)]
pub enum PqTlsError {
    #[error(transparent)]
    Tls(#[from] tls::UpgradeError),
    #[error("peer {peer} negotiated {group} key exchange; X25519MLKEM768 is required")]
    ClassicalKeyExchange { peer: PeerId, group: &'static str },
}

/// libp2p TLS that only completes with the hybrid X25519MLKEM768 key exchange.
#[derive(Clone)]
pub struct PqTlsConfig {
    inner: tls::Config,
    metrics: Arc<QtreexoMetrics>,
    transport: &'static str,
}

impl PqTlsConfig {
    /// `transport` labels the handshake metric (`tcp` or `relay`).
    pub fn new(
        keypair: &identity::Keypair,
        metrics: Arc<QtreexoMetrics>,
        transport: &'static str,
    ) -> Result<Self, tls::certificate::GenError> {
        Ok(Self {
            inner: tls::Config::new(keypair)?,
            metrics,
            transport,
        })
    }

    fn admit<C>(
        &self,
        result: Result<(PeerId, tls::TlsStream<C>), tls::UpgradeError>,
    ) -> Result<(PeerId, tls::TlsStream<C>), PqTlsError> {
        let (peer, stream) = match result {
            Ok(ok) => ok,
            Err(e) => {
                self.metrics
                    .record_p2p_secure_handshake(self.transport, "none", "failed");
                return Err(e.into());
            }
        };
        let negotiated = stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name());
        let group = group_label(negotiated);
        if negotiated != Some(REQUIRED_KX_GROUP) {
            self.metrics
                .record_p2p_secure_handshake(self.transport, group, "rejected");
            tracing::warn!(
                %peer,
                transport = self.transport,
                group,
                "refused a P2P session with a classical key exchange (outdated node or downgrade attempt)"
            );
            return Err(PqTlsError::ClassicalKeyExchange { peer, group });
        }
        self.metrics
            .record_p2p_secure_handshake(self.transport, group, "ok");
        Ok((peer, stream))
    }
}

/// Stable metric label of a negotiated group.
pub fn group_label(group: Option<NamedGroup>) -> &'static str {
    match group {
        Some(NamedGroup::X25519MLKEM768) => "X25519MLKEM768",
        Some(NamedGroup::X25519) => "X25519",
        Some(NamedGroup::secp256r1) => "secp256r1",
        Some(NamedGroup::secp384r1) => "secp384r1",
        Some(_) => "other",
        None => "none",
    }
}

/// Refuses to build the P2P stack while `SSLKEYLOGFILE` is set: libp2p-tls installs rustls's
/// `KeyLogFile`, which would write the secrets of every session to that file in plain text.
pub fn check_no_tls_key_log(value: Option<OsString>) -> Result<(), String> {
    match value {
        Some(path) => Err(format!(
            "{TLS_KEY_LOG_ENV} is set ({}): it would dump the secrets of every P2P TLS session; \
             unset it to start the node",
            path.to_string_lossy()
        )),
        None => Ok(()),
    }
}

impl UpgradeInfo for PqTlsConfig {
    type Info = <tls::Config as UpgradeInfo>::Info;
    type InfoIter = <tls::Config as UpgradeInfo>::InfoIter;

    fn protocol_info(&self) -> Self::InfoIter {
        self.inner.protocol_info()
    }
}

impl<C> InboundConnectionUpgrade<C> for PqTlsConfig
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = (PeerId, tls::TlsStream<C>);
    type Error = PqTlsError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        async move {
            let result = self.inner.clone().upgrade_inbound(socket, info).await;
            self.admit(result)
        }
        .boxed()
    }
}

impl<C> OutboundConnectionUpgrade<C> for PqTlsConfig
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = (PeerId, tls::TlsStream<C>);
    type Error = PqTlsError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        async move {
            let result = self.inner.clone().upgrade_outbound(socket, info).await;
            self.admit(result)
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use std::net::{IpAddr, Ipv4Addr};

    fn metrics() -> Arc<QtreexoMetrics> {
        Arc::new(QtreexoMetrics::from_global())
    }

    /// QUIC has no enforcement hook: this pins the hybrid group first in the very rustls
    /// configurations `libp2p-quic` builds, so a dependency upgrade that drops it fails CI.
    #[test]
    fn libp2p_tls_configs_prefer_the_hybrid_group() {
        let kp = identity::Keypair::generate_ed25519();
        let client = tls::make_client_config(&kp, None).unwrap();
        let server = tls::make_server_config(&kp).unwrap();
        assert_eq!(
            client.crypto_provider().kx_groups[0].name(),
            REQUIRED_KX_GROUP
        );
        assert_eq!(
            server.crypto_provider().kx_groups[0].name(),
            REQUIRED_KX_GROUP
        );
    }

    #[test]
    fn key_log_env_blocks_the_p2p_stack() {
        assert!(check_no_tls_key_log(None).is_ok());
        let err = check_no_tls_key_log(Some("/tmp/keys.log".into())).unwrap_err();
        assert!(err.contains(TLS_KEY_LOG_ENV) && err.contains("/tmp/keys.log"));
    }

    #[test]
    fn group_labels_are_stable() {
        assert_eq!(
            group_label(Some(NamedGroup::X25519MLKEM768)),
            "X25519MLKEM768"
        );
        assert_eq!(group_label(Some(NamedGroup::X25519)), "X25519");
        assert_eq!(group_label(Some(NamedGroup::secp256r1)), "secp256r1");
        assert_eq!(group_label(Some(NamedGroup::secp384r1)), "secp384r1");
        assert_eq!(group_label(Some(NamedGroup::MLKEM768)), "other");
        assert_eq!(group_label(None), "none");
    }

    #[derive(Debug)]
    struct AcceptAnyServer;

    impl ServerCertVerifier for AcceptAnyServer {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::ED25519,
                SignatureScheme::ECDSA_NISTP256_SHA256,
            ]
        }
    }

    /// Presents the libp2p certificate (its critical extension rules out
    /// `with_client_auth_cert`, which parses it as a WebPKI certificate).
    #[derive(Debug)]
    struct FixedClientCert(Arc<rustls::sign::CertifiedKey>);

    impl rustls::client::ResolvesClientCert for FixedClientCert {
        fn resolve(
            &self,
            _: &[&[u8]],
            _: &[SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
        fn has_certs(&self) -> bool {
            true
        }
    }

    /// A TLS 1.3 client with a valid libp2p certificate whose key exchange is limited to
    /// `groups` (another implementation, or a downgraded peer).
    fn client_with_groups(
        kp: &identity::Keypair,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> rustls::ClientConfig {
        let (cert, key) = tls::certificate::generate(kp).unwrap();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServer))
            .with_client_cert_resolver(Arc::new(FixedClientCert(Arc::new(
                rustls::sign::CertifiedKey::new(
                    vec![cert],
                    rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&key).unwrap(),
                ),
            ))));
        cfg.alpn_protocols = vec![b"libp2p".to_vec()];
        cfg
    }

    /// Runs a [`PqTlsConfig`] server against a raw rustls client over loopback TCP and returns
    /// the server's verdict.
    async fn server_verdict(client: rustls::ClientConfig) -> Result<PeerId, PqTlsError> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_kp = identity::Keypair::generate_ed25519();
        let server = PqTlsConfig::new(&server_kp, metrics(), "tcp").unwrap();
        let accept = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            server
                .upgrade_inbound(libp2p::tcp::tokio::TcpStream(socket), "/tls/1.0.0")
                .await
                .map(|(peer, _)| peer)
        });
        let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::UNSPECIFIED).into());
        let client_side = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(name, socket)
            .await;
        let verdict = accept.await.unwrap();
        drop(client_side);
        verdict
    }

    #[tokio::test]
    async fn hybrid_peer_is_admitted() {
        let kp = identity::Keypair::generate_ed25519();
        let client = client_with_groups(
            &kp,
            vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        );
        assert_eq!(
            server_verdict(client).await.unwrap(),
            kp.public().to_peer_id()
        );
    }

    #[tokio::test]
    async fn classical_peers_are_refused_after_the_handshake() {
        for (group, label) in [
            (rustls::crypto::aws_lc_rs::kx_group::X25519, "X25519"),
            (rustls::crypto::aws_lc_rs::kx_group::SECP256R1, "secp256r1"),
        ] {
            let kp = identity::Keypair::generate_ed25519();
            match server_verdict(client_with_groups(&kp, vec![group])).await {
                Err(PqTlsError::ClassicalKeyExchange { peer, group }) => {
                    assert_eq!(peer, kp.public().to_peer_id());
                    assert_eq!(group, label);
                }
                other => panic!("{label} peer must be refused, got {:?}", other.map(|_| ())),
            }
        }
    }

    /// The hybrid group is preferred, not merely allowed: a peer offering both ends up hybrid.
    #[tokio::test]
    async fn a_peer_offering_both_groups_negotiates_the_hybrid() {
        let kp = identity::Keypair::generate_ed25519();
        let client = client_with_groups(
            &kp,
            vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519,
                rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            ],
        );
        assert!(server_verdict(client).await.is_ok());
    }
}
