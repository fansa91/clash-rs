//! Juicity outbound (client).
//!
//! Direct-quinn implementation (like Hysteria2, not wind-tuic):
//! one QUIC connection per server, authenticated once with the TUIC
//! `GenToken` over a uni stream that is kept open for the life of the
//! connection (later `UnderlayAuth` records go down the same stream).
//! TCP runs over QUIC bi-streams; UDP defaults to stream mode
//! (bi-stream per datagram session) and can opt into native underlay
//! UDP via `udp-relay-mode: native`.

use std::{
    net::SocketAddr,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use quinn::{ClientConfig, TokioRuntime, crypto::rustls::QuicClientConfig};
use quinn_proto::{
    TransportConfig,
    congestion::{BbrConfig, ControllerFactory, CubicConfig, NewRenoConfig},
};
use tokio::sync::Mutex;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::{
    app::{
        dispatcher::{
            BoxedInstrumentedDatagram, BoxedInstrumentedStream,
            InstrumentedDatagram, InstrumentedDatagramWrapper,
            InstrumentedStreamWrapper,
        },
        dns::ThreadSafeDNSResolver,
    },
    common::tls::{DefaultTlsVerifier, build_tls_client_config},
    proxy::{
        ConnectorType, DialWithConnector, OutboundHandler, OutboundType,
        PlainProxyAPIResponse,
        juicity::{
            codec::{
                AUTH_TIMEOUT, NETWORK_TCP, UnderlayAuth, cert_chain_hash,
                encode_stream_header, gen_token,
            },
            datagram::{NativeDatagramOutbound, StreamDatagramOutbound},
            stream::JuicyStream,
        },
        utils::new_udp_socket,
    },
    session::{Session, SocksAddr},
};

use erased_serde::Serialize as ErasedSerialize;
use std::collections::HashMap;

/// QUIC congestion control. Go maps every value to BBR in the
/// reference outbound, but quinn-proto has real implementations for
/// all three, so Juicity honours the configured value here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionControl {
    #[default]
    Bbr,
    Cubic,
    NewReno,
}

impl From<&str> for CongestionControl {
    fn from(s: &str) -> Self {
        if s.eq_ignore_ascii_case("cubic") {
            Self::Cubic
        } else if s.eq_ignore_ascii_case("new_reno")
            || s.eq_ignore_ascii_case("newreno")
        {
            Self::NewReno
        } else {
            Self::Bbr
        }
    }
}

impl CongestionControl {
    fn factory(self) -> Arc<dyn ControllerFactory + Send + Sync> {
        match self {
            Self::Bbr => Arc::new(BbrConfig::default()),
            Self::Cubic => Arc::new(CubicConfig::default()),
            Self::NewReno => Arc::new(NewRenoConfig::default()),
        }
    }
}

/// UDP relay mode for `connect_datagram`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UdpRelayMode {
    /// UDP over QUIC bi-streams (default).
    #[default]
    Stream,
    /// Native underlay UDP (Shadowsocks-AEAD over the QUIC socket).
    Native,
}

impl From<&str> for UdpRelayMode {
    fn from(s: &str) -> Self {
        if s.eq_ignore_ascii_case("native") {
            Self::Native
        } else {
            Self::Stream
        }
    }
}

#[derive(Debug, Clone)]
pub struct HandlerOptions {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub ip: Option<String>,
    pub uuid: Uuid,
    pub password: String,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
    pub pinned_certchain_sha256: Option<[u8; 32]>,
    pub congestion_control: CongestionControl,
    pub udp_relay_mode: UdpRelayMode,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
}

/// Certificate verifier for `pinned-certchain-sha256`: skips PKI
/// verification (like Go's `InsecureSkipVerify` + `VerifyPeerCertificate`)
/// and only checks the iterative SHA-256 chain hash
/// (`GenerateCertChainHash`).
#[derive(Debug)]
struct PinnedChainVerifier {
    expected: [u8; 32],
}

impl rustls::client::danger::ServerCertVerifier for PinnedChainVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let mut chain: Vec<&[u8]> = Vec::with_capacity(intermediates.len() + 1);
        chain.push(end_entity.as_ref());
        for cert in intermediates {
            chain.push(cert.as_ref());
        }
        let hash = cert_chain_hash(&chain);
        if crate::proxy::juicity::codec::ct_eq(&hash, &self.expected) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "juicity pinned cert chain hash mismatch: got {}, \
                 want {}",
                hex::encode(hash),
                hex::encode(self.expected),
            )))
        }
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
        // Pinned-chain verification does not rely on signature schemes.
        vec![]
    }
}

/// One authenticated QUIC connection to a Juicity server.
struct JuicityConnection {
    conn: quinn::Connection,
    server_addr: SocketAddr,
    /// The auth uni stream, kept open; `UnderlayAuth` records are
    /// written to it under this lock.
    auth_send: Mutex<quinn::SendStream>,
    /// Streams opened on this connection (server limit is 100).
    streams_opened: AtomicU64,
}

impl JuicityConnection {
    async fn send_underlay_auth(&self, auth: &UnderlayAuth) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let mut send = self.auth_send.lock().await;
        send.write_all(&auth.encode()).await?;
        send.flush().await?;
        Ok(())
    }
}

pub struct Handler {
    opts: HandlerOptions,
    client_config: quinn::ClientConfig,
    ep_config: quinn::EndpointConfig,
    conn: Mutex<Option<Arc<JuicityConnection>>>,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JuicityHandler")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions) -> std::io::Result<Self> {
        let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
            match opts.pinned_certchain_sha256 {
                Some(expected) => Arc::new(PinnedChainVerifier { expected }),
                None => {
                    Arc::new(DefaultTlsVerifier::new(None, opts.skip_cert_verify))
                }
            };
        let mut tls_config = build_tls_client_config(
            verifier,
            opts.tls_cert.as_deref(),
            opts.tls_key.as_deref(),
        )
        .map_err(|e| std::io::Error::new(e.kind(), format!("juicity TLS: {e}")))?;
        tls_config.alpn_protocols = if opts.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            opts.alpn.iter().map(|a| a.as_bytes().to_vec()).collect()
        };

        let mut transport = TransportConfig::default();
        // Go client windows (tuic/common/congestion.go).
        transport
            .stream_receive_window(quinn_proto::VarInt::from_u32(2 * 1024 * 1024));
        transport.receive_window(quinn_proto::VarInt::from_u32(32 * 1024 * 1024));
        transport.keep_alive_interval(Some(Duration::from_secs(5)));
        transport
            .max_idle_timeout(Some(Duration::from_secs(300).try_into().unwrap()));
        transport.congestion_controller_factory(opts.congestion_control.factory());

        let quic_config: QuicClientConfig =
            tls_config.try_into().map_err(std::io::Error::other)?;
        let mut client_config = ClientConfig::new(Arc::new(quic_config));
        client_config.transport_config(Arc::new(transport));

        Ok(Self {
            opts,
            client_config,
            ep_config: quinn::EndpointConfig::default(),
            conn: Mutex::new(None),
        })
    }

    fn server_name(&self) -> String {
        self.opts
            .sni
            .clone()
            .unwrap_or_else(|| self.opts.server.clone())
    }

    async fn resolve_server(
        &self,
        resolver: &ThreadSafeDNSResolver,
    ) -> std::io::Result<SocketAddr> {
        if let Some(ip) = &self.opts.ip {
            if let Ok(addr) = ip.parse::<SocketAddr>() {
                return Ok(addr);
            }
            if let Ok(ip) = ip.parse::<std::net::IpAddr>() {
                return Ok(SocketAddr::new(ip, self.opts.port));
            }
        }
        match SocksAddr::from_str(&format!(
            "{}:{}",
            self.opts.server, self.opts.port
        )) {
            Ok(SocksAddr::Ip(addr)) => Ok(addr),
            Ok(SocksAddr::Domain(host, port)) => {
                let ip = resolver
                    .resolve(&host, false)
                    .await
                    .map_err(std::io::Error::other)?
                    .ok_or_else(|| {
                        std::io::Error::other(format!(
                            "juicity: resolve {host} failed"
                        ))
                    })?;
                Ok(SocketAddr::new(ip, port))
            }
            Err(e) => Err(std::io::Error::other(e)),
        }
    }

    async fn get_connection(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<Arc<JuicityConnection>> {
        {
            let guard = self.conn.lock().await;
            if let Some(c) = guard.as_ref() {
                let alive = c.conn.close_reason().is_none();
                let streams = c.streams_opened.load(Ordering::Relaxed);
                if alive && streams < 90 {
                    return Ok(c.clone());
                }
            }
        }

        let server_addr = self.resolve_server(&resolver).await?;
        let socket = new_udp_socket(
            None,
            sess.iface.as_ref(),
            sess.so_mark,
            Some(server_addr),
        )
        .await?;
        let mut ep = quinn::Endpoint::new(
            self.ep_config.clone(),
            None,
            socket.into_std()?,
            Arc::new(TokioRuntime),
        )
        .map_err(std::io::Error::other)?;
        ep.set_default_client_config(self.client_config.clone());

        let connecting = ep
            .connect(server_addr, &self.server_name())
            .map_err(std::io::Error::other)?;
        let conn = tokio::time::timeout(Duration::from_secs(8), connecting)
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "juicity QUIC handshake timed out",
                )
            })?
            .map_err(std::io::Error::other);
        let conn = conn?;

        // Authenticate once per connection (TUIC GenToken).
        let token =
            gen_token(&conn, &self.opts.uuid, self.opts.password.as_bytes())?;
        let mut auth = [0u8; 50];
        auth[0] = super::codec::VERSION;
        auth[1] = super::codec::CMD_AUTHENTICATE;
        auth[2..18].copy_from_slice(self.opts.uuid.as_bytes());
        auth[18..50].copy_from_slice(&token);
        let auth_send = tokio::time::timeout(AUTH_TIMEOUT, conn.open_uni())
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "juicity auth stream timed out",
                )
            })?
            .map_err(std::io::Error::other);
        let mut auth_send = auth_send?;
        {
            use tokio::io::AsyncWriteExt;
            auth_send.write_all(&auth).await?;
            auth_send.flush().await?;
        }

        let jc = Arc::new(JuicityConnection {
            conn,
            server_addr,
            auth_send: Mutex::new(auth_send),
            streams_opened: AtomicU64::new(0),
        });
        *self.conn.lock().await = Some(jc.clone());
        debug!("juicity {}: QUIC connected + authenticated", self.opts.name);
        Ok(jc)
    }

    /// Open a bi-stream, reconnecting once if the cached connection
    /// is dead or out of streams.
    async fn open_bi(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<(
        Arc<JuicityConnection>,
        quinn::SendStream,
        quinn::RecvStream,
    )> {
        let jc = self.get_connection(sess, resolver.clone()).await?;
        match jc.conn.open_bi().await {
            Ok((send, recv)) => {
                jc.streams_opened.fetch_add(1, Ordering::Relaxed);
                Ok((jc, send, recv))
            }
            Err(e) => {
                warn!(
                    "juicity {}: open_bi failed ({e}), reconnecting",
                    self.opts.name
                );
                *self.conn.lock().await = None;
                let jc = self.get_connection(sess, resolver).await?;
                let (send, recv) =
                    jc.conn.open_bi().await.map_err(std::io::Error::other)?;
                jc.streams_opened.fetch_add(1, Ordering::Relaxed);
                Ok((jc, send, recv))
            }
        }
    }

    async fn dial_underlay(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<(Arc<JuicityConnection>, [u8; 32], [u8; 32])> {
        let jc = self.get_connection(sess, resolver).await?;
        let mut iv: [u8; 32] = rand::random();
        iv[0] = 0;
        iv[1] = 0;
        let psk: [u8; 32] = rand::random();
        let auth = UnderlayAuth {
            iv,
            psk,
            target: sess.destination.clone(),
        };
        jc.send_underlay_auth(&auth).await?;
        Ok((jc, iv, psk))
    }
}

impl DialWithConnector for Handler {}

#[async_trait::async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(self.opts.server.as_str())
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Juicity
    }

    async fn support_udp(&self) -> bool {
        true
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::Tcp
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<BoxedInstrumentedStream> {
        let (_jc, mut send, recv) = self.open_bi(sess, resolver).await?;
        // Write the stream header eagerly (Go flushes it after 100 ms
        // for the same reason: the server can parse it even if the
        // caller does not write promptly).
        {
            let header = encode_stream_header(NETWORK_TCP, &sess.destination);
            send.write_all(&header)
                .await
                .map_err(std::io::Error::other)?;
        }
        Ok(Box::new(InstrumentedStreamWrapper::new(
            Box::new(JuicyStream::new(send, recv)) as crate::proxy::AnyStream,
        )))
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<BoxedInstrumentedDatagram> {
        match self.opts.udp_relay_mode {
            UdpRelayMode::Native => {
                let (jc, iv, psk) =
                    self.dial_underlay(sess, resolver.clone()).await?;
                let socket = new_udp_socket(
                    None,
                    sess.iface.as_ref(),
                    sess.so_mark,
                    Some(jc.server_addr),
                )
                .await?;
                let datagram = NativeDatagramOutbound::new(
                    Arc::new(socket),
                    jc.server_addr,
                    psk,
                    iv,
                    sess.destination.clone(),
                );
                let s = InstrumentedDatagramWrapper::new(datagram);
                s.append_to_chain(self.name()).await;
                Ok(Box::new(s))
            }
            UdpRelayMode::Stream => {
                let (_jc, send, recv) = self.open_bi(sess, resolver).await?;
                let datagram = StreamDatagramOutbound::new(
                    send,
                    recv,
                    sess.destination.clone(),
                );
                let s = InstrumentedDatagramWrapper::new(datagram);
                s.append_to_chain(self.name()).await;
                Ok(Box::new(s))
            }
        }
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait::async_trait]
impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        if let Some(sni) = self.opts.sni.as_ref() {
            m.insert("sni".to_owned(), Box::new(sni.clone()) as _);
        }
        if self.opts.skip_cert_verify {
            m.insert("skip-cert-verify".to_owned(), Box::new(true) as _);
        }
        if !self.opts.alpn.is_empty() {
            m.insert("alpn".to_owned(), Box::new(self.opts.alpn.clone()) as _);
        }
        m
    }
}
