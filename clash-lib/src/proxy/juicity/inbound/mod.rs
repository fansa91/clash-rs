//! Juicity inbound listener — QUIC server (TLS 1.3, ALPN `h3`).
//!
//! Authentication happens once per QUIC connection on a uni stream:
//! `[VER=0x00][TYPE=0x00][UUID 16][TOKEN 32]`; the token is recomputed
//! with the TUIC `GenToken` (TLS export keying material, label = raw UUID
//! bytes, context = password). Failure closes the connection with
//! `AuthenticationFailed` (`0xfffffff1`). The auth stream is then kept
//! open and read for `UnderlayAuth` records (native UDP rendezvous).
//!
//! TCP and stream-UDP arrive on QUIC bi-streams, each starting with
//! `[network][SOCKS5-style address]`.
//!
//! Native (underlay) UDP shares the same UDP port as QUIC. quinn owns
//! the socket, so a demultiplexing [`AsyncUdpSocket`] wrapper peels
//! non-QUIC packets off before quinn sees them: every QUIC packet has
//! bit `0x40` or `0x80` set in its first byte, while underlay packets
//! start with a salt whose first two bytes are `0x00` by construction.
//! This is a best-effort heuristic — a malformed underlay packet whose
//! salt does not start with two zero bytes is dropped as QUIC garbage
//! instead of being decrypted.
//!
//! Users: the Go server's `users` map is `uuid -> password`, so here
//! `InboundUser.name` is the UUID string and `InboundUser.password` is
//! the password. The single-user shorthand is the `password` field as
//! `"<uuid>:<password>"`, used only when `users` is empty.

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures::ready;
use quinn::{
    AsyncUdpSocket, Connection, Endpoint, EndpointConfig, Runtime, ServerConfig,
    TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use quinn_proto::crypto::rustls::QuicServerConfig;
use tokio::{
    net::UdpSocket,
    sync::{Mutex, mpsc, watch},
    time::timeout,
};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::{
    Dispatcher,
    app::net::SocketMark,
    common::tls::resolve_server_cert_and_key,
    config::internal::listener::InboundUser,
    proxy::{
        datagram::UdpPacket,
        inbound::InboundHandlerTrait,
        juicity::{
            codec::{
                AUTH_FAILED, AUTH_TIMEOUT, NAT_TIMEOUT, UnderlayAuth,
                fresh_underlay_salt, gen_token, open_underlay_packet,
                read_sealed_udp, read_stream_header, seal_underlay_packet,
            },
            datagram::{NativeDatagramInbound, StreamDatagramInbound},
            stream::JuicyStream,
        },
    },
    session::{Network, Session, SocksAddr, Type},
};

/// How long an `UnderlayAuth` rendezvous entry lives before the first
/// underlay packet claims it (Go: 10 s).
const UNDERLAY_AUTH_TTL: Duration = Duration::from_secs(10);

/// Minimum underlay packet: 32-byte salt + 16-byte AEAD tag + 1 byte.
const MIN_UNDERLAY_LEN: usize = 49;

/// Build a QUIC `ServerConfig` (TLS + h3 ALPN) from optional PEM cert/key.
///
/// When both are `None`, an ephemeral self-signed certificate is used.
fn build_quic_server_config(
    certificate: Option<&str>,
    private_key: Option<&str>,
) -> io::Result<ServerConfig> {
    let (certs, key) =
        resolve_server_cert_and_key(certificate, private_key, "juicity")?;

    let mut tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("juicity TLS config error: {e}"),
            )
        })?;
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server_config: QuicServerConfig =
        tls_config.try_into().map_err(|e| {
            io::Error::other(format!(
                "failed to build juicity QUIC server config: {e}"
            ))
        })?;

    let mut server_config = ServerConfig::with_crypto(Arc::new(quic_server_config));
    if let Some(t) = Arc::get_mut(&mut server_config.transport) {
        // Go server windows (juicity/common/congestion.go).
        t.stream_receive_window(quinn_proto::VarInt::from_u32(2 * 1024 * 1024));
        t.receive_window(quinn_proto::VarInt::from_u32(32 * 1024 * 1024));
        t.max_concurrent_bidi_streams(quinn_proto::VarInt::from_u32(100));
        t.keep_alive_interval(Some(Duration::from_secs(10)));
        t.max_idle_timeout(Some(Duration::from_secs(300).try_into().unwrap()));
    }
    Ok(server_config)
}

/// Build a map from UUID string → password.
///
/// When `users` is empty, the single-user shorthand is parsed from
/// `fallback` as `"<uuid>:<password>"`; a malformed fallback yields an
/// empty map (no one can authenticate).
pub fn build_user_map(
    users: &[InboundUser],
    fallback: &str,
) -> Arc<HashMap<String, String>> {
    let mut map = HashMap::new();
    if users.is_empty() {
        if let Some((uuid, password)) = fallback.split_once(':')
            && Uuid::parse_str(uuid).is_ok()
            && !password.is_empty()
        {
            map.insert(uuid.to_owned(), password.to_owned());
        }
    } else {
        for u in users {
            map.insert(u.name.clone(), u.password.clone());
        }
    }
    Arc::new(map)
}

pub struct InboundOptions {
    pub addr: SocketAddr,
    pub password: String,
    pub certificate: Option<String>,
    pub private_key: Option<String>,
    pub allow_lan: bool,
    pub dispatcher: Arc<Dispatcher>,
    pub fw_mark: Option<SocketMark>,
    pub users_rx: watch::Receiver<Vec<InboundUser>>,
}

/// One in-flight underlay rendezvous entry: destination, PSK, stored-at.
type InflightAuth = (SocksAddr, [u8; 32], Instant);

/// Shared underlay (native UDP) state.
struct UnderlayState {
    /// IV → rendezvous entry. Claimed (and removed) by the first
    /// underlay packet whose salt equals the IV.
    inflight: Mutex<HashMap<[u8; 32], InflightAuth>>,
    /// Client AddrPort → live session.
    sessions: Mutex<HashMap<SocketAddr, UnderlaySession>>,
}

struct UnderlaySession {
    psk: [u8; 32],
    dest: SocksAddr,
    feed_tx: mpsc::Sender<UdpPacket>,
    last_seen: Instant,
}

impl UnderlayState {
    fn new() -> Self {
        Self {
            inflight: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        }
    }
}

pub struct JuicityInbound {
    addr: SocketAddr,
    allow_lan: bool,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<SocketMark>,
    server_config: ServerConfig,
    password: String,
    users_rx: watch::Receiver<Vec<InboundUser>>,
    underlay: Arc<UnderlayState>,
    /// Handover from `listen_tcp` (which owns the bound socket) to
    /// `listen_udp` (which runs the underlay loop): the demuxed
    /// underlay receiver and a clone of the socket for replies.
    underlay_rx_slot: Mutex<Option<mpsc::UnboundedReceiver<(SocketAddr, Bytes)>>>,
    underlay_sock_slot: Mutex<Option<UdpSocket>>,
}

impl Drop for JuicityInbound {
    fn drop(&mut self) {
        warn!("Juicity inbound listener on {} stopped", self.addr);
    }
}

impl JuicityInbound {
    pub fn new(opts: InboundOptions) -> io::Result<Self> {
        let server_config = build_quic_server_config(
            opts.certificate.as_deref(),
            opts.private_key.as_deref(),
        )?;
        Ok(Self {
            addr: opts.addr,
            allow_lan: opts.allow_lan,
            dispatcher: opts.dispatcher,
            fw_mark: opts.fw_mark,
            server_config,
            password: opts.password,
            users_rx: opts.users_rx,
            underlay: Arc::new(UnderlayState::new()),
            underlay_rx_slot: Mutex::new(None),
            underlay_sock_slot: Mutex::new(None),
        })
    }
}

#[async_trait::async_trait]
impl InboundHandlerTrait for JuicityInbound {
    fn handle_tcp(&self) -> bool {
        true // QUIC is our "TCP" listener socket
    }

    fn handle_udp(&self) -> bool {
        true // native underlay UDP shares the QUIC port (demuxed)
    }

    async fn listen_tcp(&self) -> io::Result<()> {
        let std_socket = std::net::UdpSocket::bind(self.addr)?;
        // tokio's `UdpSocket::from_std` rejects blocking sockets.
        std_socket.set_nonblocking(true)?;
        // Plain tokio socket over a clone of the same std socket, used
        // only to send underlay replies (quinn owns the demux socket).
        let underlay_sock = UdpSocket::from_std(std_socket.try_clone()?)?;
        let (underlay_tx, underlay_rx) = mpsc::unbounded_channel();
        let demux = Arc::new(DemuxSocket {
            inner: TokioRuntime.wrap_udp_socket(std_socket)?,
            underlay_tx,
        });
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(self.server_config.clone()),
            demux,
            Arc::new(TokioRuntime),
        )?;
        let local_addr = endpoint.local_addr()?;
        let local_ip = local_addr.ip();

        // The underlay loop needs the endpoint's address only for
        // logging; the demux channel is shared with listen_udp via the
        // slots below.
        {
            let mut slot = self.underlay_rx_slot.lock().await;
            *slot = Some(underlay_rx);
            let mut sock_slot = self.underlay_sock_slot.lock().await;
            *sock_slot = Some(underlay_sock);
        }

        let mut users_rx = self.users_rx.clone();
        let mut user_map =
            build_user_map(&users_rx.borrow_and_update(), &self.password);

        info!("Juicity QUIC listening at: {}", local_addr);

        loop {
            tokio::select! {
                incoming = endpoint.accept() => {
                    let incoming = match incoming {
                        Some(i) => i,
                        None => {
                            warn!("juicity inbound {}: endpoint closed", self.addr);
                            break;
                        }
                    };

                    let conn = match incoming.await {
                        Ok(c) => c,
                        Err(e) => {
                            warn!("juicity inbound {}: accept error: {e}", self.addr);
                            continue;
                        }
                    };

                    let src_addr = conn.remote_address();
                    if !self.allow_lan
                        && !local_ip.is_unspecified()
                        && src_addr.ip() != local_ip
                    {
                        warn!(
                            "juicity inbound {}: connection from {} rejected \
                             (not allowed)",
                            self.addr, src_addr
                        );
                        conn.close(0u32.into(), b"not allowed");
                        continue;
                    }

                    let dispatcher = self.dispatcher.clone();
                    let fw_mark = self.fw_mark;
                    let user_map = Arc::clone(&user_map);
                    let underlay = Arc::clone(&self.underlay);

                    tokio::spawn(async move {
                        handle_connection(
                            conn, src_addr, dispatcher, fw_mark, user_map,
                            underlay,
                        )
                        .await;
                    });
                }

                Ok(()) = users_rx.changed() => {
                    let users = users_rx.borrow_and_update().clone();
                    info!(
                        "juicity inbound {}: user list updated ({} users)",
                        self.addr,
                        users.len()
                    );
                    user_map = build_user_map(&users, &self.password);
                }
            }
        }
        Ok(())
    }

    async fn listen_udp(&self) -> io::Result<()> {
        // Wait for listen_tcp to bind the demux socket and hand over the
        // underlay receiver.
        let mut underlay_rx = loop {
            let mut slot = self.underlay_rx_slot.lock().await;
            if let Some(rx) = slot.take() {
                break rx;
            }
            drop(slot);
            tokio::time::sleep(Duration::from_millis(50)).await;
        };

        // The reply socket is a clone of the bound socket, created in
        // listen_tcp; recover it from the slot as well.
        let underlay_sock = loop {
            let mut slot = self.underlay_sock_slot.lock().await;
            if let Some(s) = slot.take() {
                break s;
            }
            drop(slot);
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let underlay_sock = Arc::new(underlay_sock);

        info!("Juicity underlay UDP listening at: {}", self.addr);
        loop {
            let Some((src, data)) = underlay_rx.recv().await else {
                break;
            };
            let underlay = Arc::clone(&self.underlay);
            let dispatcher = self.dispatcher.clone();
            let fw_mark = self.fw_mark;
            let sock = Arc::clone(&underlay_sock);
            tokio::spawn(async move {
                handle_underlay_packet(
                    underlay, dispatcher, fw_mark, sock, src, data,
                )
                .await;
            });
        }
        Ok(())
    }
}

/// Handle one QUIC connection: authenticate, then relay streams until
/// the connection closes. The auth uni stream is read in a background
/// task for `UnderlayAuth` records.
async fn handle_connection(
    conn: Connection,
    src_addr: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<SocketMark>,
    user_map: Arc<HashMap<String, String>>,
    underlay: Arc<UnderlayState>,
) {
    let (inbound_user, auth_recv) = match authenticate(&conn, &user_map).await {
        Ok(u) => u,
        Err(e) => {
            debug!("juicity inbound auth failed from {src_addr}: {e}");
            return;
        }
    };
    debug!("juicity inbound {src_addr}: authenticated, user={inbound_user:?}");

    // Read UnderlayAuth records until the client closes the stream (old
    // clients EOF it right after auth — that just means "no underlay").
    {
        let underlay = Arc::clone(&underlay);
        let mut auth_recv = auth_recv;
        tokio::spawn(async move {
            loop {
                match UnderlayAuth::read_from(&mut auth_recv).await {
                    Ok(auth) => {
                        let mut inflight = underlay.inflight.lock().await;
                        inflight.insert(
                            auth.iv,
                            (auth.target, auth.psk, Instant::now()),
                        );
                        debug!(
                            "juicity inbound {src_addr}: underlay auth registered"
                        );
                    }
                    Err(e) => {
                        debug!("juicity inbound {src_addr}: auth stream ended: {e}");
                        break;
                    }
                }
            }
        });
    }

    loop {
        let bi = conn.accept_bi().await;
        match bi {
            Ok((send, recv)) => {
                let dispatcher = dispatcher.clone();
                let inbound_user = inbound_user.clone();
                tokio::spawn(async move {
                    handle_bi_stream(
                        send,
                        recv,
                        src_addr,
                        dispatcher,
                        fw_mark,
                        inbound_user,
                    )
                    .await;
                });
            }
            Err(e) => {
                debug!("juicity inbound {src_addr}: connection closed: {e}");
                break;
            }
        }
    }
}

/// Authenticate a connection: read the 50-byte auth record from the first
/// uni stream, verify the token, and return the user UUID plus the auth
/// stream's receive half (kept open for `UnderlayAuth` records).
///
/// On failure the connection is closed with `AuthenticationFailed`.
async fn authenticate(
    conn: &Connection,
    user_map: &HashMap<String, String>,
) -> anyhow::Result<(Option<String>, quinn::RecvStream)> {
    let mut recv = timeout(AUTH_TIMEOUT, conn.accept_uni())
        .await
        .map_err(|_| anyhow::anyhow!("auth stream timed out"))??;

    let mut head = [0u8; 50];
    timeout(AUTH_TIMEOUT, recv.read_exact(&mut head))
        .await
        .map_err(|_| anyhow::anyhow!("auth read timed out"))??;

    if head[0] != 0x00 || head[1] != 0x00 {
        conn.close(AUTH_FAILED.into(), b"bad auth version/type");
        return Err(anyhow::anyhow!("bad auth version/type"));
    }
    let uuid_bytes: [u8; 16] = head[2..18].try_into().expect("uuid is 16 bytes");
    let token: [u8; 32] = head[18..50].try_into().expect("token is 32 bytes");

    let uuid = Uuid::from_bytes(uuid_bytes);
    let password = match user_map.get(&uuid.to_string()) {
        Some(p) => p.clone(),
        None => {
            conn.close(AUTH_FAILED.into(), b"unknown user");
            return Err(anyhow::anyhow!("unknown user {uuid}"));
        }
    };

    let expected = gen_token(conn, &uuid, password.as_bytes())
        .map_err(|e| anyhow::anyhow!("token generation failed: {e}"))?;
    // Constant-time compare.
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(token.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        conn.close(AUTH_FAILED.into(), b"bad token");
        return Err(anyhow::anyhow!("bad token for user {uuid}"));
    }

    Ok((Some(uuid.to_string()), recv))
}

/// Handle one QUIC bi-stream: read the stream header, then dispatch as
/// TCP or stream-UDP.
async fn handle_bi_stream(
    send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    src_addr: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<SocketMark>,
    inbound_user: Option<String>,
) {
    let (network, dest) = match read_stream_header(&mut recv).await {
        Ok(h) => h,
        Err(e) => {
            debug!("juicity inbound {src_addr}: failed to read stream header: {e}");
            return;
        }
    };

    match network {
        crate::proxy::juicity::NETWORK_TCP => {
            debug!(
                "juicity inbound TCP: src={src_addr} dest={dest} \
                 user={inbound_user:?}"
            );
            let stream = JuicyStream::new(send, recv);
            let sess = Session {
                network: Network::Tcp,
                typ: Type::Juicity,
                source: src_addr,
                so_mark: fw_mark,
                destination: dest,
                inbound_user,
                ..Default::default()
            };
            dispatcher.dispatch_stream(sess, Box::new(stream)).await;
        }
        crate::proxy::juicity::NETWORK_UDP => {
            // Read the first sealed datagram now: it fixes the session
            // destination (and handles the Go client's double-header
            // first datagram — the stream header was already consumed
            // above, so the sealed packet follows directly).
            let first = match read_sealed_udp(&mut recv).await {
                Ok((addr, data)) => UdpPacket {
                    data: data.to_vec(),
                    src_addr: SocksAddr::Ip(src_addr),
                    dst_addr: addr,
                    inbound_user: inbound_user.clone(),
                },
                Err(e) => {
                    debug!(
                        "juicity inbound {src_addr}: stream-udp first packet \
                         failed: {e}"
                    );
                    return;
                }
            };
            let dest = first.dst_addr.clone();
            debug!(
                "juicity inbound stream-UDP: src={src_addr} dest={dest} \
                 user={inbound_user:?}"
            );
            let datagram = StreamDatagramInbound::new(first, recv, send, src_addr);
            let sess = Session {
                network: Network::Udp,
                typ: Type::Juicity,
                source: src_addr,
                so_mark: fw_mark,
                destination: dest,
                inbound_user,
                ..Default::default()
            };
            let _ = dispatcher.dispatch_datagram(sess, Box::new(datagram)).await;
        }
        other => {
            debug!("juicity inbound {src_addr}: unknown network byte {other}");
        }
    }
}

/// Handle one demuxed underlay packet.
async fn handle_underlay_packet(
    underlay: Arc<UnderlayState>,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<SocketMark>,
    sock: Arc<UdpSocket>,
    src: SocketAddr,
    data: Bytes,
) {
    if data.len() < MIN_UNDERLAY_LEN {
        return;
    }
    let salt: [u8; 32] = data[..32].try_into().expect("salt is 32 bytes");

    // Existing session for this client address?
    {
        let mut sessions = underlay.sessions.lock().await;
        if let Some(sess) = sessions.get_mut(&src) {
            sess.last_seen = Instant::now();
            let psk = sess.psk;
            let dest = sess.dest.clone();
            let feed_tx = sess.feed_tx.clone();
            drop(sessions);
            match open_underlay_packet(&psk, &data) {
                Ok(plain) => {
                    let pkt = UdpPacket {
                        data: plain,
                        src_addr: SocksAddr::Ip(src),
                        dst_addr: dest,
                        inbound_user: None,
                    };
                    if feed_tx.send(pkt).await.is_err() {
                        // Dispatched session ended; drop ours too.
                        underlay.sessions.lock().await.remove(&src);
                    }
                }
                Err(e) => {
                    debug!("juicity underlay {src}: decrypt failed: {e}");
                }
            }
            return;
        }
    }

    // New session: the salt must be a claimed IV from an UnderlayAuth
    // record (unlike the Go server, the first packet IS decrypted here).
    let (dest, psk) = {
        let mut inflight = underlay.inflight.lock().await;
        match inflight.remove(&salt) {
            Some((dest, psk, stored_at)) => {
                if stored_at.elapsed() > UNDERLAY_AUTH_TTL {
                    debug!("juicity underlay {src}: expired auth IV");
                    return;
                }
                (dest, psk)
            }
            None => {
                debug!("juicity underlay {src}: no auth for IV, dropping");
                return;
            }
        }
    };

    let plain = match open_underlay_packet(&psk, &data) {
        Ok(p) => p,
        Err(e) => {
            debug!("juicity underlay {src}: first-packet decrypt failed: {e}");
            return;
        }
    };

    // Dispatch a new datagram session through the dispatcher.
    let (feed_tx, feed_rx) = mpsc::channel::<UdpPacket>(64);
    let (reply_tx, mut reply_rx) = mpsc::channel::<UdpPacket>(32);
    let first = UdpPacket {
        data: plain,
        src_addr: SocksAddr::Ip(src),
        dst_addr: dest.clone(),
        inbound_user: None,
    };
    let datagram = NativeDatagramInbound::new(first, feed_rx, reply_tx);
    let sess = Session {
        network: Network::Udp,
        typ: Type::Juicity,
        source: src,
        so_mark: fw_mark,
        destination: dest.clone(),
        inbound_user: None,
        ..Default::default()
    };
    let _ = dispatcher.dispatch_datagram(sess, Box::new(datagram)).await;

    underlay.sessions.lock().await.insert(
        src,
        UnderlaySession {
            psk,
            dest,
            feed_tx,
            last_seen: Instant::now(),
        },
    );

    // Reply loop: encrypt each reply with a fresh salt and send it back
    // to the client address.
    let underlay2 = Arc::clone(&underlay);
    tokio::spawn(async move {
        while let Some(pkt) = reply_rx.recv().await {
            let salt = fresh_underlay_salt();
            let sealed = match seal_underlay_packet(&psk, &salt, &pkt.data) {
                Ok(s) => s,
                Err(e) => {
                    warn!("juicity underlay {src}: seal failed: {e}");
                    continue;
                }
            };
            if sock.send_to(&sealed, src).await.is_err() {
                break;
            }
        }
        underlay2.sessions.lock().await.remove(&src);
    });

    // Reap idle sessions (3 min NAT timeout, Go parity).
    let underlay3 = Arc::clone(&underlay);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let mut sessions = underlay3.sessions.lock().await;
            sessions.retain(|_, s| s.last_seen.elapsed() < NAT_TIMEOUT);
            if !sessions.contains_key(&src) {
                break;
            }
        }
    });
}

/// A UDP socket that splits QUIC packets (forwarded to quinn) from
/// underlay packets (queued for the underlay loop).
///
/// QUIC packets always have bit `0x40` (short header) or `0x80` (long
/// header) set in the first byte; underlay packets start with a salt
/// whose first two bytes are `0x00` by construction.
struct DemuxSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    underlay_tx: mpsc::UnboundedSender<(SocketAddr, Bytes)>,
}

impl std::fmt::Debug for DemuxSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

fn is_underlay_packet(seg: &[u8]) -> bool {
    seg.len() >= MIN_UNDERLAY_LEN && seg[0] == 0 && seg[1] == 0
}

impl AsyncUdpSocket for DemuxSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(self.inner.poll_recv(cx, bufs, meta))?;

        let mut valid = 0;
        for i in 0..n {
            let total_len = meta[i].len;
            let stride = meta[i].stride;
            let mut read = 0;
            let mut write = 0;
            while read < total_len {
                let seg_len = stride.min(total_len - read);
                if seg_len == 0 {
                    break;
                }
                if is_underlay_packet(&bufs[i][read..read + seg_len]) {
                    let data =
                        Bytes::copy_from_slice(&bufs[i][read..read + seg_len]);
                    let _ = self.underlay_tx.send((meta[i].addr, data));
                } else {
                    if write != read {
                        bufs[i].copy_within(read..read + seg_len, write);
                    }
                    write += seg_len;
                }
                read += seg_len;
            }
            if write > 0 {
                if i != valid {
                    meta[valid] = meta[i];
                    bufs.swap(i, valid);
                }
                meta[valid].len = write;
                meta[valid].stride = stride;
                valid += 1;
            }
        }
        Poll::Ready(Ok(valid))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}
