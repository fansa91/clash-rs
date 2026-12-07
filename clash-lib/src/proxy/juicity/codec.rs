//! Juicity wire codec.
//!
//! Wire format follows the Go reference (`juicity/juicity` via
//! `daeuniverse/outbound` `protocol/juicity` + `protocol/trojanc` +
//! `protocol/tuic`): it is NOT the format on the old public spec page.
//!
//! - Auth (once per QUIC connection, on one uni stream, kept open):
//!   `[VER=0x00][TYPE=0x00][UUID 16 bytes][TOKEN 32 bytes]`.
//!   Token = TUIC `GenToken`: TLS keying-material export with
//!   label = raw UUID bytes, context = password bytes, 32 bytes out.
//! - Per-stream header (TCP and stream-UDP, client -> server):
//!   `[network: 1 byte (1 = TCP, 3 = UDP)][trojanc Metadata]` where
//!   Metadata is SOCKS5-style: ATYP `1` = IPv4, `3` = domain,
//!   `4` = IPv6, followed by the address and a big-endian u16 port.
//!   (This is exactly `SocksAddr::write_buf` / `SocksAddr::read_from`.)
//! - Stream UDP datagram (`SealUDP`): `[Metadata][u16 BE length][payload]`
//!   (no network byte — the stream header already carried it).
//! - Underlay UDP: Shadowsocks UDP AEAD, cipher `chacha20-poly1305`,
//!   wire `[salt 32][ciphertext || tag 16]`, nonce all-zero, subkey =
//!   HKDF-SHA1(master key = PSK, salt = salt, info =
//!   `"juicity-reused-info"`, 32 bytes out).

use bytes::{BufMut, Bytes, BytesMut};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;

use crate::session::SocksAddr;

/// Juicity protocol version byte.
pub const VERSION: u8 = 0x00;
/// Command type: authenticate.
pub const CMD_AUTHENTICATE: u8 = 0x00;
/// Network byte: TCP.
pub const NETWORK_TCP: u8 = 1;
/// Network byte: UDP.
pub const NETWORK_UDP: u8 = 3;
/// QUIC application error code for auth failure (TUIC `AuthenticationFailed`).
pub const AUTH_FAILED: u32 = 0xffff_fff1;
/// Auth must complete within this long (Go `AuthenticateTimeout`).
pub const AUTH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// UDP NAT timeout (Go `DefaultNatTimeout`).
pub const NAT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
/// Underlay salt / IV length (also the AEAD salt length).
pub const UNDERLAY_SALT_LEN: usize = 32;
/// Underlay PSK length (also the AEAD key length).
pub const UNDERLAY_KEY_LEN: usize = 32;
/// HKDF info string for the underlay subkey (Go `JuicityReusedInfo`).
pub const UNDERLAY_INFO: &[u8] = b"juicity-reused-info";

/// TUIC `GenToken`: export 32 bytes of TLS keying material, label =
/// raw UUID bytes, context = password bytes (RFC 5705).
pub fn gen_token(
    conn: &quinn::Connection,
    uuid: &Uuid,
    password: &[u8],
) -> std::io::Result<[u8; 32]> {
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid.as_bytes(), password)
        .map_err(|e| {
            std::io::Error::other(format!("export keying material: {e:?}"))
        })?;
    Ok(token)
}

/// Constant-time equality for 32-byte tokens.
pub fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Go `GenerateCertChainHash` (`juicity/common/utils.go`): iterative
/// SHA-256 over the DER chain, leaf first:
/// `h0 = sha256(cert0)`, `hi = sha256(h(i-1) || sha256(cert_i))`.
pub fn cert_chain_hash(certs: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut chain: Option<[u8; 32]> = None;
    for cert in certs {
        let cert_hash = Sha256::digest(cert);
        chain = Some(match chain {
            None => cert_hash.into(),
            Some(prev) => {
                let mut h = Sha256::new();
                h.update(prev);
                h.update(cert_hash);
                h.finalize().into()
            }
        });
    }
    chain.unwrap_or([0u8; 32])
}

/// Decode a `pinned-certchain-sha256` value. Go tries base64url, then
/// base64 standard, then hex, in that order.
pub fn decode_pinned_hash(value: &str) -> Option<[u8; 32]> {
    use base64::Engine;
    for engine in [
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(value.trim())
            && bytes.len() == 32
        {
            return Some(bytes.try_into().unwrap());
        }
    }
    if let Ok(bytes) = hex::decode(value.trim())
        && bytes.len() == 32
    {
        return Some(bytes.try_into().unwrap());
    }
    None
}

/// Encode a per-stream header: `[network][Metadata]`.
pub fn encode_stream_header(network: u8, dest: &SocksAddr) -> Bytes {
    let mut buf = BytesMut::with_capacity(1 + dest.size());
    buf.put_u8(network);
    dest.write_buf(&mut buf);
    buf.freeze()
}

/// Read a per-stream header from a QUIC receive stream.
pub async fn read_stream_header(
    recv: &mut quinn::RecvStream,
) -> std::io::Result<(u8, SocksAddr)> {
    let mut network = [0u8; 1];
    // quinn::RecvStream has an inherent `read_exact` returning
    // `ReadExactError`, not `io::Error`.
    recv.read_exact(&mut network)
        .await
        .map_err(std::io::Error::other)?;
    let dest = SocksAddr::read_from(recv).await?;
    Ok((network[0], dest))
}

/// Encode one stream-UDP datagram (`SealUDP`):
/// `[Metadata][u16 BE length][payload]`.
pub fn seal_udp(dest: &SocksAddr, payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(dest.size() + 2 + payload.len());
    dest.write_buf(&mut buf);
    buf.put_u16(payload.len() as u16);
    buf.put_slice(payload);
    buf.freeze()
}

/// Read one stream-UDP datagram: `[Metadata][u16 BE length][payload]`.
/// Returns the source address embedded in the datagram and the payload.
/// A payload larger than the caller's buffer is truncated the way Go
/// does (`ReadFrom` discards the excess).
pub async fn read_sealed_udp(
    recv: &mut quinn::RecvStream,
) -> std::io::Result<(SocksAddr, Bytes)> {
    let addr = SocksAddr::read_from(recv).await?;
    let mut len_buf = [0u8; 2];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(std::io::Error::other)?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload)
        .await
        .map_err(std::io::Error::other)?;
    Ok((addr, Bytes::from(payload)))
}

/// An underlay-auth record, sent on the auth uni stream:
/// `[IV 32][PSK 32][Metadata]` (no network byte, no length prefix).
#[derive(Debug, Clone)]
pub struct UnderlayAuth {
    pub iv: [u8; UNDERLAY_SALT_LEN],
    pub psk: [u8; UNDERLAY_KEY_LEN],
    pub target: SocksAddr,
}

impl UnderlayAuth {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(64 + self.target.size());
        buf.put_slice(&self.iv);
        buf.put_slice(&self.psk);
        self.target.write_buf(&mut buf);
        buf.freeze()
    }

    pub async fn read_from<R: AsyncRead + Unpin>(
        r: &mut R,
    ) -> std::io::Result<Self> {
        let mut iv = [0u8; UNDERLAY_SALT_LEN];
        r.read_exact(&mut iv).await?;
        let mut psk = [0u8; UNDERLAY_KEY_LEN];
        r.read_exact(&mut psk).await?;
        let target = SocksAddr::read_from(r).await?;
        Ok(Self { iv, psk, target })
    }
}

/// Derive the underlay AEAD subkey: HKDF-SHA1, info
/// `"juicity-reused-info"`, 32 bytes out.
pub fn underlay_subkey(psk: &[u8], salt: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha1>::new(Some(salt), psk);
    let mut subkey = [0u8; 32];
    hk.expand(UNDERLAY_INFO, &mut subkey)
        .expect("hkdf expand with 32-byte output cannot fail");
    subkey
}

/// Seal one underlay UDP packet: `[salt 32][AEAD ciphertext || tag]`.
/// Nonce is 12 zero bytes, no AAD (Shadowsocks UDP AEAD).
pub fn seal_underlay_packet(
    psk: &[u8],
    salt: &[u8; UNDERLAY_SALT_LEN],
    plaintext: &[u8],
) -> std::io::Result<Vec<u8>> {
    let subkey = underlay_subkey(psk, salt);
    let cipher =
        ChaCha20Poly1305::new_from_slice(&subkey).map_err(std::io::Error::other)?;
    let ciphertext = cipher
        .encrypt(
            &chacha20poly1305::Nonce::default(),
            Payload {
                msg: plaintext,
                aad: &[],
            },
        )
        .map_err(std::io::Error::other)?;
    let mut out = Vec::with_capacity(UNDERLAY_SALT_LEN + ciphertext.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open one underlay UDP packet. Returns the plaintext payload.
pub fn open_underlay_packet(psk: &[u8], packet: &[u8]) -> std::io::Result<Vec<u8>> {
    if packet.len() < UNDERLAY_SALT_LEN + 16 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "underlay packet too short",
        ));
    }
    let (salt, ciphertext) = packet.split_at(UNDERLAY_SALT_LEN);
    let subkey = underlay_subkey(psk, salt);
    let cipher =
        ChaCha20Poly1305::new_from_slice(&subkey).map_err(std::io::Error::other)?;
    cipher
        .decrypt(
            &chacha20poly1305::Nonce::default(),
            Payload {
                msg: ciphertext,
                aad: &[],
            },
        )
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// A fresh random underlay salt with the first two bytes zero
/// (so the packet can never be mistaken for a QUIC packet).
pub fn fresh_underlay_salt() -> [u8; UNDERLAY_SALT_LEN] {
    let mut salt: [u8; UNDERLAY_SALT_LEN] = rand::random();
    salt[0] = 0;
    salt[1] = 0;
    salt
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::IoSliceMut,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
    };

    use quinn::{
        AsyncUdpSocket, UdpPoller,
        udp::{RecvMeta, Transmit},
    };
    use tokio::io::ReadBuf;

    fn v4(port: u16) -> SocksAddr {
        SocksAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), port))
    }

    fn v6(port: u16) -> SocksAddr {
        SocksAddr::Ip(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            port,
        ))
    }

    #[test]
    fn stream_header_ipv4_roundtrip() {
        let dest = v4(53);
        let header = encode_stream_header(NETWORK_TCP, &dest);
        // [network=1][ATYP=1][1.2.3.4][port BE]
        assert_eq!(&header[..], &[1, 1, 1, 2, 3, 4, 0, 53]);
        let parsed = SocksAddr::peek_read(&header[1..]).unwrap();
        assert_eq!(parsed, dest);
    }

    #[test]
    fn stream_header_ipv6_roundtrip() {
        let dest = v6(443);
        let header = encode_stream_header(NETWORK_UDP, &dest);
        assert_eq!(header[0], NETWORK_UDP);
        assert_eq!(header[1], 4);
        assert_eq!(header.len(), 1 + 19);
        let parsed = SocksAddr::peek_read(&header[1..]).unwrap();
        assert_eq!(parsed, dest);
    }

    #[test]
    fn stream_header_domain_roundtrip() {
        let dest = SocksAddr::Domain("example.com".to_string(), 8080);
        let header = encode_stream_header(NETWORK_TCP, &dest);
        assert_eq!(&header[..2], &[1, 3]);
        assert_eq!(header[2], 11);
        assert_eq!(&header[3..14], b"example.com");
        assert_eq!(u16::from_be_bytes([header[14], header[15]]), 8080);
        let parsed = SocksAddr::peek_read(&header[1..]).unwrap();
        assert_eq!(parsed, dest);
    }

    #[test]
    fn seal_udp_roundtrip() {
        let dest = v4(53);
        let sealed = seal_udp(&dest, b"hello");
        // [ATYP=1][1.2.3.4][port][len=5][hello]
        assert_eq!(&sealed[..9], &[1, 1, 2, 3, 4, 0, 53, 0, 5]);
        assert_eq!(&sealed[9..], b"hello");
        let parsed = SocksAddr::peek_read(&sealed[..]).unwrap();
        assert_eq!(parsed, dest);
    }

    #[test]
    fn cert_chain_hash_single() {
        use sha2::{Digest, Sha256};
        let cert = b"fake-cert-der";
        let expected: [u8; 32] = Sha256::digest(cert).into();
        assert_eq!(cert_chain_hash(&[cert.as_slice()]), expected);
    }

    #[test]
    fn cert_chain_hash_two_certs() {
        use sha2::{Digest, Sha256};
        let c0 = b"cert-zero";
        let c1 = b"cert-one";
        let h0: [u8; 32] = Sha256::digest(c0).into();
        let h1: [u8; 32] = Sha256::digest(c1).into();
        let mut h = Sha256::new();
        h.update(h0);
        h.update(h1);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(cert_chain_hash(&[c0.as_slice(), c1.as_slice()]), expected);
    }

    #[test]
    fn decode_pinned_hash_formats() {
        use base64::Engine;
        let raw = [7u8; 32];
        let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        assert_eq!(decode_pinned_hash(&b64url), Some(raw));
        let b64std = base64::engine::general_purpose::STANDARD.encode(raw);
        assert_eq!(decode_pinned_hash(&b64std), Some(raw));
        assert_eq!(decode_pinned_hash(&hex::encode(raw)), Some(raw));
        assert_eq!(decode_pinned_hash("not-a-hash"), None);
    }

    #[test]
    fn underlay_aead_roundtrip() {
        let psk = [0x42u8; 32];
        let salt = fresh_underlay_salt();
        assert_eq!(&salt[..2], &[0, 0]);
        let sealed = seal_underlay_packet(&psk, &salt, b"dns-query").unwrap();
        assert_eq!(sealed.len(), 32 + 9 + 16);
        assert_eq!(&sealed[..32], &salt);
        let opened = open_underlay_packet(&psk, &sealed).unwrap();
        assert_eq!(&opened, b"dns-query");
        // Wrong key must fail.
        assert!(open_underlay_packet(&[0x43u8; 32], &sealed).is_err());
        // Tampered ciphertext must fail.
        let mut bad = sealed.clone();
        bad[40] ^= 1;
        assert!(open_underlay_packet(&psk, &bad).is_err());
    }

    #[test]
    fn underlay_subkey_is_hkdf_sha1() {
        // Cross-check against a hand-rolled HKDF-SHA1 (extract/expand)
        // so a crate-version change cannot silently change the wire.
        use hmac::{Hmac, Mac};
        use sha1::Sha1;
        let psk = b"test-psk";
        let salt = [0x11u8; 32];
        let prk = {
            let mut mac = Hmac::<Sha1>::new_from_slice(&salt).unwrap();
            mac.update(psk);
            mac.finalize().into_bytes()
        };
        // HKDF-Expand with SHA1 needs two 20-byte blocks for 32 bytes:
        // T(1) = HMAC(prk, info || 0x01), T(2) = HMAC(prk, T(1) || info
        // || 0x02); OKM = T(1) || T(2)[..12].
        let mut okm = [0u8; 32];
        let t1 = {
            let mut mac = Hmac::<Sha1>::new_from_slice(&prk).unwrap();
            mac.update(UNDERLAY_INFO);
            mac.update(&[0x01]);
            mac.finalize().into_bytes()
        };
        okm[..20].copy_from_slice(&t1);
        {
            let mut mac = Hmac::<Sha1>::new_from_slice(&prk).unwrap();
            mac.update(&t1);
            mac.update(UNDERLAY_INFO);
            mac.update(&[0x02]);
            let t2 = mac.finalize().into_bytes();
            okm[20..].copy_from_slice(&t2[..12]);
        }
        assert_eq!(underlay_subkey(psk, &salt), okm);
    }

    /// `GenToken` round-trip over a real in-process QUIC connection:
    /// client and server export the same keying material for the same
    /// (uuid, password), and a different password gives a different
    /// token.
    ///
    /// The endpoints run over [`ConnectedUdpSocket`] (connected UDP
    /// sockets) instead of quinn's default unconnected socket: this
    /// sandbox returns EPERM for `sendmsg` with a destination on an
    /// unconnected UDP socket (verified with strace: quinn's Initial
    /// never leaves the machine), while connected sends work — the
    /// same reason quic-go (connected sockets per connection) works
    /// here. The TLS handshake and keying-material export under test
    /// are identical either way.
    #[tokio::test(flavor = "multi_thread")]
    async fn gen_token_roundtrip_over_quic() {
        crate::setup_default_crypto_provider();
        use quinn::{
            ClientConfig, Endpoint, EndpointConfig, ServerConfig, TokioRuntime,
        };
        use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};

        use crate::common::tls::{
            DefaultTlsVerifier, build_tls_client_config, resolve_server_cert_and_key,
        };

        let (certs, key) =
            resolve_server_cert_and_key(None, None, "juicity-test").unwrap();
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_srv: QuicServerConfig = tls.try_into().unwrap();
        let server_config = ServerConfig::with_crypto(Arc::new(quic_srv));

        let verifier = Arc::new(DefaultTlsVerifier::new(None, true));
        let mut client_tls = build_tls_client_config(verifier, None, None).unwrap();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_cli: QuicClientConfig = client_tls.try_into().unwrap();
        let client_config = ClientConfig::new(Arc::new(quic_cli));

        // Two connected UDP sockets, one per endpoint (single peer
        // each side in this test).
        let server_std: std::net::UdpSocket =
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server_std.local_addr().unwrap();
        let client_std: std::net::UdpSocket =
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_addr = client_std.local_addr().unwrap();
        server_std.connect(client_addr).unwrap();
        client_std.connect(server_addr).unwrap();
        // tokio requires non-blocking sockets for `from_std`.
        server_std.set_nonblocking(true).unwrap();
        client_std.set_nonblocking(true).unwrap();
        let server_sock = Arc::new(ConnectedUdpSocket::new(
            tokio::net::UdpSocket::from_std(server_std).unwrap(),
            client_addr,
        ));
        let client_sock = Arc::new(ConnectedUdpSocket::new(
            tokio::net::UdpSocket::from_std(client_std).unwrap(),
            server_addr,
        ));

        let server_ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_config),
            server_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        let mut client_ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            client_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        client_ep.set_default_client_config(client_config);

        let server_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.unwrap();
            incoming.await.unwrap()
        });
        let client_conn = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client_ep.connect(server_addr, "localhost").unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let server_conn = server_task.await.unwrap();

        let uuid = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let password = b"secret";
        let client_token = gen_token(&client_conn, &uuid, password).unwrap();
        let mut server_token = [0u8; 32];
        server_conn
            .export_keying_material(&mut server_token, uuid.as_bytes(), password)
            .unwrap();
        assert_eq!(client_token, server_token);
        assert_ne!(
            client_token,
            gen_token(&client_conn, &uuid, b"wrong").unwrap()
        );
    }

    /// A quinn [`AsyncUdpSocket`] over a *connected* UDP socket
    /// (test-only, see `gen_token_roundtrip_over_quic`): sends use
    /// `send` (no destination) instead of `sendmsg` with a
    /// destination, which this sandbox rejects with EPERM. No ECN
    /// marking and no GSO segmentation — quinn is told the socket
    /// carries one segment per transmit (the `max_transmit_segments`
    /// default).
    #[derive(Debug)]
    struct ConnectedUdpSocket {
        sock: Arc<tokio::net::UdpSocket>,
        peer: SocketAddr,
    }

    impl ConnectedUdpSocket {
        fn new(sock: tokio::net::UdpSocket, peer: SocketAddr) -> Self {
            Self {
                sock: Arc::new(sock),
                peer,
            }
        }
    }

    #[derive(Debug)]
    struct ConnectedPoller {
        sock: Arc<tokio::net::UdpSocket>,
    }

    impl quinn::UdpPoller for ConnectedPoller {
        fn poll_writable(
            self: Pin<&mut Self>,
            cx: &mut Context,
        ) -> Poll<std::io::Result<()>> {
            self.sock.poll_send_ready(cx)
        }
    }

    impl AsyncUdpSocket for ConnectedUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(ConnectedPoller {
                sock: Arc::clone(&self.sock),
            })
        }

        fn try_send(&self, transmit: &Transmit) -> std::io::Result<()> {
            // The socket is connected to the only peer; ignore the
            // transmit destination (it must equal `self.peer`).
            debug_assert_eq!(transmit.destination, self.peer);
            self.sock.try_send(&transmit.contents).map(|_| ())
        }

        fn poll_recv(
            &self,
            cx: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<std::io::Result<usize>> {
            let mut buf = ReadBuf::new(&mut bufs[0]);
            match self.sock.poll_recv(cx, &mut buf) {
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len();
                    meta[0].addr = self.peer;
                    meta[0].len = n;
                    meta[0].stride = n;
                    meta[0].ecn = None;
                    meta[0].dst_ip = None;
                    Poll::Ready(Ok(1))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }

        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            self.sock.local_addr()
        }

        fn may_fragment(&self) -> bool {
            false
        }
    }

    /// Underlay AEAD vector produced by the Go reference stack
    /// (golang.org/x/crypto v0.33.0, same HKDF-SHA1 + ChaCha20-Poly1305
    /// construction): fixed PSK/salt/plaintext, so the Rust seal must
    /// byte-match Go's output.
    #[test]
    fn underlay_aead_go_vector() {
        let psk = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let mut salt = [0xffu8; 32];
        salt[0] = 0;
        salt[1] = 0;
        let plain = b"hello-juicity";
        let expected_subkey = hex::decode(
            "a8cfaeecdad87caf84e66ae2517fa4fcda17be6c7c6d854989f5b3d14f8ec33b",
        )
        .unwrap();
        assert_eq!(
            underlay_subkey(&psk, &salt).as_slice(),
            expected_subkey.as_slice()
        );
        let expected_wire = hex::decode(
            "0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
             9f50ef6803ac80b3813e539df119d4178261739ba4535d87f41aa1db81",
        )
        .unwrap();
        let sealed = seal_underlay_packet(&psk, &salt, plain).unwrap();
        assert_eq!(sealed, expected_wire);
        assert_eq!(
            open_underlay_packet(&psk, &expected_wire).unwrap(),
            plain.to_vec()
        );
    }
}
