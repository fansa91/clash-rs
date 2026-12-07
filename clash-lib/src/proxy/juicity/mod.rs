//! Juicity proxy protocol (QUIC + TLS 1.3, ALPN `h3`).
//!
//! Wire format follows the Go reference implementation
//! (juicity/juicity), not the outdated public spec page:
//!
//! * One QUIC connection per server; authentication happens once per
//!   connection on a dedicated uni stream kept open for the connection's
//!   life: `[VER=0x00][TYPE=0x00][UUID 16 raw][TOKEN 32]`, where TOKEN is
//!   the TUIC `GenToken` — TLS export keying material with label = raw
//!   UUID bytes and context = password bytes.
//! * TCP and stream-UDP run over QUIC bi-streams. Each stream starts
//!   with `[network: 1 byte][SOCKS5-style address]` (`1` = TCP,
//!   `3` = UDP), then plain payload (TCP) or `SealUDP` datagrams
//!   (`[address][u16 BE length][payload]`) for UDP.
//! * Native (underlay) UDP is plain UDP to the server port, encrypted
//!   with Shadowsocks-AEAD `chacha20-poly1305` (HKDF-SHA1, info
//!   `"juicity-reused-info"`), rendezvoused through an `UnderlayAuth`
//!   record on the auth uni stream.

pub mod codec;
pub mod datagram;
pub mod inbound;
pub mod outbound;
pub mod stream;

pub use codec::{NETWORK_TCP, NETWORK_UDP};
pub use outbound::{Handler, HandlerOptions};
