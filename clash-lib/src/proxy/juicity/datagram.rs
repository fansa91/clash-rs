//! Juicity datagram (UDP) implementations.
//!
//! Stream UDP: one QUIC bi-stream per datagram session, datagrams
//! framed as `SealUDP` (`[Metadata][u16 BE length][payload]`). The
//! first datagram on a client stream is preceded by the stream header
//! `[network=3][Metadata]` — the Go client's `PacketConn.WriteTo`
//! double-header quirk, mirrored here so the Go server (and this
//! server) can parse the stream header on first read.
//!
//! Native (underlay) UDP: plain UDP to the server's UDP port,
//! Shadowsocks-AEAD `chacha20-poly1305` (see `codec`).

use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use futures::{Sink, SinkExt, Stream};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, mpsc},
};
use tokio_util::sync::PollSender;
use tracing::{debug, warn};

use crate::{
    common::errors::new_io_error, proxy::datagram::UdpPacket, session::SocksAddr,
};

use super::codec::{
    NETWORK_UDP, UNDERLAY_SALT_LEN, encode_stream_header, fresh_underlay_salt,
    open_underlay_packet, read_sealed_udp, seal_udp, seal_underlay_packet,
};

// ---------------------------------------------------------------------------
// Stream UDP — outbound
// ---------------------------------------------------------------------------

/// Client-side stream-UDP datagram: one QUIC bi-stream per session.
#[derive(Debug)]
pub struct StreamDatagramOutbound {
    send_tx: PollSender<UdpPacket>,
    recv_rx: mpsc::Receiver<UdpPacket>,
}

impl StreamDatagramOutbound {
    pub fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        first_dest: SocksAddr,
    ) -> Self {
        let (send_tx, send_rx) = mpsc::channel::<UdpPacket>(32);
        let (recv_tx, recv_rx) = mpsc::channel::<UdpPacket>(32);

        tokio::spawn(async move {
            let mut send_rx = send_rx;
            let mut send = send;
            let mut first = true;
            while let Some(pkt) = send_rx.recv().await {
                let sealed = seal_udp(&pkt.dst_addr, &pkt.data);
                let frame: Bytes = if first {
                    first = false;
                    let header = encode_stream_header(NETWORK_UDP, &pkt.dst_addr);
                    let mut buf =
                        BytesMut::with_capacity(header.len() + sealed.len());
                    buf.extend_from_slice(&header);
                    buf.extend_from_slice(&sealed);
                    buf.freeze()
                } else {
                    sealed
                };
                if send.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = send.finish();
        });

        tokio::spawn(async move {
            let mut recv = recv;
            loop {
                match read_sealed_udp(&mut recv).await {
                    Ok((addr, data)) => {
                        let pkt = UdpPacket {
                            data: data.to_vec(),
                            src_addr: addr,
                            dst_addr: first_dest.clone(),
                            inbound_user: None,
                        };
                        if recv_tx.send(pkt).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!("juicity stream-udp recv ended: {e}");
                        break;
                    }
                }
            }
        });

        Self {
            send_tx: PollSender::new(send_tx),
            recv_rx,
        }
    }
}

impl Sink<UdpPacket> for StreamDatagramOutbound {
    type Error = std::io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_ready_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn start_send(
        mut self: Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        self.send_tx
            .start_send_unpin(item)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_flush_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_close_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }
}

impl Stream for StreamDatagramOutbound {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.recv_rx.poll_recv(cx)
    }
}

// ---------------------------------------------------------------------------
// Stream UDP — inbound (server side of one bi-stream)
// ---------------------------------------------------------------------------

/// Server-side stream-UDP datagram for one QUIC bi-stream. Replies are
/// always single-header `SealUDP` (the Go server never prepends a
/// stream header on replies).
#[derive(Debug)]
pub struct StreamDatagramInbound {
    recv_rx: mpsc::Receiver<UdpPacket>,
    send_tx: PollSender<UdpPacket>,
}

impl StreamDatagramInbound {
    /// `first` is the first sealed packet already read from the stream
    /// (needed to learn the destination before dispatching); `recv` is
    /// the stream's receive half, `send` its send half.
    pub fn new(
        first: UdpPacket,
        recv: quinn::RecvStream,
        send: quinn::SendStream,
        src_addr: SocketAddr,
    ) -> Self {
        let (recv_tx, recv_rx) = mpsc::channel::<UdpPacket>(64);
        let (send_tx, send_rx) = mpsc::channel::<UdpPacket>(32);

        tokio::spawn(async move {
            let _ = recv_tx.send(first).await;
            let mut recv = recv;
            loop {
                match read_sealed_udp(&mut recv).await {
                    Ok((addr, data)) => {
                        // The sealed address is the datagram's destination;
                        // the source is the QUIC client.
                        let pkt = UdpPacket {
                            data: data.to_vec(),
                            src_addr: SocksAddr::Ip(src_addr),
                            dst_addr: addr,
                            inbound_user: None,
                        };
                        if recv_tx.send(pkt).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!("juicity inbound stream-udp {src_addr}: ended: {e}");
                        break;
                    }
                }
            }
        });

        tokio::spawn(async move {
            let mut send_rx = send_rx;
            let mut send = send;
            while let Some(pkt) = send_rx.recv().await {
                // Reply address is the upstream source (where the
                // packet came from); `dst_addr` here is the client.
                let frame = seal_udp(&pkt.src_addr, &pkt.data);
                if send.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = send.finish();
        });

        Self {
            recv_rx,
            send_tx: PollSender::new(send_tx),
        }
    }
}

impl Sink<UdpPacket> for StreamDatagramInbound {
    type Error = std::io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_ready_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn start_send(
        mut self: Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        self.send_tx
            .start_send_unpin(item)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_flush_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_close_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }
}

impl Stream for StreamDatagramInbound {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.recv_rx.poll_recv(cx)
    }
}

// ---------------------------------------------------------------------------
// Native (underlay) UDP — outbound
// ---------------------------------------------------------------------------

/// Client-side underlay-UDP datagram: plain UDP to the server, one
/// session per target. The first packet uses the IV from the
/// `UnderlayAuth` record as its salt; later packets use fresh salts.
#[derive(Debug)]
pub struct NativeDatagramOutbound {
    send_tx: PollSender<UdpPacket>,
    recv_rx: mpsc::Receiver<UdpPacket>,
}

impl NativeDatagramOutbound {
    pub fn new(
        socket: Arc<UdpSocket>,
        server: SocketAddr,
        psk: [u8; 32],
        first_iv: [u8; UNDERLAY_SALT_LEN],
        target: SocksAddr,
    ) -> Self {
        let (send_tx, send_rx) = mpsc::channel::<UdpPacket>(32);
        let (recv_tx, recv_rx) = mpsc::channel::<UdpPacket>(32);

        {
            let socket = Arc::clone(&socket);
            let target_send = target.clone();
            tokio::spawn(async move {
                let mut send_rx = send_rx;
                let first_iv = Mutex::new(Some(first_iv));
                while let Some(pkt) = send_rx.recv().await {
                    if pkt.dst_addr != target_send {
                        warn!(
                            "juicity native udp: dropping packet for unexpected \
                             target {} (session target {})",
                            pkt.dst_addr, target_send
                        );
                        continue;
                    }
                    let salt = match first_iv.lock().await.take() {
                        Some(iv) => iv,
                        None => fresh_underlay_salt(),
                    };
                    let sealed = match seal_underlay_packet(&psk, &salt, &pkt.data) {
                        Ok(s) => s,
                        Err(e) => {
                            warn!("juicity native udp seal failed: {e}");
                            continue;
                        }
                    };
                    if socket.send_to(&sealed, server).await.is_err() {
                        break;
                    }
                }
            });
        }

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                match socket.recv_from(&mut buf).await {
                    Ok((n, _from)) => match open_underlay_packet(&psk, &buf[..n]) {
                        Ok(data) => {
                            let pkt = UdpPacket {
                                data,
                                src_addr: target.clone(),
                                dst_addr: target.clone(),
                                inbound_user: None,
                            };
                            if recv_tx.send(pkt).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            debug!("juicity native udp: bad packet: {e}");
                        }
                    },
                    Err(e) => {
                        debug!("juicity native udp recv ended: {e}");
                        break;
                    }
                }
            }
        });

        Self {
            send_tx: PollSender::new(send_tx),
            recv_rx,
        }
    }
}

impl Sink<UdpPacket> for NativeDatagramOutbound {
    type Error = std::io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_ready_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn start_send(
        mut self: Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        self.send_tx
            .start_send_unpin(item)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_flush_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_close_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }
}

impl Stream for NativeDatagramOutbound {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.recv_rx.poll_recv(cx)
    }
}

// ---------------------------------------------------------------------------
// Native (underlay) UDP — inbound (server side of one client AddrPort)
// ---------------------------------------------------------------------------

/// Server-side underlay datagram for one client `AddrPort`. Packets
/// arrive from the underlay loop via `feed_rx`; replies are pushed to
/// `reply_tx`, where the underlay loop encrypts and sends them back to
/// the client. The dispatcher dials the target (from the
/// `UnderlayAuth` record) through the normal routing rules.
#[derive(Debug)]
pub struct NativeDatagramInbound {
    recv_rx: mpsc::Receiver<UdpPacket>,
    send_tx: PollSender<UdpPacket>,
}

impl NativeDatagramInbound {
    pub fn new(
        first: UdpPacket,
        feed_rx: mpsc::Receiver<UdpPacket>,
        reply_tx: mpsc::Sender<UdpPacket>,
    ) -> Self {
        let (recv_tx, recv_rx) = mpsc::channel::<UdpPacket>(64);
        // Seed the stream with the first packet, then forward the feed.
        tokio::spawn(async move {
            let _ = recv_tx.send(first).await;
            let mut feed_rx = feed_rx;
            while let Some(pkt) = feed_rx.recv().await {
                if recv_tx.send(pkt).await.is_err() {
                    break;
                }
            }
        });
        Self {
            recv_rx,
            send_tx: PollSender::new(reply_tx),
        }
    }
}

impl Sink<UdpPacket> for NativeDatagramInbound {
    type Error = std::io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_ready_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn start_send(
        mut self: Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        self.send_tx
            .start_send_unpin(item)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_flush_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.send_tx
            .poll_close_unpin(cx)
            .map_err(|v| new_io_error(format!("{v:?}")))
    }
}

impl Stream for NativeDatagramInbound {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.recv_rx.poll_recv(cx)
    }
}
