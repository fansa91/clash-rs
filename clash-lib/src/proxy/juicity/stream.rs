//! A `quinn` bidirectional stream exposed as a single
//! `AsyncRead + AsyncWrite` object for the dispatcher.
//!
//! Same shape as Hysteria2's `HystStream`: the Juicity stream header is
//! consumed / written before the stream reaches the dispatcher, so this
//! is a plain relay, with an optional `prefix` for bytes read past a
//! framed header that must be delivered first.

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct JuicyStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    prefix: Bytes,
}

impl JuicyStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            prefix: Bytes::new(),
        }
    }
}

impl std::fmt::Debug for JuicyStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JuicyStream").finish()
    }
}

impl AsyncRead for JuicyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let n = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix[..n]);
            let _ = this.prefix.split_to(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for JuicyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // quinn's `AsyncWrite` for `SendStream` reports `WriteError`;
        // map it to `io::Error` for the `ProxyStream` contract.
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, buf)
            .map(|r| r.map_err(std::io::Error::other))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

// QUIC-muxed stream, not a raw socket: inherits the `None` capability default.
impl crate::proxy::ProxyStream for JuicyStream {}
