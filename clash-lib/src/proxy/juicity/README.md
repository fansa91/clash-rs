# Juicity

Juicity inbound + outbound for clash-rs, following the Go reference
implementation (juicity/juicity) — not the outdated spec page at
thedocumentation.org.

## Protocol (Go wire format)

- QUIC + TLS 1.3, ALPN `h3`. Server `max_open_incoming_streams = 100`.
- Auth once per QUIC connection on a uni stream kept open for the
  connection's life: `[VER=0x00][TYPE=0x00][UUID 16 raw][TOKEN 32]`.
  TOKEN is the TUIC `GenToken`: TLS export keying material, label =
  raw UUID bytes, context = password bytes. Failure closes the
  connection with `AuthenticationFailed` (`0xfffffff1`).
- TCP / stream-UDP over QUIC bi-streams, each starting with
  `[network: 1 byte][SOCKS5-style address]` (`1` = TCP, `3` = UDP).
- Stream UDP (default): datagrams framed as
  `[address][u16 BE length][payload]`; the first datagram on a client
  stream is preceded by the stream header (Go client's double-header
  quirk), which the server consumes before the first sealed packet.
- Native (underlay) UDP: plain UDP to the server port, Shadowsocks-AEAD
  `chacha20-poly1305`, HKDF-SHA1 with info `"juicity-reused-info"`.
  A session is rendezvoused by an `UnderlayAuth` record
  (`[IV 32][PSK 32][address]`) on the auth uni stream; the first
  underlay packet's salt must equal the IV (TTL 10 s).

## Outbound

```yaml
proxies:
  - name: juicity
    type: juicity
    server: example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000000
    password: your-password
    sni: example.com
    # allow-insecure: false
    # pinned-certchain-sha256: <base64url | base64 | hex>
    # congestion-control: bbr   # bbr (default) | cubic | new_reno
    # udp-relay-mode: stream    # stream (default) | native
```

## Inbound

```yaml
listeners:
  - name: juicity-in
    type: juicity
    port: 443
    # Single user shorthand (used only when `users` is empty):
    password: "00000000-0000-0000-0000-000000000000:your-password"
    # certificate: /path/to/cert.pem
    # private_key: /path/to/key.pem
    # users:
    #   - name: 00000000-0000-0000-0000-000000000000  # UUID string
    #     password: your-password
```

Users encoding: the Go server's `users` map is `uuid -> password`, so
here `name` is the UUID string and `password` is the password. The
single-user `password` field is `"<uuid>:<password>"`.

## Limitations

- Underlay (native) UDP shares the QUIC port through a demultiplexing
  socket: packets whose first two bytes are `0x00` are treated as
  underlay, everything else as QUIC. A malformed underlay packet whose
  salt does not start with two zero bytes is dropped instead of being
  decrypted. This heuristic is best-effort; stream UDP is the reliable
  default.
- Unlike the Go server, the first underlay packet **is** decrypted
  correctly here (the Go snapshot forwards it to the target still
  encrypted — a bug in that snapshot, not copied).
- Inbound underlay sessions go through the dispatcher (rules apply),
  rather than dialling the target directly as the Go server does.
