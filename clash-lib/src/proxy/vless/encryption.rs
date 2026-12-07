//! VLESS Encryption ("vlessenc") client — Xray's post-quantum VLESS layer.
//!
//! Wire spec: Xray-core `proxy/vless/encryption/` (`client.go`, `common.go`,
//! `xor.go`, `server.go`) and mihomo Meta `transport/vless/encryption/`
//! (`enc-client.go`, `enc-common.go`, `enc-factory.go`, `enc-key.go`).
//! See `~/workspace/clash-rs-juicity/VLESS_ENCRYPTION_SPEC.md` for the full
//! spec, including the deliberate subset choices made here:
//!
//! * Record AEAD is ChaCha20-Poly1305 only. Xray's server tries AES-GCM
//!   first and falls back to ChaCha20-Poly1305, so a ChaCha-only client
//!   interops with every Xray/mihomo server.
//! * The full multi-key relay chain (1..=8 static keys) and 0-RTT tickets
//!   are implemented.
//! * UDP datagrams run over the same encrypted VLESS stream as TCP
//!   (see `super::datagram`); nothing travels unencrypted.
//! * Vision + encryption never splices: when encryption is enabled the
//!   Vision stream is built without the TLS-splice flag (Xray sets
//!   `CanSpliceCopy = 3` in that case; see `super::mod::inner_proxy_stream`).

use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use aes::{Aes256, cipher::{Iv, Key, KeyIvInit, StreamCipher}};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf, BytesMut};
use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit, Nonce, Payload},
};
use ctr::Ctr128BE;
use kem::{Decapsulate, Encapsulate, Kem as _, Key as KemKey, KeyExport};
use ml_kem::{EncapsulationKey768, MlKem768};
use rand::{CryptoRng, Rng, RngExt as _};
use tokio::io::{AsyncRead, AsyncWrite, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::time::sleep;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{Error, proxy::AnyStream};

/// Length of an ML-KEM-768 encapsulation key (client static key) in bytes.
const MLKEM768_EK_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext in bytes.
const MLKEM768_CT_LEN: usize = 1088;
/// Length of an X25519 public key in bytes.
const X25519_KEY_LEN: usize = 32;
/// Maximum plaintext bytes per encrypted record (Xray `common.go`).
const MAX_RECORD_PLAINTEXT: usize = 8192;
/// Maximum number of static relay keys in one config string.
const MAX_RELAY_KEYS: usize = 8;

/// Distinguished error text returned by [`EncryptedConn`] reads when a
/// 0-RTT ticket was rejected by the server.
///
/// The ticket is already expired in the shared store at that point, so the
/// next dial (by the application/dispatcher retrying the connection) uses a
/// full 1-RTT handshake. There is no automatic redial here: the rejection
/// only surfaces on the first record read, after the VLESS request has been
/// sent, so the stream cannot be rewound and re-handshaken in place.
pub const NEW_HANDSHAKE_NEEDED: &str = "vless encryption: 0-RTT ticket \
    rejected by server, new handshake needed";

fn io_invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn encode_length(len: usize) -> [u8; 2] {
    [(len >> 8) as u8, len as u8]
}

fn decode_length(b: &[u8]) -> usize {
    ((b[0] as usize) << 8) | (b[1] as usize)
}

/// Xray `EncodeHeader`: `[0x17, 0x03, 0x03, len_hi, len_lo]`, where `len` is
/// the ciphertext length (plaintext + 16 tag bytes).
fn encode_header(out: &mut [u8; 5], ciphertext_len: usize) {
    out[0] = 23;
    out[1] = 3;
    out[2] = 3;
    out[3] = (ciphertext_len >> 8) as u8;
    out[4] = ciphertext_len as u8;
}

/// Xray `DecodeHeader`. The ciphertext length must be 17..=16640
/// (TLS 1.3 max record 16384 + 256, RFC 8446 §5.2). Note mihomo's copy
/// allows up to 17000; the Xray bound is used here.
fn decode_header(h: &[u8; 5]) -> Result<usize, ()> {
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        return Err(());
    }
    let len = ((h[3] as usize) << 8) | (h[4] as usize);
    if !(17..=16640).contains(&len) {
        return Err(());
    }
    Ok(len)
}

// ---------------------------------------------------------------------------
// BLAKE3 key derivation with raw-byte contexts
// ---------------------------------------------------------------------------
//
// Go's `blake3.DeriveKey(ctx_bytes, key_material)` takes the context as
// arbitrary bytes (IVs, public keys, record bytes). The Rust `blake3` crate's
// `derive_key` / `Hasher::new_derive_key` only accept a UTF-8 `&str`
// context, so contexts that are not valid UTF-8 cannot go through them.
// The KDF itself is the published BLAKE3 KDF:
//
// ```text
// context_key = BLAKE3(context, key=IV, flags=DERIVE_KEY_CONTEXT)
// derived     = BLAKE3(key_material, key=context_key,
//                      flags=DERIVE_KEY_MATERIAL)
// ```
//
// `raw_blake3::derive_key_raw` implements the first half with a small,
// spec-faithful BLAKE3 compression/tree implementation (verified against
// the `blake3` crate itself, see tests) and the second half with the
// crate's public `Hasher::new_from_context_key`, which takes the context
// key as raw bytes.
mod raw_blake3 {
    use blake3::hazmat::HasherExt as _;

    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C,
        0x1F83D9AB, 0x5BE0CD19,
    ];
    const MSG_SCHEDULE: [[usize; 16]; 7] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
        [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
        [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
        [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
        [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
        [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
    ];
    const CHUNK_START: u32 = 1;
    const CHUNK_END: u32 = 2;
    const PARENT: u32 = 4;
    const ROOT: u32 = 8;
    const DERIVE_KEY_CONTEXT: u32 = 32;

    #[inline(always)]
    fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(x);
        state[d] = (state[d] ^ state[a]).rotate_right(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(12);
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(y);
        state[d] = (state[d] ^ state[a]).rotate_right(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(7);
    }

    #[inline(always)]
    fn round(state: &mut [u32; 16], msg: &[u32; 16], round: usize) {
        let schedule = MSG_SCHEDULE[round];
        g(state, 0, 4, 8, 12, msg[schedule[0]], msg[schedule[1]]);
        g(state, 1, 5, 9, 13, msg[schedule[2]], msg[schedule[3]]);
        g(state, 2, 6, 10, 14, msg[schedule[4]], msg[schedule[5]]);
        g(state, 3, 7, 11, 15, msg[schedule[6]], msg[schedule[7]]);
        g(state, 0, 5, 10, 15, msg[schedule[8]], msg[schedule[9]]);
        g(state, 1, 6, 11, 12, msg[schedule[10]], msg[schedule[11]]);
        g(state, 2, 7, 8, 13, msg[schedule[12]], msg[schedule[13]]);
        g(state, 3, 4, 9, 14, msg[schedule[14]], msg[schedule[15]]);
    }

    /// One BLAKE3 compression, returning the 32-byte output (first 8 state
    /// words XORed with the next 8). Used for chunk chaining values, parent
    /// chaining values, and the root hash alike.
    fn compress(
        cv: &[u32; 8],
        block: &[u8; 64],
        block_len: u32,
        counter: u64,
        flags: u32,
    ) -> [u8; 32] {
        let mut block_words = [0u32; 16];
        for i in 0..16 {
            block_words[i] = u32::from_le_bytes(
                block[i * 4..i * 4 + 4].try_into().expect("4-byte word"),
            );
        }
        let mut state = [
            cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], IV[0], IV[1],
            IV[2], IV[3], counter as u32, (counter >> 32) as u32, block_len, flags,
        ];
        for r in 0..7 {
            round(&mut state, &block_words, r);
        }
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4]
                .copy_from_slice(&(state[i] ^ state[i + 8]).to_le_bytes());
        }
        out
    }

    fn chunk_output(
        chunk: &[u8],
        counter: u64,
        flags: u32,
        is_root: bool,
    ) -> [u8; 32] {
        let mut cv = IV;
        let nblocks = chunk.chunks(64).len().max(1);
        for i in 0..nblocks {
            let block_slice =
                chunk.get(i * 64..((i + 1) * 64).min(chunk.len())).unwrap_or(&[]);
            let mut block = [0u8; 64];
            block[..block_slice.len()].copy_from_slice(block_slice);
            let mut block_flags = flags;
            if i == 0 {
                block_flags |= CHUNK_START;
            }
            if i + 1 == nblocks {
                block_flags |= CHUNK_END;
                if is_root {
                    block_flags |= ROOT;
                }
            }
            let words = cv;
            cv = words_from_bytes(&compress(
                &words,
                &block,
                block_slice.len() as u32,
                counter,
                block_flags,
            ));
        }
        bytes_from_words(&cv)
    }

    fn words_from_bytes(b: &[u8; 32]) -> [u32; 8] {
        let mut w = [0u32; 8];
        for i in 0..8 {
            w[i] = u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().expect("word"));
        }
        w
    }

    fn bytes_from_words(w: &[u32; 8]) -> [u8; 32] {
        let mut b = [0u8; 32];
        for i in 0..8 {
            b[i * 4..i * 4 + 4].copy_from_slice(&w[i].to_le_bytes());
        }
        b
    }

    /// BLAKE3 hash of `input` with the given mode flags (0 = plain hash).
    /// Verified against `blake3::hash` for flags == 0; see tests.
    pub(super) fn hash_with_flags(input: &[u8], flags: u32) -> [u8; 32] {
        let chunks: Vec<&[u8]> = input.chunks(1024).collect();
        let chunks: Vec<&[u8]> = if chunks.is_empty() {
            vec![&[][..]]
        } else {
            chunks
        };
        if chunks.len() == 1 {
            return chunk_output(chunks[0], 0, flags, true);
        }
        let mut cvs: Vec<[u8; 32]> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| chunk_output(c, i as u64, flags, false))
            .collect();
        while cvs.len() > 1 {
            let mut next = Vec::with_capacity(cvs.len() / 2 + 1);
            let mut i = 0;
            while i < cvs.len() {
                if i + 1 < cvs.len() {
                    let is_root = cvs.len() == 2;
                    let mut block = [0u8; 64];
                    block[..32].copy_from_slice(&cvs[i]);
                    block[32..].copy_from_slice(&cvs[i + 1]);
                    let mut block_flags = flags | PARENT;
                    if is_root {
                        block_flags |= ROOT;
                    }
                    next.push(compress(&IV, &block, 64, 0, block_flags));
                    i += 2;
                } else {
                    next.push(cvs[i]);
                    i += 1;
                }
            }
            cvs = next;
        }
        cvs[0]
    }

    /// `blake3.DeriveKey(context_bytes, key_material)` for arbitrary-byte
    /// contexts. Identical to `blake3::derive_key` when the context happens
    /// to be valid UTF-8 (verified in tests).
    pub(super) fn derive_key_raw(context: &[u8], key_material: &[u8]) -> [u8; 32] {
        let context_key = hash_with_flags(context, DERIVE_KEY_CONTEXT);
        let mut hasher = blake3::Hasher::new_from_context_key(&context_key);
        hasher.update(key_material);
        *hasher.finalize().as_bytes()
    }
}

/// BLAKE3 key derivation with a raw-byte context (Go `blake3.DeriveKey`).
/// `blake3::hash32` in the Go code is the plain `blake3::hash`.
fn derive_key(context: &[u8], key_material: &[u8]) -> [u8; 32] {
    raw_blake3::derive_key_raw(context, key_material)
}

fn hash32(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// AES-256-CTR used for the XOR masking (`NewCTR` in Go `xor.go`):
/// key = BLAKE3-DeriveKey(context "VLESS", key material), IV as given.
fn new_ctr(key_material: &[u8], iv: &[u8; 16]) -> Ctr128BE<Aes256> {
    let key = derive_key(b"VLESS", key_material);
    let key_arr = Key::<Ctr128BE<Aes256>>::try_from(key.as_slice())
        .expect("BLAKE3 key is 32 bytes");
    let iv_arr = Iv::<Ctr128BE<Aes256>>::try_from(iv.as_slice())
        .expect("IV is 16 bytes");
    Ctr128BE::<Aes256>::new(&key_arr, &iv_arr)
}

// ---------------------------------------------------------------------------
// Config parsing (mihomo `enc-factory.go` NewClient)
// ---------------------------------------------------------------------------

/// One configured static key: an X25519 public key (32 bytes) or an
/// ML-KEM-768 encapsulation key (1184 bytes).
#[derive(Clone)]
enum StaticKey {
    X25519([u8; 32]),
    MlKem768(Box<MlKem768Key>),
}

/// ML-KEM-768 static key, boxed: the encapsulation key plus its raw bytes
/// are 1184+ bytes, far larger than the 32-byte X25519 variant.
#[derive(Clone)]
struct MlKem768Key {
    ek: EncapsulationKey768,
    raw: [u8; MLKEM768_EK_LEN],
}

impl StaticKey {
    fn raw_bytes(&self) -> &[u8] {
        match self {
            StaticKey::X25519(b) => b.as_slice(),
            StaticKey::MlKem768(key) => key.raw.as_slice(),
        }
    }

    /// Relay material length: 32 (X25519) or 1088 (ML-KEM-768 ciphertext).
    fn material_len(&self) -> usize {
        match self {
            StaticKey::X25519(_) => X25519_KEY_LEN,
            StaticKey::MlKem768(_) => MLKEM768_CT_LEN,
        }
    }
}

/// Parsed `encryption:` value, shared by every connection of one outbound.
#[derive(Clone)]
struct EncryptionConfig {
    keys: Vec<StaticKey>,
    hash32s: Vec<[u8; 32]>,
    xor_mode: XorMode,
    /// 0 = 1-RTT only (`1rtt`), 1 = 0-RTT tickets enabled (`0rtt`).
    seconds: u32,
    padding_lens: Vec<[i64; 3]>,
    padding_gaps: Vec<[i64; 3]>,
    relays_length: usize,
}

/// XOR mode from the config string: `native` (0), `xorpub` (1), `random` (2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum XorMode {
    Native,
    XorPub,
    Random,
}

/// Parse the mihomo config string
/// `mlkem768x25519plus.<mode>.<rtt>.<keys/padding...>`.
///
/// Returns `Ok(None)` for `""` / `"none"` (no encryption).
fn parse_config(value: &str) -> Result<Option<EncryptionConfig>, String> {
    match value {
        "" | "none" => return Ok(None),
        _ => {}
    }
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return Err(format!(
            "invalid vless encryption value {value:?}: expected \
             mlkem768x25519plus.<mode>.<rtt>.<keys...>"
        ));
    }
    let xor_mode = match parts[1] {
        "native" => XorMode::Native,
        "xorpub" => XorMode::XorPub,
        "random" => XorMode::Random,
        other => {
            return Err(format!(
                "invalid vless encryption mode {other:?} in {value:?} \
                 (expected native, xorpub or random)"
            ));
        }
    };
    let seconds = match parts[2] {
        "1rtt" => 0,
        "0rtt" => 1,
        other => {
            return Err(format!(
                "invalid vless encryption rtt {other:?} in {value:?} \
                 (expected 1rtt or 0rtt)"
            ));
        }
    };
    let mut keys: Vec<StaticKey> = Vec::new();
    let mut paddings: Vec<&str> = Vec::new();
    for seg in &parts[3..] {
        if seg.len() < 20 {
            paddings.push(seg);
            continue;
        }
        let bytes = URL_SAFE_NO_PAD.decode(seg).map_err(|e| {
            format!(
                "invalid vless encryption key in {value:?}: base64url decode \
                 failed: {e}"
            )
        })?;
        match bytes.len() {
            X25519_KEY_LEN => {
                if bytes.iter().all(|&b| b == 0) {
                    return Err(
                        "invalid vless encryption key: all-zero X25519 public \
                         key (Go's ecdh rejects non-contributory keys)"
                            .to_string(),
                    );
                }
                let mut raw = [0u8; X25519_KEY_LEN];
                raw.copy_from_slice(&bytes);
                keys.push(StaticKey::X25519(raw));
            }
            MLKEM768_EK_LEN => {
                let mut raw = [0u8; MLKEM768_EK_LEN];
                raw.copy_from_slice(&bytes);
                let key_arr =
                    KemKey::<EncapsulationKey768>::try_from(raw.as_slice())
                        .map_err(|_| {
                            "invalid vless encryption key: not a valid \
                             ML-KEM-768 encapsulation key"
                                .to_string()
                        })?;
                let ek = EncapsulationKey768::new(&key_arr).map_err(|_| {
                    "invalid vless encryption key: not a valid ML-KEM-768 \
                     encapsulation key"
                        .to_string()
                })?;
                keys.push(StaticKey::MlKem768(Box::new(MlKem768Key {
                    ek, raw,
                })));
            }
            n => {
                return Err(format!(
                    "invalid vless encryption key length {n} (expected 32 \
                     for X25519 or 1184 for ML-KEM-768)"
                ));
            }
        }
    }
    if keys.is_empty() {
        return Err(
            "invalid vless encryption value: no static keys (expected at \
             least one 32-byte X25519 or 1184-byte ML-KEM-768 key)"
                .to_string(),
        );
    }
    if keys.len() > MAX_RELAY_KEYS {
        return Err(format!(
            "invalid vless encryption value: too many relay keys ({} > {})",
            keys.len(),
            MAX_RELAY_KEYS
        ));
    }
    let (padding_lens, padding_gaps) = parse_padding(&paddings.join("."))?;
    let hash32s: Vec<[u8; 32]> =
        keys.iter().map(|k| hash32(k.raw_bytes())).collect();
    let relays_length = keys
        .iter()
        .map(|k| k.material_len() + 32)
        .sum::<usize>()
        - 32;
    Ok(Some(EncryptionConfig {
        keys,
        hash32s,
        xor_mode,
        seconds,
        padding_lens,
        padding_gaps,
        relays_length,
    }))
}

/// Parsed padding tables: (length triples, gap triples).
type PaddingTables = (Vec<[i64; 3]>, Vec<[i64; 3]>);

/// Go `ParsePadding`: segments split by `.`; even indices are length
/// triples `[probability, min, max]`, odd indices are gap triples
/// `[probability, min-ms, max-ms]`.
fn parse_padding(padding: &str) -> Result<PaddingTables, String> {
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len: i64 = 0;
    for (i, seg) in padding.split('.').enumerate() {
        let parts: Vec<&str> = seg.split('-').collect();
        if parts.len() < 3
            || parts[0].is_empty()
            || parts[1].is_empty()
            || parts[2].is_empty()
        {
            return Err(format!(
                "invalid padding length/gap parameter: {seg} \
                 (expected prob-min-max)"
            ));
        }
        let mut y = [0i64; 3];
        for (k, p) in parts.iter().take(3).enumerate() {
            y[k] = p.parse::<i64>().map_err(|_| {
                format!("invalid padding length/gap parameter: {seg}")
            })?;
        }
        if y.iter().any(|&v| v < 0) {
            return Err(format!(
                "invalid padding length/gap parameter: {seg} (negative values \
                 are not allowed)"
            ));
        }
        if i == 0 && (y[0] < 100 || y[1] < 35 || y[2] < 35) {
            return Err(
                "first padding length must not be smaller than 35 \
                 (probability >= 100, min/max >= 35)"
                    .to_string(),
            );
        }
        if i % 2 == 0 {
            lens.push(y);
            max_len += y[1].max(y[2]);
        } else {
            gaps.push(y);
        }
    }
    if max_len > 65553 {
        return Err(
            "total padding length must not be larger than 65553".to_string(),
        );
    }
    Ok((lens, gaps))
}

fn rand_between(rng: &mut impl Rng, from: i64, to: i64) -> i64 {
    if from == to {
        return from;
    }
    let (from, to) = if to < from { (to, from) } else { (from, to) };
    from + rng.random_range(0..(to - from))
}

/// Go `CreatPadding`: roll fresh random lengths/gaps per triple
/// (probability-gated). Returns `(total_length, lens, gaps_ms)`.
///
/// Defaults when nothing is configured (mihomo's
/// `"100-111-1111.75-0-111.50-0-3333"`):
/// lens `[{100,111,1111},{50,0,3333}]`, gaps `[{75,0,111}]`.
fn roll_padding(
    lens_cfg: &[[i64; 3]],
    gaps_cfg: &[[i64; 3]],
    rng: &mut impl Rng,
) -> (usize, Vec<i64>, Vec<i64>) {
    let (lens_cfg, gaps_cfg): (Vec<[i64; 3]>, Vec<[i64; 3]>) =
        if lens_cfg.is_empty() {
            (
                vec![[100, 111, 1111], [50, 0, 3333]],
                vec![[75, 0, 111]],
            )
        } else {
            (lens_cfg.to_vec(), gaps_cfg.to_vec())
        };
    let mut total = 0usize;
    let mut lens = Vec::with_capacity(lens_cfg.len());
    for y in &lens_cfg {
        let mut l = 0i64;
        if y[0] >= rng.random_range(0i64..100i64) {
            l = rand_between(rng, y[1], y[2]);
        }
        lens.push(l);
        total += l as usize;
    }
    let mut gaps = Vec::with_capacity(gaps_cfg.len());
    for y in &gaps_cfg {
        let mut g = 0i64;
        if y[0] >= rng.random_range(0i64..100i64) {
            g = rand_between(rng, y[1], y[2]);
        }
        gaps.push(g);
    }
    (total, lens, gaps)
}

// ---------------------------------------------------------------------------
// Record AEAD (ChaCha20-Poly1305 only)
// ---------------------------------------------------------------------------

/// Xray `MaxNonce` (12 x 0xFF). A side about to Seal/Open with this nonce
/// must rekey first.
const MAX_NONCE: [u8; 12] = [0xff; 12];

/// ChaCha20-Poly1305 AEAD with Xray's nonce handling: the 12-byte nonce
/// starts at zero and is incremented big-endian BEFORE each use, so the
/// first Seal/Open uses nonce 1, the second nonce 2, ...
struct RecordAead {
    aead: ChaCha20Poly1305,
    nonce: [u8; 12],
}

impl RecordAead {
    /// `NewAEAD(ctx, key)`: key = BLAKE3-DeriveKey(ctx bytes, key material).
    fn new(ctx: &[u8], key: &[u8]) -> Self {
        let derived = derive_key(ctx, key);
        Self {
            aead: ChaCha20Poly1305::new_from_slice(&derived)
                .expect("BLAKE3 output is always 32 bytes"),
            nonce: [0; 12],
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        for i in (0..12).rev() {
            self.nonce[i] = self.nonce[i].wrapping_add(1);
            if self.nonce[i] != 0 {
                break;
            }
        }
        self.nonce
    }

    /// Seal with the auto-incremented nonce.
    fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let nonce = self.next_nonce();
        self.seal_with_nonce(&nonce, plaintext, aad)
    }

    /// Seal with an explicit nonce; the counter is left untouched
    /// (used for the server's PFS reply, nonce = MaxNonce).
    fn seal_with_nonce(
        &self,
        nonce: &[u8; 12],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Vec<u8> {
        let nonce = Nonce::<ChaCha20Poly1305>::try_from(nonce.as_slice())
            .expect("nonce is 12 bytes");
        self.aead
            .encrypt(
                &nonce,
                Payload { msg: plaintext, aad },
            )
            .expect("AEAD seal cannot fail with a valid key and nonce")
    }

    /// Open with the auto-incremented nonce.
    fn open(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, ()> {
        let nonce = self.next_nonce();
        self.open_with_nonce(&nonce, ciphertext, aad)
    }

    /// Open with an explicit nonce; the counter is left untouched.
    fn open_with_nonce(
        &self,
        nonce: &[u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, ()> {
        let nonce = Nonce::<ChaCha20Poly1305>::try_from(nonce.as_slice())
            .expect("nonce is 12 bytes");
        self.aead
            .decrypt(
                &nonce,
                Payload { msg: ciphertext, aad },
            )
            .map_err(|_| ())
    }

    fn nonce_is_max(&self) -> bool {
        self.nonce == MAX_NONCE
    }
}

// ---------------------------------------------------------------------------
// XorConn (Go `xor.go`) — XORs ONLY the 5-byte record headers
// ---------------------------------------------------------------------------

/// Stateful half of the `random` xor mode. The CTR keystream advances only
/// over header bytes (and over skipped regions it does not advance at all);
/// partial headers are tracked across reads/writes.
struct XorState {
    out_ctr: Ctr128BE<Aes256>,
    in_ctr: Option<Ctr128BE<Aes256>>,
    out_skip: usize,
    out_header: Vec<u8>,
    in_skip: usize,
    in_header: Vec<u8>,
}

impl XorState {
    fn new(
        out_ctr: Ctr128BE<Aes256>,
        in_ctr: Option<Ctr128BE<Aes256>>,
        out_skip: usize,
        in_skip: usize,
    ) -> Self {
        Self {
            out_ctr,
            in_ctr,
            out_skip,
            out_header: Vec::new(),
            in_skip,
            in_header: Vec::new(),
        }
    }

    /// Apply the outbound (`Write`) transform to `buf` in place, exactly as
    /// Go `XorConn.Write`: skip `out_skip` bytes, then XOR each 5-byte
    /// record header (tracking partial headers), then skip the record body.
    fn apply_out(&mut self, buf: &mut [u8]) {
        let mut p = 0usize;
        loop {
            let remaining = buf.len() - p;
            if remaining <= self.out_skip {
                self.out_skip -= remaining;
                break;
            }
            p += self.out_skip;
            self.out_skip = 0;
            let need = 5 - self.out_header.len();
            let remaining = buf.len() - p;
            if remaining < need {
                // Partial header: stash the plaintext bytes, then XOR in place.
                self.out_header.extend_from_slice(&buf[p..]);
                self.out_ctr.apply_keystream(&mut buf[p..]);
                break;
            }
            // Complete header: decode the plaintext header first (its body
            // length becomes the next skip), then XOR the header bytes.
            let mut header = [0u8; 5];
            header[..self.out_header.len()].copy_from_slice(&self.out_header);
            header[self.out_header.len()..]
                .copy_from_slice(&buf[p..p + need]);
            self.out_skip = decode_header(&header).unwrap_or(0);
            self.out_header.clear();
            self.out_ctr.apply_keystream(&mut buf[p..p + need]);
            p += need;
        }
    }

    /// Apply the inbound (`Read`) transform to `buf` in place, exactly as
    /// Go `XorConn.Read`: skip `in_skip` bytes, then un-XOR each 5-byte
    /// record header (tracking partial headers), then skip the record body.
    fn apply_in(&mut self, buf: &mut [u8]) {
        let mut p = 0usize;
        loop {
            let remaining = buf.len() - p;
            if remaining <= self.in_skip {
                self.in_skip -= remaining;
                break;
            }
            p += self.in_skip;
            self.in_skip = 0;
            let need = 5 - self.in_header.len();
            let remaining = buf.len() - p;
            if remaining < need {
                // Partial header: XOR (decrypt) first, then stash the
                // decrypted bytes.
                if let Some(ctr) = self.in_ctr.as_mut() {
                    ctr.apply_keystream(&mut buf[p..]);
                }
                self.in_header.extend_from_slice(&buf[p..]);
                break;
            }
            if let Some(ctr) = self.in_ctr.as_mut() {
                ctr.apply_keystream(&mut buf[p..p + need]);
            }
            let mut header = [0u8; 5];
            header[..self.in_header.len()].copy_from_slice(&self.in_header);
            header[self.in_header.len()..]
                .copy_from_slice(&buf[p..p + need]);
            self.in_skip = decode_header(&header).unwrap_or(0);
            self.in_header.clear();
            p += need;
        }
    }
}

// ---------------------------------------------------------------------------
// Shared per-outbound client instance (holds the 0-RTT ticket store)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Ticket {
    pfs_key: [u8; 64],
    ticket: [u8; 16],
    expire: Instant,
}

/// The encryption client for one VLESS outbound, created once from the
/// `encryption:` config value and shared by all its connections (via `Arc`).
/// Only the 0-RTT ticket is shared state; all handshake state is
/// per-connection.
pub struct EncryptionClient {
    config: EncryptionConfig,
    ticket: Mutex<Option<Ticket>>,
}

impl EncryptionClient {
    /// Parse an `encryption:` config value. Returns `Ok(None)` for `""` /
    /// `"none"` / absent (no encryption), or `Err(InvalidConfig)` with a
    /// clear message for malformed values.
    pub fn from_config(value: &str) -> Result<Option<Arc<Self>>, Error> {
        match parse_config(value) {
            Ok(None) => Ok(None),
            Ok(Some(config)) => Ok(Some(Arc::new(Self {
                config,
                ticket: Mutex::new(None),
            }))),
            Err(msg) => Err(Error::InvalidConfig(msg)),
        }
    }

    fn take_ticket(&self) -> Option<Ticket> {
        let guard = self.ticket.lock().ok()?;
        let ticket = guard.as_ref()?;
        if Instant::now() < ticket.expire {
            Some(ticket.clone())
        } else {
            None
        }
    }

    fn store_ticket(&self, pfs_key: [u8; 64], ticket: [u8; 16], seconds: u64) {
        if let Ok(mut guard) = self.ticket.lock() {
            *guard = Some(Ticket {
                pfs_key,
                ticket,
                expire: Instant::now() + Duration::from_secs(seconds),
            });
        }
    }

    /// Expire the stored ticket, but only if it is the one this connection
    /// used (Go checks `bytes.HasPrefix(UnitedKey, Client.PfsKey)`).
    fn expire_ticket(&self, pfs_key: &[u8; 64]) {
        if let Ok(mut guard) = self.ticket.lock()
            && let Some(ticket) = guard.as_ref()
            && ticket.pfs_key == *pfs_key
        {
            *guard = None;
        }
    }

    /// Run the encryption handshake eagerly on the transport stream and
    /// return the encrypted stream (a `CommonConn` equivalent). The caller
    /// builds the VLESS stream on top of the result.
    pub async fn handshake(
        self: &Arc<Self>,
        stream: AnyStream,
    ) -> io::Result<AnyStream> {
        // All randomness is drawn in this block, before the first await:
        // `ThreadRng` is not `Send`, so it must not be held across awaits.
        let (padding_len, lens, gaps, iv, relays, nfs_key) = {
            let mut rng = rand::rng();
            let (padding_len, lens, gaps) = roll_padding(
                &self.config.padding_lens,
                &self.config.padding_gaps,
                &mut rng,
            );
            let mut iv = [0u8; 16];
            rng.fill_bytes(&mut iv);
            let (relays, nfs_key) =
                build_relays(&self.config, &iv, &mut rng)?;
            (padding_len, lens, gaps, iv, relays, nfs_key)
        };
        let iv_and_relays_len = 16 + self.config.relays_length;

        // 0-RTT: a stored, still-valid ticket short-circuits the PFS exchange.
        if self.config.seconds > 0
            && let Some(ticket) = self.take_ticket()
        {
            return self
                .handshake_0rtt(
                    Arc::clone(self),
                    stream,
                    &iv,
                    &relays,
                    iv_and_relays_len,
                    nfs_key,
                    ticket,
                )
                .await;
        }

        self.handshake_1rtt(
            stream,
            &iv,
            &relays,
            iv_and_relays_len,
            nfs_key,
            padding_len,
            lens,
            gaps,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handshake_0rtt(
        &self,
        client: Arc<EncryptionClient>,
        stream: AnyStream,
        iv: &[u8; 16],
        relays: &[u8],
        iv_and_relays_len: usize,
        nfs_key: Vec<u8>,
        ticket: Ticket,
    ) -> io::Result<AnyStream> {
        // hello = [IV 16][relays][Seal#1: len 32 (18B)][Seal#2: ticket (32B)]
        let mut hello = Vec::with_capacity(iv_and_relays_len + 18 + 32);
        hello.extend_from_slice(iv);
        hello.extend_from_slice(relays);
        let mut nfs = RecordAead::new(iv, &nfs_key);
        let ct1 = nfs.seal(&encode_length(32), &[]);
        hello.extend_from_slice(&ct1);
        let ct2 = nfs.seal(&ticket.ticket, &[]);
        hello.extend_from_slice(&ct2);
        debug_assert_eq!(hello.len(), iv_and_relays_len + 18 + 32);

        let mut united = Vec::with_capacity(96);
        united.extend_from_slice(&ticket.pfs_key);
        united.extend_from_slice(&nfs_key);
        // Upload AEAD ctx = the sealed ticket bytes as sent on the wire.
        let sealed_ticket = hello[iv_and_relays_len + 18..].to_vec();
        let upload = RecordAead::new(&sealed_ticket, &united);
        // Download AEAD is established lazily on first Read from the
        // 16-byte serverRandom.
        let xor = if self.config.xor_mode == XorMode::Random {
            Some(XorState::new(
                new_ctr(&united, iv),
                None,
                hello.len(),
                16,
            ))
        } else {
            None
        };
        Ok(Box::new(EncryptedConn::new_0rtt(
            stream,
            upload,
            united,
            hello,
            xor,
            client,
            ticket.pfs_key,
        )))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handshake_1rtt(
        &self,
        mut stream: AnyStream,
        iv: &[u8; 16],
        relays: &[u8],
        iv_and_relays_len: usize,
        nfs_key: Vec<u8>,
        padding_len: usize,
        mut lens: Vec<i64>,
        gaps: Vec<i64>,
    ) -> io::Result<AnyStream> {
        // Fresh PFS keypair for this connection. The RNG is created and
        // dropped in this block, before the first await, so the handshake
        // future stays `Send` (`ThreadRng` is not `Send`).
        let (mlkem_dk, mlkem_ek, x25519_key) = {
            let mut rng = rand::rng();
            let (mlkem_dk, mlkem_ek) =
                MlKem768::generate_keypair_from_rng(&mut rng);
            // See `build_relays`: raw bytes + `StaticSecret::from` instead
            // of `EphemeralSecret::random_from_rng` (rand_core 0.6 vs 0.10).
            let mut x25519_bytes = [0u8; 32];
            rng.fill_bytes(&mut x25519_bytes);
            (mlkem_dk, mlkem_ek, StaticSecret::from(x25519_bytes))
        };
        let x25519_pub = PublicKey::from(&x25519_key);
        let mut pfs_pub = Vec::with_capacity(MLKEM768_EK_LEN + X25519_KEY_LEN);
        pfs_pub.extend_from_slice(mlkem_ek.to_bytes().as_slice());
        pfs_pub.extend_from_slice(x25519_pub.as_bytes());

        // hello = [IV 16][relays][18B sealed len][1232B sealed pubkeys]
        //         [padding_len bytes: 18B sealed len + sealed zero padding]
        const PFS_EXCHANGE_LEN: usize = 18 + 1184 + 32 + 16; // 1250
        if padding_len < 34 {
            return Err(io_invalid(
                "vless encryption: rolled padding length is below 34",
            ));
        }
        let total = iv_and_relays_len + PFS_EXCHANGE_LEN + padding_len;
        let mut hello = vec![0u8; total];
        hello[..16].copy_from_slice(iv);
        hello[16..iv_and_relays_len].copy_from_slice(relays);
        let mut nfs = RecordAead::new(iv, &nfs_key);
        let pfs_off = iv_and_relays_len;
        let ct1 = nfs.seal(&encode_length(PFS_EXCHANGE_LEN - 18), &[]);
        hello[pfs_off..pfs_off + 18].copy_from_slice(&ct1);
        let ct2 = nfs.seal(&pfs_pub, &[]);
        debug_assert_eq!(ct2.len(), PFS_EXCHANGE_LEN - 18);
        hello[pfs_off + 18..pfs_off + PFS_EXCHANGE_LEN].copy_from_slice(&ct2);
        let pad_off = pfs_off + PFS_EXCHANGE_LEN;
        let ct3 = nfs.seal(&encode_length(padding_len - 18), &[]);
        hello[pad_off..pad_off + 18].copy_from_slice(&ct3);
        let zeros = vec![0u8; padding_len - 34];
        let ct4 = nfs.seal(&zeros, &[]);
        debug_assert_eq!(ct4.len(), padding_len - 18);
        hello[pad_off + 18..pad_off + padding_len].copy_from_slice(&ct4);

        // Send the hello in fragments per the rolled padding lens, sleeping
        // per the rolled gaps between fragments.
        if lens.is_empty() {
            lens.push(padding_len as i64);
        }
        lens[0] += (iv_and_relays_len + PFS_EXCHANGE_LEN) as i64;
        let mut pos = 0usize;
        for (i, &l) in lens.iter().enumerate() {
            if l > 0 {
                let l = l as usize;
                stream.write_all(&hello[pos..pos + l]).await?;
                pos += l;
            }
            if let Some(&gap) = gaps.get(i)
                && gap > 0
            {
                sleep(Duration::from_millis(gap as u64)).await;
            }
        }

        // Server reply: 1136 bytes sealed with nfsAEAD, nonce = MaxNonce
        // (explicit: the counter is not advanced).
        let mut sealed_pfs = vec![0u8; MLKEM768_CT_LEN + X25519_KEY_LEN + 16];
        stream.read_exact(&mut sealed_pfs).await?;
        let pfs_plain = nfs
            .open_with_nonce(&MAX_NONCE, &sealed_pfs, &[])
            .map_err(|_| {
                io_invalid(
                    "vless encryption: failed to open server PFS reply \
                     (wrong static key or server does not speak vlessenc)",
                )
            })?;
        debug_assert_eq!(pfs_plain.len(), MLKEM768_CT_LEN + X25519_KEY_LEN);
        let mlkem_shared = mlkem_dk
            .decapsulate_slice(&pfs_plain[..MLKEM768_CT_LEN])
            .map_err(|_| {
                io_invalid("vless encryption: ML-KEM decapsulation failed")
            })?;
        let peer_pub_bytes: [u8; X25519_KEY_LEN] = pfs_plain
            [MLKEM768_CT_LEN..MLKEM768_CT_LEN + X25519_KEY_LEN]
            .try_into()
            .expect("32-byte slice");
        let peer_pub = PublicKey::from(peer_pub_bytes);
        let x_shared = x25519_key.diffie_hellman(&peer_pub);
        if !x_shared.was_contributory() {
            return Err(io_invalid(
                "vless encryption: non-contributory X25519 shared secret \
                 from server",
            ));
        }
        let mut pfs_key = [0u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_shared.as_slice());
        pfs_key[32..].copy_from_slice(x_shared.as_bytes());
        let mut united = Vec::with_capacity(96);
        united.extend_from_slice(&pfs_key);
        united.extend_from_slice(&nfs_key);
        let upload = RecordAead::new(&pfs_pub, &united);
        let mut download = RecordAead::new(&pfs_plain, &united);

        // Server ticket (32 sealed bytes -> 16 plaintext bytes).
        let mut sealed_ticket = vec![0u8; 32];
        stream.read_exact(&mut sealed_ticket).await?;
        let ticket_plain = download.open(&sealed_ticket, &[]).map_err(|_| {
            io_invalid("vless encryption: failed to open server ticket")
        })?;
        let seconds = decode_length(&ticket_plain[..2]);
        if self.config.seconds > 0 && seconds > 0 {
            let mut ticket = [0u8; 16];
            ticket.copy_from_slice(&ticket_plain[..16]);
            self.store_ticket(pfs_key, ticket, seconds as u64);
        }

        // Sealed server padding length (18 bytes); the padding itself is
        // read lazily on first Read of the stream.
        let mut sealed_len = vec![0u8; 18];
        stream.read_exact(&mut sealed_len).await?;
        let len_plain = download.open(&sealed_len, &[]).map_err(|_| {
            io_invalid(
                "vless encryption: failed to open server padding length",
            )
        })?;
        let peer_padding_len = decode_length(&len_plain[..2]);

        let xor = if self.config.xor_mode == XorMode::Random {
            let ticket_iv: [u8; 16] = ticket_plain[..16]
                .try_into()
                .expect("ticket plaintext is 16 bytes");
            Some(XorState::new(
                new_ctr(&united, iv),
                Some(new_ctr(&united, &ticket_iv)),
                0,
                peer_padding_len,
            ))
        } else {
            None
        };
        Ok(Box::new(EncryptedConn::new_1rtt(
            stream,
            upload,
            download,
            united,
            peer_padding_len,
            xor,
        )))
    }
}

/// Build the NFS relay area and return `(relay_bytes, final_nfs_key)`.
///
/// Layout: `[key1 material][hash32 of key2][key2 material][hash32 of
/// key3]...[keyN material]`. Per key, X25519 writes a fresh ephemeral
/// pubkey (32B) and ML-KEM-768 writes a ciphertext (1088B). With
/// `xorMode > 0` the material is XOR-masked with a CTR keyed by the
/// configured static pubkey; the first 32 bytes of each subsequent relay's
/// material are additionally masked with a CTR keyed by the previous
/// relay's nfsKey, and the hash32 slot is stored XOR-masked with that same
/// (fresh, then advanced) CTR. This mirrors Go `client.go` exactly,
/// including the CTR stream continuing across the hash slot and the next
/// material's first 32 bytes.
fn build_relays(
    config: &EncryptionConfig,
    iv: &[u8; 16],
    rng: &mut impl CryptoRng,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut relays = vec![0u8; config.relays_length];
    let mut nfs_key = Vec::new();
    let mut last_ctr: Option<Ctr128BE<Aes256>> = None;
    let mut offset = 0usize;
    for (j, key) in config.keys.iter().enumerate() {
        let index = key.material_len();
        match key {
            StaticKey::X25519(pub_bytes) => {
                // x25519-dalek 2 is built on rand_core 0.6 while the tree
                // uses rand 0.10 (rand_core 0.10), so the ephemeral secret
                // is drawn as raw bytes instead of `EphemeralSecret::
                // random_from_rng`. The DH math is identical.
                let mut eph_bytes = [0u8; 32];
                rng.fill_bytes(&mut eph_bytes);
                let ephemeral = StaticSecret::from(eph_bytes);
                let pubkey = PublicKey::from(&ephemeral);
                relays[offset..offset + X25519_KEY_LEN]
                    .copy_from_slice(pubkey.as_bytes());
                let shared =
                    ephemeral.diffie_hellman(&PublicKey::from(*pub_bytes));
                if !shared.was_contributory() {
                    return Err(io_invalid(
                        "vless encryption: non-contributory X25519 shared \
                         secret with a configured static key",
                    ));
                }
                nfs_key = shared.as_bytes().to_vec();
            }
            StaticKey::MlKem768(key) => {
                let (ciphertext, shared) =
                    key.ek.encapsulate_with_rng(rng);
                relays[offset..offset + MLKEM768_CT_LEN]
                    .copy_from_slice(ciphertext.as_slice());
                nfs_key = shared.as_slice().to_vec();
            }
        }
        if config.xor_mode != XorMode::Native {
            let mut ctr = new_ctr(key.raw_bytes(), iv);
            ctr.apply_keystream(&mut relays[offset..offset + index]);
        }
        if let Some(ctr) = last_ctr.as_mut() {
            ctr.apply_keystream(&mut relays[offset..offset + 32]);
        }
        if j == config.keys.len() - 1 {
            break;
        }
        // Mask the next hash32 slot with a fresh CTR from this relay's
        // nfsKey; the same CTR instance continues into the next relay's
        // first 32 material bytes (see the `last_ctr` use above).
        let mut ctr = new_ctr(&nfs_key, iv);
        let slot = offset + index;
        let mut masked = config.hash32s[j + 1];
        ctr.apply_keystream(&mut masked);
        relays[slot..slot + 32].copy_from_slice(&masked);
        last_ctr = Some(ctr);
        offset = slot + 32;
    }
    Ok((relays, nfs_key))
}

// ---------------------------------------------------------------------------
// Encrypted stream (Go `CommonConn`): record framing over the transport
// ---------------------------------------------------------------------------

/// Read phase of [`EncryptedConn`]. The accumulation buffer `read_buf` is
/// always sized to the current phase's need.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadPhase {
    /// 0-RTT only: the 16-byte serverRandom that seeds the download AEAD.
    ServerRandom,
    /// 1-RTT only: the sealed server padding, opened lazily on first Read.
    PeerPadding,
    /// 5-byte record header.
    Header,
    /// Record body of the length decoded from the header.
    Body,
}

/// The encrypted connection returned by [`EncryptionClient::handshake`].
/// Implements the record layer (`CommonConn.Read` / `Write` in Go):
/// plaintext chunks of at most 8192 bytes, each sealed as one record
/// `[0x17, 0x03, 0x03, len_hi, len_lo][ciphertext]` with the header as
/// additional data, nonces incremented before each use, and the MaxNonce
/// rekey rule.
pub struct EncryptedConn {
    inner: AnyStream,
    upload: RecordAead,
    download: Option<RecordAead>,
    united_key: Vec<u8>,
    /// 0-RTT hello, prepended to the first record write.
    pre_write: Option<Vec<u8>>,
    read_phase: ReadPhase,
    read_buf: Vec<u8>,
    read_filled: usize,
    read_header: [u8; 5],
    leftover: BytesMut,
    xor: Option<XorState>,
    /// Set only for 0-RTT connections until the first record header decodes
    /// successfully; used to expire a rejected ticket (Go clears `Client`
    /// after the first good header).
    client: Option<Arc<EncryptionClient>>,
    ticket_pfs_key: Option<[u8; 64]>,
    /// Transformed bytes accepted from the caller but not yet fully written
    /// to `inner`, and how many caller bytes they account for.
    write_buf: BytesMut,
    write_accepted: usize,
}

impl EncryptedConn {
    fn new_1rtt(
        inner: AnyStream,
        upload: RecordAead,
        download: RecordAead,
        united_key: Vec<u8>,
        peer_padding_len: usize,
        xor: Option<XorState>,
    ) -> Self {
        Self {
            inner,
            upload,
            download: Some(download),
            united_key,
            pre_write: None,
            read_phase: ReadPhase::PeerPadding,
            read_buf: vec![0u8; peer_padding_len],
            read_filled: 0,
            read_header: [0; 5],
            leftover: BytesMut::new(),
            xor,
            client: None,
            ticket_pfs_key: None,
            write_buf: BytesMut::new(),
            write_accepted: 0,
        }
    }

    fn new_0rtt(
        inner: AnyStream,
        upload: RecordAead,
        united_key: Vec<u8>,
        pre_write: Vec<u8>,
        xor: Option<XorState>,
        client: Arc<EncryptionClient>,
        ticket_pfs_key: [u8; 64],
    ) -> Self {
        Self {
            inner,
            upload,
            download: None,
            united_key,
            pre_write: Some(pre_write),
            read_phase: ReadPhase::ServerRandom,
            read_buf: vec![0u8; 16],
            read_filled: 0,
            read_header: [0; 5],
            leftover: BytesMut::new(),
            xor,
            // Kept until the first record header decodes: a decode failure
            // means the server rejected the ticket, and the ticket must be
            // expired in the shared store (Go `CommonConn.Read`).
            client: Some(client),
            ticket_pfs_key: Some(ticket_pfs_key),
            write_buf: BytesMut::new(),
            write_accepted: 0,
        }
    }

    fn transition(&mut self, phase: ReadPhase, buf_len: usize) {
        self.read_phase = phase;
        self.read_buf = vec![0u8; buf_len];
        self.read_filled = 0;
    }

    /// Process a completed read phase. Returns `Ok(true)` when application
    /// data was delivered into `out` (the caller should return from
    /// `poll_read`), `Ok(false)` when the phase only transitioned state.
    fn complete_read_phase(&mut self, out: &mut ReadBuf<'_>) -> io::Result<bool> {
        match self.read_phase {
            ReadPhase::ServerRandom => {
                let server_random: [u8; 16] = self.read_buf[..]
                    .try_into()
                    .map_err(|_| io_invalid("vless encryption: short serverRandom"))?;
                self.download =
                    Some(RecordAead::new(&server_random, &self.united_key));
                if let Some(xor) = self.xor.as_mut() {
                    xor.in_ctr = Some(new_ctr(&self.united_key, &server_random));
                }
                self.transition(ReadPhase::Header, 5);
                Ok(false)
            }
            ReadPhase::PeerPadding => {
                let ct = std::mem::take(&mut self.read_buf);
                let download = self.download.as_mut().ok_or_else(|| {
                    io_invalid("vless encryption: download AEAD not ready")
                })?;
                download.open(&ct, &[]).map_err(|_| {
                    io_invalid("vless encryption: failed to open server padding")
                })?;
                self.transition(ReadPhase::Header, 5);
                Ok(false)
            }
            ReadPhase::Header => {
                let header: [u8; 5] = self.read_buf[..]
                    .try_into()
                    .expect("header buffer is 5 bytes");
                match decode_header(&header) {
                    Ok(len) => {
                        self.read_header = header;
                        // First good header: this 0-RTT ticket is valid.
                        self.client = None;
                        self.ticket_pfs_key = None;
                        self.transition(ReadPhase::Body, len);
                        Ok(false)
                    }
                    Err(()) => {
                        if let Some(client) = self.client.take()
                            && let Some(pfs_key) = self.ticket_pfs_key.take()
                        {
                            client.expire_ticket(&pfs_key);
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                NEW_HANDSHAKE_NEEDED,
                            ));
                        }
                        Err(io_invalid(format!(
                            "vless encryption: invalid record header {header:?}"
                        )))
                    }
                }
            }
            ReadPhase::Body => {
                let ct = std::mem::take(&mut self.read_buf);
                let header = self.read_header;
                let download = self.download.as_mut().ok_or_else(|| {
                    io_invalid("vless encryption: download AEAD not ready")
                })?;
                let mut new_aead = None;
                if download.nonce_is_max() {
                    let mut ctx = Vec::with_capacity(5 + ct.len());
                    ctx.extend_from_slice(&header);
                    ctx.extend_from_slice(&ct);
                    new_aead = Some(RecordAead::new(&ctx, &self.united_key));
                }
                let plaintext = download.open(&ct, &header).map_err(|_| {
                    io_invalid("vless encryption: failed to open record")
                })?;
                if let Some(aead) = new_aead {
                    self.download = Some(aead);
                }
                let n = plaintext.len().min(out.remaining());
                out.put_slice(&plaintext[..n]);
                if n < plaintext.len() {
                    self.leftover.extend_from_slice(&plaintext[n..]);
                }
                self.transition(ReadPhase::Header, 5);
                Ok(true)
            }
        }
    }

    /// Drain `write_buf` into `inner`. Returns `Ready(Ok(()))` once empty.
    fn poll_drain_write_buf(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for EncryptedConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !this.leftover.is_empty() {
                let n = this.leftover.len().min(buf.remaining());
                buf.put_slice(&this.leftover[..n]);
                this.leftover.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.read_filled >= this.read_buf.len() {
                if this.complete_read_phase(buf)? {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            let mut rb = ReadBuf::new(&mut this.read_buf[this.read_filled..]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                // Clean EOF at a record boundary; mid-record EOF is an error.
                if this.read_filled == 0
                    && this.read_phase == ReadPhase::Header
                {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "vless encryption: EOF in the middle of a record",
                )));
            }
            if let Some(xor) = this.xor.as_mut() {
                xor.apply_in(
                    &mut this.read_buf[this.read_filled..this.read_filled + n],
                );
            }
            this.read_filled += n;
        }
    }
}

impl AsyncWrite for EncryptedConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            if !this.write_buf.is_empty() {
                ready!(this.poll_drain_write_buf(cx))?;
                continue;
            }
            if this.write_accepted > 0 {
                let n = std::mem::take(&mut this.write_accepted);
                return Poll::Ready(Ok(n));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            // Seal one record (at most 8192 plaintext bytes). The caller
            // bytes are only reported once the whole record is on the wire,
            // so a `Pending` here never loses or duplicates data.
            let chunk_len = buf.len().min(MAX_RECORD_PLAINTEXT);
            let chunk = &buf[..chunk_len];
            let mut header = [0u8; 5];
            encode_header(&mut header, chunk_len + 16);
            let rekey = this.upload.nonce_is_max();
            let ct = this.upload.seal(chunk, &header);
            let mut record = Vec::with_capacity(5 + ct.len());
            record.extend_from_slice(&header);
            record.extend_from_slice(&ct);
            if rekey {
                // Rekey ctx is the record bytes as sealed (header +
                // ciphertext), before any PreWrite prefix or XOR masking.
                this.upload = RecordAead::new(&record, &this.united_key);
            }
            let mut out = Vec::with_capacity(record.len() + 64);
            if let Some(pre) = this.pre_write.take() {
                out.extend_from_slice(&pre);
            }
            out.extend_from_slice(&record);
            if let Some(xor) = this.xor.as_mut() {
                xor.apply_out(&mut out);
            }
            this.write_buf.extend_from_slice(&out);
            this.write_accepted = chunk_len;
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write_buf(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write_buf(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl crate::proxy::ProxyStream for EncryptedConn {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn b64(data: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }

    /// Static X25519 keypair from the independent Go stdlib vector
    /// (/tmp/vlessenc-vectors/main.go): private bytes 0xA0..0xBF.
    const GO_STAT_PRIV: [u8; 32] = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
        0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
        0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
    ];
    const GO_STAT_PUB_HEX: &str =
        "605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c";

    fn go_stat_pub() -> [u8; 32] {
        GO_STAT_PUB_HEX
            .as_bytes()
            .chunks(2)
            .map(|c| {
                u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()
            })
            .collect::<Vec<u8>>()
            .try_into()
            .unwrap()
    }

    fn x25519_config(mode: &str, rtt: &str, extra: &str) -> String {
        format!(
            "mlkem768x25519plus.{mode}.{rtt}.{}.{extra}",
            b64(&go_stat_pub())
        )
    }

    // --- config parsing ---

    #[test]
    fn parse_none_and_empty() {
        assert!(parse_config("").unwrap().is_none());
        assert!(parse_config("none").unwrap().is_none());
    }

    #[test]
    fn parse_valid_single_x25519() {
        let cfg = parse_config(&x25519_config("native", "1rtt", "100-35-35"))
            .unwrap()
            .unwrap();
        assert_eq!(cfg.keys.len(), 1);
        assert_eq!(cfg.xor_mode, XorMode::Native);
        assert_eq!(cfg.seconds, 0);
        assert_eq!(cfg.relays_length, 32);
        assert_eq!(cfg.padding_lens, vec![[100, 35, 35]]);
    }

    #[test]
    fn parse_valid_modes_and_rtt() {
        for (mode, rtt) in [
            ("native", "1rtt"),
            ("xorpub", "1rtt"),
            ("random", "1rtt"),
            ("native", "0rtt"),
            ("random", "0rtt"),
        ] {
            let cfg = parse_config(&x25519_config(mode, rtt, ""))
                .unwrap()
                .unwrap();
            assert_eq!(cfg.seconds, if rtt == "0rtt" { 1 } else { 0 });
            assert_eq!(
                cfg.xor_mode,
                match mode {
                    "native" => XorMode::Native,
                    "xorpub" => XorMode::XorPub,
                    _ => XorMode::Random,
                }
            );
        }
    }

    #[test]
    fn parse_valid_multikey_with_mlkem() {
        let mut rng = rand::rng();
        let (_dk, ek) = MlKem768::generate_keypair_from_rng(&mut rng);
        let value = format!(
            "mlkem768x25519plus.random.0rtt.{}.{}.100-35-35",
            b64(&go_stat_pub()),
            b64(ek.to_bytes().as_slice()),
        );
        let cfg = parse_config(&value).unwrap().unwrap();
        assert_eq!(cfg.keys.len(), 2);
        // X25519 (32) + hash (32) + ML-KEM ct (1088), minus trailing hash.
        assert_eq!(cfg.relays_length, 32 + 32 + 1088);
        assert_eq!(cfg.hash32s.len(), 2);
    }

    #[test]
    fn parse_rejects() {
        // Bad mode / bad rtt / garbage / wrong prefix.
        assert!(parse_config("mlkem768x25519plus.bogus.1rtt").is_err());
        assert!(parse_config("mlkem768x25519plus.native.bogus").is_err());
        assert!(parse_config("garbage").is_err());
        assert!(parse_config("mlkem768x25519plus.native.1rtt").is_err());
        // Empty key list (only a padding segment after the prefix).
        assert!(
            parse_config("mlkem768x25519plus.native.1rtt.100-35-35").is_err()
        );
        // Bad base64 in a long segment.
        assert!(
            parse_config("mlkem768x25519plus.native.1rtt.!!!!!!!!!!!!!!!!!!!!")
                .is_err()
        );
        // Wrong key length: 33 bytes.
        let bad33 = b64(&[7u8; 33]);
        assert!(
            parse_config(&format!(
                "mlkem768x25519plus.native.1rtt.{bad33}"
            ))
            .is_err()
        );
        // All-zero X25519 key.
        let zero = b64(&[0u8; 32]);
        assert!(
            parse_config(&format!(
                "mlkem768x25519plus.native.1rtt.{zero}"
            ))
            .is_err()
        );
        // ML-KEM key of 1183 / 1185 bytes.
        let mut rng = rand::rng();
        let (_dk, ek) = MlKem768::generate_keypair_from_rng(&mut rng);
        let ek_bytes = ek.to_bytes();
        for len in [1183, 1185] {
            let mut b = ek_bytes.as_slice().to_vec();
            b.resize(len, 0);
            assert!(
                parse_config(&format!(
                    "mlkem768x25519plus.native.1rtt.{}",
                    b64(&b)
                ))
                .is_err(),
                "len {len} must be rejected"
            );
        }
        // Too many relay keys (9 X25519 keys).
        let keys = (0..9)
            .map(|_| b64(&go_stat_pub()))
            .collect::<Vec<_>>()
            .join(".");
        assert!(
            parse_config(&format!(
                "mlkem768x25519plus.native.1rtt.{keys}"
            ))
            .is_err()
        );
    }

    // --- padding ---

    #[test]
    fn parse_padding_valid_and_defaults() {
        let (lens, gaps) =
            parse_padding("100-111-1111.75-0-111.50-0-3333").unwrap();
        assert_eq!(lens, vec![[100, 111, 1111], [50, 0, 3333]]);
        assert_eq!(gaps, vec![[75, 0, 111]]);
        let (lens, gaps) = parse_padding("").unwrap();
        assert!(lens.is_empty() && gaps.is_empty());
        // roll_padding substitutes the defaults for an empty config.
        let mut rng = rand::rng();
        let (total, lens, gaps) = roll_padding(&[], &[], &mut rng);
        assert!((111..1111).contains(&lens[0]));
        assert!(total >= 111);
        assert_eq!(gaps.len(), 1);
    }

    #[test]
    fn parse_padding_rejects() {
        // First triple: probability < 100.
        assert!(parse_padding("99-111-1111").is_err());
        // First triple: min < 35.
        assert!(parse_padding("100-34-1111").is_err());
        // First triple: max < 35.
        assert!(parse_padding("100-111-34").is_err());
        // Malformed segment.
        assert!(parse_padding("100-111").is_err());
        assert!(parse_padding("100--111").is_err());
        assert!(parse_padding("abc-1-2").is_err());
        // Total max length > 65553 (Go sums max(min,max) over LENGTH
        // triples only, so two length triples are needed here).
        assert!(parse_padding(
            "100-40000-40000.75-0-111.50-30000-30000"
        )
        .is_err());
        // A single 40000-byte length triple is legal in Go (40000 < 65553).
        assert!(parse_padding("100-40000-40000.100-40000-40000").is_ok());
    }

    // --- BLAKE3 raw-context KDF vs the blake3 crate ---

    #[test]
    fn raw_blake3_hash_matches_crate() {
        for len in [
            0usize, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 2049, 3072, 4096,
            5000, 8192, 8193,
        ] {
            let input: Vec<u8> =
                (0..len).map(|i| (i.wrapping_mul(31) % 251) as u8).collect();
            assert_eq!(
                raw_blake3::hash_with_flags(&input, 0),
                *blake3::hash(&input).as_bytes(),
                "hash mismatch at len {len}"
            );
        }
    }

    #[test]
    fn derive_key_raw_matches_crate_for_utf8_contexts() {
        for ctx in [
            "",
            "VLESS",
            "foo",
            "a",
            &"a".repeat(100),
            &"b".repeat(1025),
            &"c".repeat(5000),
        ] {
            for material in [
                b"".as_slice(),
                b"key material",
                &[42u8; 96],
                &[7u8; 2000],
            ] {
                assert_eq!(
                    raw_blake3::derive_key_raw(ctx.as_bytes(), material),
                    blake3::derive_key(ctx, material),
                    "derive_key mismatch for ctx len {} material len {}",
                    ctx.len(),
                    material.len()
                );
            }
        }
        // hash32 (plain BLAKE3) matches the crate too.
        assert_eq!(hash32(b"hello"), *blake3::hash(b"hello").as_bytes());
    }

    // --- ChaCha20-Poly1305: RFC 8439 §2.8.2 test vector ---

    #[test]
    fn chacha20poly1305_rfc8439_vector() {
        const KEY: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a,
            0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95,
            0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
        ];
        const NONCE: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46,
            0x47,
        ];
        const AAD: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6,
            0xc7,
        ];
        const PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: \
            If I could offer you only one tip for the future, sunscreen would be it.";
        const CIPHERTEXT: &[u8] = &[
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf,
            0xbc, 0x53, 0xef, 0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e,
            0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6, 0x3d,
            0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69,
            0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b,
            0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd,
            0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28,
            0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94,
            0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde,
            0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce,
            0xc6, 0x4b, 0x61, 0x16,
        ];
        const TAG: &[u8] = &[
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e,
            0xcb, 0xd0, 0x60, 0x06, 0x91,
        ];
        let cipher = ChaCha20Poly1305::new_from_slice(&KEY).unwrap();
        let nonce =
            Nonce::<ChaCha20Poly1305>::try_from(NONCE.as_slice()).unwrap();
        let sealed = cipher
            .encrypt(&nonce, Payload { msg: PLAINTEXT, aad: &AAD })
            .unwrap();
        let mut expected = CIPHERTEXT.to_vec();
        expected.extend_from_slice(TAG);
        assert_eq!(sealed, expected);
        let opened = cipher
            .decrypt(&nonce, Payload { msg: &sealed, aad: &AAD })
            .unwrap();
        assert_eq!(opened, PLAINTEXT);
    }

    // --- RecordAead nonce sequencing ---

    #[test]
    fn record_aead_nonce_sequence() {
        let ctx = b"test-context";
        let key = b"test-key-material";
        let mut a = RecordAead::new(ctx, key);
        let b = RecordAead::new(ctx, key);
        // First seal uses nonce 1, second nonce 2 (verified by opening
        // with explicit nonces on a fresh AEAD).
        let ct1 = a.seal(b"one", b"aad");
        let ct2 = a.seal(b"two", b"aad");
        let one = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let two = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        assert_eq!(b.open_with_nonce(&one, &ct1, b"aad").unwrap(), b"one");
        assert_eq!(b.open_with_nonce(&two, &ct2, b"aad").unwrap(), b"two");
        // Auto-increment opens line up with the seals.
        let mut c = RecordAead::new(ctx, key);
        assert_eq!(c.open(&ct1, b"aad").unwrap(), b"one");
        assert_eq!(c.open(&ct2, b"aad").unwrap(), b"two");
        // Wrong AAD / tampered ciphertext fails.
        assert!(c.open(&ct1, b"other").is_err());
        let mut tampered = ct1.clone();
        tampered[0] ^= 1;
        let mut d = RecordAead::new(ctx, key);
        assert!(d.open(&tampered, b"aad").is_err());
        // MaxNonce: the nonce wraps to zero after sealing at MaxNonce,
        // which is what the rekey check in the record layer keys off.
        let mut e = RecordAead::new(ctx, key);
        e.nonce = MAX_NONCE;
        assert!(e.nonce_is_max());
        let _ = e.seal(b"x", b"");
        assert_eq!(e.nonce, [0u8; 12]);
        assert!(!e.nonce_is_max());
    }

    // --- X25519: independent Go stdlib vector ---

    #[test]
    fn x25519_matches_go_vector() {
        // Fixed ephemeral secret bytes 0x01..0x20 (Go program).
        let mut eph_bytes = [0u8; 32];
        for (i, b) in eph_bytes.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let eph = StaticSecret::from(eph_bytes);
        let eph_pub = PublicKey::from(&eph);
        assert_eq!(
            hex::encode(eph_pub.as_bytes()),
            "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c",
            "ephemeral pubkey must match Go crypto/ecdh"
        );
        let stat_pub = go_stat_pub();
        assert_eq!(hex::encode(stat_pub), GO_STAT_PUB_HEX);
        let shared = eph.diffie_hellman(&PublicKey::from(stat_pub));
        assert!(shared.was_contributory());
        assert_eq!(
            hex::encode(shared.as_bytes()),
            "caa14fedd7bf6bb2504b5c4df39c84b9c8e6848b6e06d9d0fbbc5eabcaaa1759",
            "shared secret must match Go crypto/ecdh"
        );
        // Static secret round-trip: the stored private scalar reproduces
        // the Go static pubkey.
        let stat = StaticSecret::from(GO_STAT_PRIV);
        assert_eq!(PublicKey::from(&stat).as_bytes(), &stat_pub);
    }

    // --- relay chain layout (two X25519 keys, native mode) ---

    #[test]
    fn relay_chain_layout_two_x25519() {
        use rand::SeedableRng as _;
        use rand_chacha::ChaCha8Rng;
        let mut rng = ChaCha8Rng::seed_from_u64(42);
        // Second static key: private bytes 0x11..0x30.
        let mut priv2 = [0u8; 32];
        for (i, b) in priv2.iter_mut().enumerate() {
            *b = 0x11 + i as u8;
        }
        let pub2 = *PublicKey::from(&StaticSecret::from(priv2)).as_bytes();
        let config = EncryptionConfig {
            keys: vec![
                StaticKey::X25519(go_stat_pub()),
                StaticKey::X25519(pub2),
            ],
            hash32s: vec![hash32(&go_stat_pub()), hash32(&pub2)],
            xor_mode: XorMode::Native,
            seconds: 0,
            padding_lens: vec![],
            padding_gaps: vec![],
            relays_length: 32 + 32 + 32,
        };
        let iv = [9u8; 16];
        let (relays, nfs_key) = build_relays(&config, &iv, &mut rng).unwrap();
        assert_eq!(relays.len(), 96);
        // [mat1 32][hash32(pub2) masked by CTR(nfs1, iv) 32][mat2 32]
        let mat1: [u8; 32] = relays[..32].try_into().unwrap();
        let nfs1 = StaticSecret::from(GO_STAT_PRIV)
            .diffie_hellman(&PublicKey::from(mat1));
        assert!(nfs1.was_contributory());
        // Unmask the hash slot with a fresh CTR from nfs1.
        let mut ctr = new_ctr(nfs1.as_bytes(), &iv);
        let mut slot = relays[32..64].to_vec();
        ctr.apply_keystream(&mut slot);
        assert_eq!(slot, hash32(&pub2));
        // The same CTR continues into mat2's first 32 bytes.
        let mut mat2 = relays[64..96].to_vec();
        ctr.apply_keystream(&mut mat2);
        let mat2: [u8; 32] = mat2.try_into().unwrap();
        let nfs2 = StaticSecret::from(priv2)
            .diffie_hellman(&PublicKey::from(mat2));
        assert!(nfs2.was_contributory());
        assert_eq!(nfs_key, nfs2.as_bytes());
    }

    // --- XorState round-trip with split chunks and skips ---

    fn two_records() -> Vec<u8> {
        let mut wire = Vec::new();
        for body in [b"hello".as_slice(), b"world, this is longer".as_slice()]
        {
            let mut header = [0u8; 5];
            encode_header(&mut header, body.len() + 16);
            wire.extend_from_slice(&header);
            wire.extend_from_slice(body);
            wire.extend_from_slice(&[0u8; 16]); // fake tag bytes
        }
        wire
    }

    fn apply_chunked<F: FnMut(&mut [u8])>(buf: &mut [u8], sizes: &[usize], mut f: F) {
        let mut i = 0;
        let mut c = 0;
        while i < buf.len() {
            let end = (i + sizes[c % sizes.len()]).min(buf.len());
            f(&mut buf[i..end]);
            i = end;
            c += 1;
        }
    }

    #[test]
    fn xor_state_round_trip_split() {
        let key = b"united-key-material-for-xor-test";
        let iv = [1u8; 16];
        let wire = two_records();
        let mut masked = wire.clone();
        let mut out = XorState::new(new_ctr(key, &iv), None, 0, 0);
        apply_chunked(&mut masked, &[1, 4, 2, 7, 13, 50, 3], |chunk| {
            out.apply_out(chunk)
        });
        assert_ne!(masked, wire, "record headers must be masked");
        // Bodies pass through unchanged (only the 5-byte headers are
        // XORed); a header byte may coincidentally survive XOR, so only
        // body bytes are asserted here.
        for (i, (&a, &b)) in wire.iter().zip(masked.iter()).enumerate() {
            let in_header = (0..5).contains(&i) || (26..31).contains(&i);
            if !in_header {
                assert_eq!(a, b, "body byte {i} must pass through unchanged");
            }
        }
        let mut back = masked.clone();
        let mut in_state = XorState::new(
            new_ctr(key, &iv),
            Some(new_ctr(key, &iv)),
            0,
            0,
        );
        apply_chunked(&mut back, &[2, 13, 5, 3, 29], |chunk| {
            in_state.apply_in(chunk)
        });
        assert_eq!(back, wire, "inbound transform must invert outbound");
    }

    #[test]
    fn xor_state_skip_prefix() {
        let key = b"united-key-material-for-xor-test";
        let iv = [1u8; 16];
        let wire = two_records();
        let mut buf = b"PREAMBLE".to_vec();
        buf.extend_from_slice(&wire);
        let mut out = XorState::new(new_ctr(key, &iv), None, 8, 0);
        apply_chunked(&mut buf, &[3, 11, 2], |chunk| out.apply_out(chunk));
        assert_eq!(&buf[..8], b"PREAMBLE", "prefix must pass through");
        let mut back = buf.clone();
        let mut in_state =
            XorState::new(new_ctr(key, &iv), Some(new_ctr(key, &iv)), 0, 8);
        apply_chunked(&mut back, &[5, 2, 17], |chunk| in_state.apply_in(chunk));
        assert_eq!(&back[8..], &wire[..], "records after skip must round-trip");
    }

    // --- Fake server implementing Xray server.go (test-only) ---

    use ml_kem::DecapsulationKey768;
    use std::sync::atomic::{AtomicUsize, Ordering};

    enum FakeKey {
        X25519(StaticSecret),
        MlKem(DecapsulationKey768),
    }

    struct FakeServer {
        keys: Vec<FakeKey>,
        pubkeys: Vec<Vec<u8>>,
        hash32s: Vec<[u8; 32]>,
        relays_length: usize,
        xor_mode: XorMode,
        /// Ticket validity seconds the server issues (0 = no ticket).
        seconds: u32,
        padding: String,
        sessions: Arc<Mutex<HashMap<[u8; 16], [u8; 64]>>>,
        zero_rtt_count: AtomicUsize,
    }

    impl FakeServer {
        fn new(
            keys: Vec<FakeKey>,
            xor_mode: XorMode,
            seconds: u32,
            padding: &str,
        ) -> Arc<Self> {
            let mut pubkeys = Vec::new();
            let mut hash32s = Vec::new();
            let mut relays_length = 0usize;
            for key in &keys {
                // `raw` is the static pubkey (for hash32); the relay
                // material is the X25519 ephemeral pubkey (32B) or the
                // ML-KEM-768 ciphertext (1088B) — NOT the 1184-byte
                // encapsulation key.
                let (raw, material_len) = match key {
                    FakeKey::X25519(s) => {
                        (PublicKey::from(s).as_bytes().to_vec(), 32)
                    }
                    FakeKey::MlKem(dk) => (
                        dk.encapsulation_key().to_bytes().as_slice().to_vec(),
                        MLKEM768_CT_LEN,
                    ),
                };
                relays_length += material_len + 32;
                hash32s.push(hash32(&raw));
                pubkeys.push(raw);
            }
            relays_length -= 32;
            Arc::new(Self {
                keys,
                pubkeys,
                hash32s,
                relays_length,
                xor_mode,
                seconds,
                padding: padding.to_string(),
                sessions: Arc::new(Mutex::new(HashMap::new())),
                zero_rtt_count: AtomicUsize::new(0),
            })
        }

        fn with_reject_tickets(self: &Arc<Self>) -> Arc<Self> {
            // Fresh server sharing nothing (unknown tickets).
            Self::new(
                vec![FakeKey::X25519(StaticSecret::from(GO_STAT_PRIV))],
                self.xor_mode,
                self.seconds,
                &self.padding,
            )
        }

        async fn serve(
            self: &Arc<Self>,
            mut stream: tokio::io::DuplexStream,
        ) -> io::Result<()> {
            let mut iv_and_relays =
                vec![0u8; 16 + self.relays_length];
            stream.read_exact(&mut iv_and_relays).await?;
            let iv: [u8; 16] =
                iv_and_relays[..16].try_into().expect("16-byte IV");
            let mut relays = iv_and_relays[16..].to_vec();
            // Unmask the relay chain (server.go order).
            let mut nfs_key = Vec::new();
            let mut last_ctr: Option<Ctr128BE<Aes256>> = None;
            let mut offset = 0usize;
            for (j, key) in self.keys.iter().enumerate() {
                if let Some(ctr) = last_ctr.as_mut() {
                    ctr.apply_keystream(&mut relays[offset..offset + 32]);
                }
                let index = match key {
                    FakeKey::X25519(_) => 32,
                    FakeKey::MlKem(_) => MLKEM768_CT_LEN,
                };
                if self.xor_mode != XorMode::Native {
                    let mut ctr = new_ctr(&self.pubkeys[j], &iv);
                    ctr.apply_keystream(&mut relays[offset..offset + index]);
                }
                match key {
                    FakeKey::X25519(priv_key) => {
                        let peer_bytes: [u8; 32] = relays
                            [offset..offset + 32]
                            .try_into()
                            .expect("32-byte pubkey");
                        if peer_bytes[31] > 127 {
                            return Err(io_invalid(
                                "highest bit of peer X25519 pubkey is set",
                            ));
                        }
                        let shared = priv_key
                            .diffie_hellman(&PublicKey::from(peer_bytes));
                        if !shared.was_contributory() {
                            return Err(io_invalid(
                                "non-contributory X25519 shared secret",
                            ));
                        }
                        nfs_key = shared.as_bytes().to_vec();
                    }
                    FakeKey::MlKem(dk) => {
                        let shared = dk
                            .decapsulate_slice(&relays[offset..offset + index])
                            .map_err(|_| {
                                io_invalid("ML-KEM decapsulation failed")
                            })?;
                        nfs_key = shared.as_slice().to_vec();
                    }
                }
                if j == self.keys.len() - 1 {
                    break;
                }
                offset += index;
                let mut ctr = new_ctr(&nfs_key, &iv);
                ctr.apply_keystream(&mut relays[offset..offset + 32]);
                if relays[offset..offset + 32] != self.hash32s[j + 1] {
                    return Err(io_invalid("unexpected hash32 in relay chain"));
                }
                last_ctr = Some(ctr);
                offset += 32;
            }
            let mut nfs = RecordAead::new(&iv, &nfs_key);
            let mut sealed_len = [0u8; 18];
            stream.read_exact(&mut sealed_len).await?;
            let len_plain = nfs.open(&sealed_len, &[]).map_err(|_| {
                io_invalid("server: failed to open hello length")
            })?;
            let length = decode_length(&len_plain[..2]);

            if length == 32 {
                return self
                    .serve_0rtt(stream, nfs, nfs_key, iv)
                    .await;
            }
            self.serve_1rtt(stream, nfs, nfs_key, iv, length).await
        }

        async fn serve_0rtt(
            self: &Arc<Self>,
            mut stream: tokio::io::DuplexStream,
            mut nfs: RecordAead,
            nfs_key: Vec<u8>,
            iv: [u8; 16],
        ) -> io::Result<()> {
            self.zero_rtt_count.fetch_add(1, Ordering::SeqCst);
            let mut sealed_ticket = vec![0u8; 32];
            stream.read_exact(&mut sealed_ticket).await?;
            let ticket_plain = nfs.open(&sealed_ticket, &[]).map_err(|_| {
                io_invalid("server: failed to open 0-RTT ticket")
            })?;
            let ticket: [u8; 16] =
                ticket_plain[..16].try_into().expect("16-byte ticket");
            let pfs_key = {
                let sessions = self.sessions.lock().unwrap();
                sessions.get(&ticket).copied()
            };
            let Some(pfs_key) = pfs_key else {
                // Expired/unknown ticket: write noise that fails
                // DecodeHeader, like server.go, then fail.
                let mut noise = [0u8; 100];
                rand::rng().fill_bytes(&mut noise);
                noise[0] = 0; // guarantees an invalid header
                stream.write_all(&noise).await?;
                return Err(io_invalid("server: expired ticket"));
            };
            let mut united = Vec::with_capacity(96);
            united.extend_from_slice(&pfs_key);
            united.extend_from_slice(&nfs_key);
            let mut server_random = [0u8; 16];
            rand::rng().fill_bytes(&mut server_random);
            let upload = RecordAead::new(&server_random, &united);
            let download = RecordAead::new(&sealed_ticket, &united);
            let xor = if self.xor_mode == XorMode::Random {
                Some(XorState::new(
                    new_ctr(&united, &server_random),
                    Some(new_ctr(&united, &iv)),
                    16,
                    0,
                ))
            } else {
                None
            };
            let mut conn = TestConn {
                inner: stream,
                upload,
                download,
                united,
                xor,
                pre_write: Some(server_random.to_vec()),
            };
            Self::echo_loop(&mut conn).await
        }

        #[allow(clippy::too_many_arguments)]
        async fn serve_1rtt(
            self: &Arc<Self>,
            mut stream: tokio::io::DuplexStream,
            mut nfs: RecordAead,
            nfs_key: Vec<u8>,
            iv: [u8; 16],
            length: usize,
        ) -> io::Result<()> {
            if length < MLKEM768_EK_LEN + 32 + 16 {
                return Err(io_invalid("server: PFS exchange too short"));
            }
            let mut sealed = vec![0u8; length];
            stream.read_exact(&mut sealed).await?;
            let plain = nfs.open(&sealed, &[]).map_err(|_| {
                io_invalid("server: failed to open PFS pubkeys")
            })?;
            let ek = EncapsulationKey768::new(
                &KemKey::<EncapsulationKey768>::try_from(&plain[..1184])
                    .map_err(|_| io_invalid("bad ML-KEM ek"))?,
            )
            .map_err(|_| io_invalid("bad ML-KEM ek"))?;
            let (ct, ss1) = ek.encapsulate_with_rng(&mut rand::rng());
            let mut seph = [0u8; 32];
            rand::rng().fill_bytes(&mut seph);
            let ssecret = StaticSecret::from(seph);
            let spub = PublicKey::from(&ssecret);
            let peer_bytes: [u8; 32] = plain[1184..1216]
                .try_into()
                .expect("32-byte pubkey");
            let ss2 = ssecret.diffie_hellman(&PublicKey::from(peer_bytes));
            let mut pfs_key = [0u8; 64];
            pfs_key[..32].copy_from_slice(ss1.as_slice());
            pfs_key[32..].copy_from_slice(ss2.as_bytes());
            let mut pfs_pub = Vec::with_capacity(1120);
            pfs_pub.extend_from_slice(ct.as_slice());
            pfs_pub.extend_from_slice(spub.as_bytes());
            let mut united = Vec::with_capacity(96);
            united.extend_from_slice(&pfs_key);
            united.extend_from_slice(&nfs_key);
            let mut upload = RecordAead::new(&pfs_pub, &united);
            let download = RecordAead::new(&plain, &united);

            let mut ticket = [0u8; 16];
            rand::rng().fill_bytes(&mut ticket);
            ticket[..2].copy_from_slice(&(self.seconds as u16).to_be_bytes());
            if self.seconds > 0 {
                self.sessions
                    .lock()
                    .unwrap()
                    .insert(ticket, pfs_key);
            }
            let (pad_len, _lens, _gaps) = {
                let (lens, gaps) =
                    parse_padding(&self.padding).expect("valid padding");
                roll_padding(&lens, &gaps, &mut rand::rng())
            };
            let sealed_pfs =
                nfs.seal_with_nonce(&MAX_NONCE, &pfs_pub, &[]);
            let sealed_ticket = upload.seal(&ticket, &[]);
            let ct3 = upload.seal(&encode_length(pad_len - 18), &[]);
            let zeros = vec![0u8; pad_len - 34];
            let ct4 = upload.seal(&zeros, &[]);
            let mut hello = Vec::new();
            hello.extend_from_slice(&sealed_pfs);
            hello.extend_from_slice(&sealed_ticket);
            hello.extend_from_slice(&ct3);
            hello.extend_from_slice(&ct4);
            stream.write_all(&hello).await?;

            // Read the client's padding (nfsAEAD nonces 3 and 4).
            let mut sealed_len = [0u8; 18];
            stream.read_exact(&mut sealed_len).await?;
            let len_plain = nfs.open(&sealed_len, &[]).map_err(|_| {
                io_invalid("server: failed to open client padding length")
            })?;
            let client_pad_len = decode_length(&len_plain[..2]);
            let mut sealed_pad = vec![0u8; client_pad_len];
            stream.read_exact(&mut sealed_pad).await?;
            nfs.open(&sealed_pad, &[]).map_err(|_| {
                io_invalid("server: failed to open client padding")
            })?;

            let xor = if self.xor_mode == XorMode::Random {
                Some(XorState::new(
                    new_ctr(&united, &ticket),
                    Some(new_ctr(&united, &iv)),
                    0,
                    0,
                ))
            } else {
                None
            };
            let mut conn = TestConn {
                inner: stream,
                upload,
                download,
                united,
                xor,
                pre_write: None,
            };
            Self::echo_loop(&mut conn).await
        }

        async fn echo_loop<S>(conn: &mut TestConn<S>) -> io::Result<()>
        where
            S: AsyncRead + AsyncWrite + Unpin,
        {
            loop {
                match conn.read_record().await {
                    Ok(data) => conn.write_record(&data).await?,
                    Err(e)
                        if e.kind() == io::ErrorKind::UnexpectedEof =>
                    {
                        return Ok(());
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }

    /// Minimal record layer for the fake server (whole-buffer XOR
    /// transforms, which are equivalent to Go's per-chunk transforms
    /// because the transform is order-preserving over the byte stream).
    struct TestConn<S> {
        inner: S,
        upload: RecordAead,
        download: RecordAead,
        united: Vec<u8>,
        xor: Option<XorState>,
        pre_write: Option<Vec<u8>>,
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> TestConn<S> {
        async fn read_record(&mut self) -> io::Result<Vec<u8>> {
            let mut header = [0u8; 5];
            self.inner.read_exact(&mut header).await?;
            if let Some(xor) = self.xor.as_mut() {
                xor.apply_in(&mut header);
            }
            let len = decode_header(&header)
                .map_err(|_| io_invalid("test server: bad record header"))?;
            let mut ct = vec![0u8; len];
            self.inner.read_exact(&mut ct).await?;
            if let Some(xor) = self.xor.as_mut() {
                xor.apply_in(&mut ct);
            }
            let mut new_aead = None;
            if self.download.nonce_is_max() {
                let mut ctx = Vec::with_capacity(5 + ct.len());
                ctx.extend_from_slice(&header);
                ctx.extend_from_slice(&ct);
                new_aead = Some(RecordAead::new(&ctx, &self.united));
            }
            let pt = self
                .download
                .open(&ct, &header)
                .map_err(|_| io_invalid("test server: failed to open record"))?;
            if let Some(aead) = new_aead {
                self.download = aead;
            }
            Ok(pt)
        }

        async fn write_record(&mut self, data: &[u8]) -> io::Result<()> {
            let mut header = [0u8; 5];
            encode_header(&mut header, data.len() + 16);
            let rekey = self.upload.nonce_is_max();
            let ct = self.upload.seal(data, &header);
            let mut record = Vec::with_capacity(5 + ct.len());
            record.extend_from_slice(&header);
            record.extend_from_slice(&ct);
            if rekey {
                self.upload = RecordAead::new(&record, &self.united);
            }
            let mut out = Vec::new();
            if let Some(pre) = self.pre_write.take() {
                out.extend_from_slice(&pre);
            }
            out.extend_from_slice(&record);
            if let Some(xor) = self.xor.as_mut() {
                xor.apply_out(&mut out);
            }
            self.inner.write_all(&out).await
        }
    }

    // --- handshake tests ---

    fn x25519_server() -> Arc<FakeServer> {
        FakeServer::new(
            vec![FakeKey::X25519(StaticSecret::from(GO_STAT_PRIV))],
            XorMode::Native,
            0,
            "100-35-35",
        )
    }

    struct Harness {
        client: Arc<EncryptionClient>,
        server: Arc<FakeServer>,
    }

    impl Harness {
        fn new(config_value: &str, server: Arc<FakeServer>) -> Self {
            let client = EncryptionClient::from_config(config_value)
                .unwrap()
                .unwrap();
            Self { client, server }
        }

        async fn connect(
            &self,
            buf_size: usize,
        ) -> (AnyStream, tokio::task::JoinHandle<io::Result<()>>) {
            let (a, b) = tokio::io::duplex(buf_size);
            let server = Arc::clone(&self.server);
            let task = tokio::spawn(async move {
                let r = server.serve(b).await;
                if let Err(e) = &r {
                    eprintln!("fake server error: {e}");
                }
                r
            });
            // No test may hang forever: a stuck handshake fails loudly.
            let conn = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                self.client.handshake(Box::new(a)),
            )
            .await
            .expect("handshake timed out")
            .unwrap();
            (conn, task)
        }

        async fn echo(
            &self,
            buf_size: usize,
            payload: &[u8],
        ) -> Vec<u8> {
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                self.echo_inner(buf_size, payload),
            )
            .await
            .expect("echo timed out")
        }

        async fn echo_inner(
            &self,
            buf_size: usize,
            payload: &[u8],
        ) -> Vec<u8> {
            let (mut conn, task) = self.connect(buf_size).await;
            conn.write_all(payload).await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 100];
            while got.len() < payload.len() {
                let n = conn.read(&mut buf).await.unwrap();
                assert!(n > 0, "unexpected EOF from echo server");
                got.extend_from_slice(&buf[..n]);
            }
            drop(conn);
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                task,
            )
            .await
            .expect("server task hung")
            .expect("server task panicked")
            .unwrap();
            got
        }
    }

    #[tokio::test]
    async fn handshake_native_1rtt_echo() {
        let h = Harness::new(
            &x25519_config("native", "1rtt", "100-35-35"),
            x25519_server(),
        );
        let payload = b"hello vlessenc";
        assert_eq!(h.echo(4096, payload).await, payload);
        // Empty writes are Ok(0); large payloads split into records.
        // A 65536-byte duplex is used here on purpose: with a 4096-byte
        // duplex the client (writes all records, then reads) and the
        // server (echoes each record before reading the next) deadlock
        // once both directions fill — an artifact of the in-memory
        // duplex, not of the record layer (real TCP has large buffers
        // and the peer reads continuously).
        let big: Vec<u8> = (0..20000).map(|i| (i % 251) as u8).collect();
        assert_eq!(h.echo(65536, &big).await, big);
        let (mut conn, task) = h.connect(4096).await;
        assert_eq!(conn.write(&[]).await.unwrap(), 0);
        drop(conn);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn handshake_xorpub_and_random_echo() {
        for mode in ["xorpub", "random"] {
            let server = FakeServer::new(
                vec![FakeKey::X25519(StaticSecret::from(GO_STAT_PRIV))],
                if mode == "xorpub" {
                    XorMode::XorPub
                } else {
                    XorMode::Random
                },
                0,
                "100-35-35",
            );
            let h = Harness::new(
                &x25519_config(mode, "1rtt", "100-35-35"),
                server,
            );
            let payload = b"xor mode echo";
            assert_eq!(h.echo(4096, payload).await, payload, "mode {mode}");
        }
    }

    #[test]
    fn mlkem_roundtrip_direct() {
        let seed = [7u8; 64];
        let dk = DecapsulationKey768::from_seed(
            ml_kem::Seed::try_from(seed.as_slice()).unwrap(),
        );
        let ek = dk.encapsulation_key().clone();
        // Round-trip through the exact parse path the config uses.
        let key_arr =
            KemKey::<EncapsulationKey768>::try_from(ek.to_bytes().as_slice())
                .unwrap();
        let ek2 = EncapsulationKey768::new(&key_arr).unwrap();
        assert_eq!(ek.to_bytes(), ek2.to_bytes());
        let (ct, ss1) = ek2.encapsulate_with_rng(&mut rand::rng());
        assert_eq!(ct.as_slice().len(), MLKEM768_CT_LEN);
        let ss2 = dk.decapsulate_slice(ct.as_slice()).unwrap();
        assert_eq!(ss1.as_slice(), ss2.as_slice());
    }

    #[tokio::test]
    async fn handshake_single_mlkem() {
        let seed = [7u8; 64];
        let dk = DecapsulationKey768::from_seed(
            ml_kem::Seed::try_from(seed.as_slice()).unwrap(),
        );
        let ek = dk.encapsulation_key().clone();
        let server =
            FakeServer::new(vec![FakeKey::MlKem(dk)], XorMode::Native, 0, "100-35-35");
        let h = Harness::new(
            &format!(
                "mlkem768x25519plus.native.1rtt.{}.100-35-35",
                b64(ek.to_bytes().as_slice())
            ),
            server,
        );
        assert_eq!(h.echo(4096, b"single mlkem").await, b"single mlkem");
    }

    #[tokio::test]
    async fn handshake_multikey_both_orders() {
        // Deterministic ML-KEM-768 keypair from a fixed seed so the test
        // server can hold the matching decapsulation key.
        let seed = [7u8; 64];
        let dk = DecapsulationKey768::from_seed(
            ml_kem::Seed::try_from(seed.as_slice()).unwrap(),
        );
        let ek = dk.encapsulation_key().clone();
        for order in [0, 1] {
            let (client_keys, server_keys) = if order == 0 {
                (
                    format!(
                        "{}.{}",
                        b64(&go_stat_pub()),
                        b64(ek.to_bytes().as_slice())
                    ),
                    vec![
                        FakeKey::X25519(StaticSecret::from(GO_STAT_PRIV)),
                        FakeKey::MlKem(dk.clone()),
                    ],
                )
            } else {
                (
                    format!(
                        "{}.{}",
                        b64(ek.to_bytes().as_slice()),
                        b64(&go_stat_pub())
                    ),
                    vec![
                        FakeKey::MlKem(dk.clone()),
                        FakeKey::X25519(StaticSecret::from(GO_STAT_PRIV)),
                    ],
                )
            };
            let server = FakeServer::new(
                server_keys,
                XorMode::Native,
                0,
                "100-35-35",
            );
            let h = Harness::new(
                &format!(
                    "mlkem768x25519plus.native.1rtt.{client_keys}.100-35-35"
                ),
                server,
            );
            let payload = b"multikey relay echo";
            assert_eq!(
                h.echo(4096, payload).await,
                payload,
                "order {order}"
            );
        }
    }

    #[tokio::test]
    async fn handshake_default_padding() {
        let h = Harness::new(
            &x25519_config("native", "1rtt", ""),
            x25519_server(),
        );
        assert_eq!(h.echo(8192, b"default padding").await, b"default padding");
    }

    #[tokio::test]
    async fn handshake_small_duplex_split_delivery() {
        let h = Harness::new(
            &x25519_config("random", "1rtt", "100-35-35"),
            FakeServer::new(
                vec![FakeKey::X25519(StaticSecret::from(GO_STAT_PRIV))],
                XorMode::Random,
                0,
                "100-35-35",
            ),
        );
        // A 64-byte duplex forces every hello/record to arrive split into
        // many small chunks.
        assert_eq!(
            h.echo(64, b"split delivery").await,
            b"split delivery"
        );
    }

    #[tokio::test]
    async fn handshake_0rtt_roundtrip() {
        let server = FakeServer::new(
            vec![FakeKey::X25519(StaticSecret::from(GO_STAT_PRIV))],
            XorMode::Native,
            3600,
            "100-35-35",
        );
        let h = Harness::new(
            &x25519_config("native", "0rtt", "100-35-35"),
            Arc::clone(&server),
        );
        // First connection: 1-RTT, stores the ticket.
        assert_eq!(h.echo(4096, b"first").await, b"first");
        assert_eq!(server.zero_rtt_count.load(Ordering::SeqCst), 0);
        assert!(h.client.ticket.lock().unwrap().is_some());
        // Second and third connections: 0-RTT.
        assert_eq!(h.echo(4096, b"second").await, b"second");
        assert_eq!(server.zero_rtt_count.load(Ordering::SeqCst), 1);
        assert_eq!(h.echo(4096, b"third").await, b"third");
        assert_eq!(server.zero_rtt_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn handshake_0rtt_rejected_ticket_expires() {
        let server_a = FakeServer::new(
            vec![FakeKey::X25519(StaticSecret::from(GO_STAT_PRIV))],
            XorMode::Native,
            3600,
            "100-35-35",
        );
        let h = Harness::new(
            &x25519_config("native", "0rtt", "100-35-35"),
            Arc::clone(&server_a),
        );
        assert_eq!(h.echo(4096, b"first").await, b"first");
        assert!(h.client.ticket.lock().unwrap().is_some());

        // A fresh server that never saw the ticket rejects it.
        let server_b = server_a.with_reject_tickets();
        let hb =
            Harness { client: Arc::clone(&h.client), server: server_b };
        let (mut conn, task) = hb.connect(4096).await;
        // The 0-RTT hello goes out with the first record write; the
        // server answers with noise, so the first read must fail with the
        // distinguished "new handshake needed" error.
        let _ = conn.write_all(b"x").await;
        let mut buf = [0u8; 16];
        let err = conn.read(&mut buf).await.unwrap_err();
        assert!(
            err.to_string().contains("new handshake needed"),
            "unexpected error: {err}"
        );
        drop(conn);
        let _ = task.await;
        // The ticket is expired, so the next dial is a full 1-RTT.
        assert!(h.client.ticket.lock().unwrap().is_none());
        assert_eq!(server_a.zero_rtt_count.load(Ordering::SeqCst), 0);
        assert_eq!(h.echo(4096, b"after-reject").await, b"after-reject");
    }
}
