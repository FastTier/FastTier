//! VMess AEAD wire protocol (Xray-core compatible, TCP command,
//! AES-128-GCM body with chunk masking and global padding).
//!
//! The legacy MD5-timestamp authentication is not implemented; only the AEAD
//! header introduced with alterId 0 is. EasyTier packets travel inside the
//! chunked body stream, so a `vmess://` link is indistinguishable from a VMess
//! proxy connection on the wire and works behind or in front of Xray.
//!
//! URL forms mirror [`super::vless`]:
//!
//! * client: `vmess://<uuid>@host:port[?dest=host:port]` (or `?uuid=`)
//! * listener: `vmess://0.0.0.0:port?uuid=<uuid>[,<uuid>...]`

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{SystemTime, UNIX_EPOCH},
};

use aes::{
    Aes128,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit as _, generic_array::GenericArray},
};
use aes_gcm::{Aes128Gcm, Nonce, aead::Aead, aead::Payload};
use bytes::{Buf, BytesMut};
use md5::{Digest as _, Md5};
use rand::{Rng, RngCore};
use sha2::Sha256;
use sha3::{
    Shake128,
    digest::{ExtendableOutput, Update, XofReader},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

pub use super::vless::{VlessAddr as VmessAddr, VlessDest as VmessDest};
use crate::socket::tcp::VirtualTcpSocket;

const VERSION: u8 = 1;
const CMD_TCP: u8 = 1;
const SECURITY_AES_128_GCM: u8 = 3;
const OPTION_CHUNK_STREAM: u8 = 1;
const OPTION_CHUNK_MASKING: u8 = 4;
const OPTION_GLOBAL_PADDING: u8 = 8;
const SUPPORTED_OPTIONS: u8 = OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING | OPTION_GLOBAL_PADDING;
const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 2;
const ATYP_IPV6: u8 = 3;
const TAG_LEN: usize = 16;
const MAX_CHUNK_PAYLOAD: usize = 8192;
const MAX_HEADER_LEN: usize = 4096;
/// Accepted clock difference for the auth id, as in Xray.
const AUTH_ID_SKEW_SECS: u64 = 120;

const KDF_SALT: &[u8] = b"VMess AEAD KDF";
const CMD_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    Sha256::digest(data).into()
}

/// HMAC over an arbitrary 64-byte-block hash function.
fn hmac(hash: &dyn Fn(&[u8]) -> [u8; 32], key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&hash(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend(block.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(message);
    let inner = hash(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend(block.iter().map(|byte| byte ^ 0x5c));
    outer.extend_from_slice(&inner);
    hash(&outer)
}

/// VMess's nested-HMAC key derivation: each path element wraps the previous
/// hash function in another HMAC layer.
fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn level(path: &[&[u8]], data: &[u8]) -> [u8; 32] {
        match path.split_last() {
            None => hmac(&sha256, KDF_SALT, data),
            Some((last, rest)) => hmac(&|chunk| level(rest, chunk), last, data),
        }
    }
    level(path, key)
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    kdf(key, path)[..16].try_into().unwrap()
}

fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    kdf(key, path)[..12].try_into().unwrap()
}

fn cmd_key(uuid: &Uuid) -> [u8; 16] {
    let mut input = Vec::with_capacity(16 + CMD_KEY_SUFFIX.len());
    input.extend_from_slice(uuid.as_bytes());
    input.extend_from_slice(CMD_KEY_SUFFIX);
    Md5::digest(&input).into()
}

fn gcm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    Aes128Gcm::new(key.into())
        .encrypt(Nonce::from_slice(nonce), Payload { msg: plain, aad })
        .expect("aes-gcm sealing cannot fail for in-memory buffers")
}

fn gcm_open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    cipher: &[u8],
) -> io::Result<Vec<u8>> {
    Aes128Gcm::new(key.into())
        .decrypt(Nonce::from_slice(nonce), Payload { msg: cipher, aad })
        .map_err(|_| invalid("vmess aead authentication failed"))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn auth_id_cipher(cmd_key: &[u8; 16]) -> Aes128 {
    Aes128::new(&kdf16(cmd_key, &[b"AES Auth ID Encryption"]).into())
}

fn create_auth_id(cmd_key: &[u8; 16], timestamp: u64) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[..8].copy_from_slice(&timestamp.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut block[8..12]);
    let crc = crc32fast::hash(&block[..12]);
    block[12..].copy_from_slice(&crc.to_be_bytes());
    let mut generic = GenericArray::from(block);
    auth_id_cipher(cmd_key).encrypt_block(&mut generic);
    generic.into()
}

/// Returns the embedded timestamp when `auth_id` is valid for `cmd_key`.
fn open_auth_id(cmd_key: &[u8; 16], auth_id: &[u8; 16]) -> Option<u64> {
    let mut generic = GenericArray::from(*auth_id);
    auth_id_cipher(cmd_key).decrypt_block(&mut generic);
    let block: [u8; 16] = generic.into();
    if crc32fast::hash(&block[..12]).to_be_bytes() != block[12..] {
        return None;
    }
    Some(u64::from_be_bytes(block[..8].try_into().unwrap()))
}

fn fnv1a(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}

/// Encrypt a request header: `auth_id | len | nonce | header`.
fn seal_header(cmd_key: &[u8; 16], timestamp: u64, header: &[u8]) -> Vec<u8> {
    let auth_id = create_auth_id(cmd_key, timestamp);
    let mut nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut nonce);
    let len = (header.len() as u16).to_be_bytes();
    let len_sealed = gcm_seal(
        &kdf16(cmd_key, &[b"VMess Header AEAD Key_Length", &auth_id, &nonce]),
        &kdf12(cmd_key, &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce]),
        &auth_id,
        &len,
    );
    let header_sealed = gcm_seal(
        &kdf16(cmd_key, &[b"VMess Header AEAD Key", &auth_id, &nonce]),
        &kdf12(cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &nonce]),
        &auth_id,
        header,
    );
    let mut out = Vec::with_capacity(16 + len_sealed.len() + 8 + header_sealed.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&len_sealed);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&header_sealed);
    out
}

/// Per-direction body cipher: AES-128-GCM chunks, masked sizes and padding.
struct ChunkCodec {
    cipher: Aes128Gcm,
    iv: [u8; 16],
    count: u16,
    mask: Box<dyn XofReader + Send>,
    options: u8,
}

impl ChunkCodec {
    fn new(key: &[u8; 16], iv: &[u8; 16], options: u8) -> Self {
        let mut shake = Shake128::default();
        shake.update(iv);
        Self {
            cipher: Aes128Gcm::new(key.into()),
            iv: *iv,
            count: 0,
            mask: Box::new(shake.finalize_xof()),
            options,
        }
    }

    fn next_mask(&mut self) -> u16 {
        let mut word = [0u8; 2];
        self.mask.read(&mut word);
        u16::from_be_bytes(word)
    }

    fn padding_len(&mut self) -> usize {
        if self.options & OPTION_GLOBAL_PADDING != 0 {
            usize::from(self.next_mask() % 64)
        } else {
            0
        }
    }

    fn size_mask(&mut self) -> u16 {
        if self.options & OPTION_CHUNK_MASKING != 0 {
            self.next_mask()
        } else {
            0
        }
    }

    fn nonce(&mut self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&self.count.to_be_bytes());
        nonce[2..].copy_from_slice(&self.iv[2..12]);
        self.count = self.count.wrapping_add(1);
        nonce
    }

    /// Encode one chunk; an empty payload is the end-of-stream marker.
    fn encode(&mut self, payload: &[u8], out: &mut Vec<u8>) {
        let nonce = self.nonce();
        let sealed = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce), payload)
            .expect("aes-gcm sealing cannot fail for in-memory buffers");
        let padding = self.padding_len();
        let size = (sealed.len() + padding) as u16 ^ self.size_mask();
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&sealed);
        if padding > 0 {
            let start = out.len();
            out.resize(start + padding, 0);
            rand::thread_rng().fill_bytes(&mut out[start..]);
        }
    }
}

/// Decoder-side view of the chunk codec, split so a half-read chunk keeps the
/// padding it already consumed from the mask stream.
#[derive(Clone, Copy)]
struct PendingChunk {
    wire_len: usize,
    padding: usize,
}

enum ReadStage {
    /// Client only: the encrypted response header.
    ResponseLength,
    ResponseBody(usize),
    Chunks,
    Eof,
}

pub struct VmessStream<S> {
    inner: S,
    reader: ChunkCodec,
    writer: ChunkCodec,
    stage: ReadStage,
    response: Option<ResponseKeys>,
    raw: BytesMut,
    pending: Option<PendingChunk>,
    plain: BytesMut,
    out: Vec<u8>,
    out_pos: usize,
    shutdown_sent: bool,
}

struct ResponseKeys {
    key: [u8; 16],
    iv: [u8; 16],
    expected_v: u8,
}

impl<S> VmessStream<S> {
    fn new(
        inner: S,
        reader: ChunkCodec,
        writer: ChunkCodec,
        stage: ReadStage,
        response: Option<ResponseKeys>,
    ) -> Self {
        Self {
            inner,
            reader,
            writer,
            stage,
            response,
            raw: BytesMut::with_capacity(MAX_CHUNK_PAYLOAD + 64),
            pending: None,
            plain: BytesMut::new(),
            out: Vec::new(),
            out_pos: 0,
            shutdown_sent: false,
        }
    }
}

fn body_keys(request_key: &[u8; 16], request_iv: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    (
        sha256(request_key)[..16].try_into().unwrap(),
        sha256(request_iv)[..16].try_into().unwrap(),
    )
}

/// Send the request and return the stream to carry EasyTier packets.
pub async fn connect<S>(
    mut stream: S,
    uuid: &Uuid,
    dest: &VmessDest,
) -> io::Result<VmessStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let cmd_key = cmd_key(uuid);
    let (key, iv, response_v, options, header) = {
        let mut rng = rand::thread_rng();
        let mut key = [0u8; 16];
        let mut iv = [0u8; 16];
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut iv);
        let response_v: u8 = rng.r#gen();
        let padding_len = rng.gen_range(0..16usize);
        let options = SUPPORTED_OPTIONS;

        let mut header = Vec::with_capacity(64 + padding_len);
        header.push(VERSION);
        header.extend_from_slice(&iv);
        header.extend_from_slice(&key);
        header.push(response_v);
        header.push(options);
        header.push(((padding_len as u8) << 4) | SECURITY_AES_128_GCM);
        header.push(0);
        header.push(CMD_TCP);
        header.extend_from_slice(&dest.port.to_be_bytes());
        match &dest.addr {
            VmessAddr::Ip(std::net::IpAddr::V4(ip)) => {
                header.push(ATYP_IPV4);
                header.extend_from_slice(&ip.octets());
            }
            VmessAddr::Domain(domain) => {
                header.push(ATYP_DOMAIN);
                header.push(domain.len() as u8);
                header.extend_from_slice(domain.as_bytes());
            }
            VmessAddr::Ip(std::net::IpAddr::V6(ip)) => {
                header.push(ATYP_IPV6);
                header.extend_from_slice(&ip.octets());
            }
        }
        let start = header.len();
        header.resize(start + padding_len, 0);
        rng.fill_bytes(&mut header[start..]);
        header.extend_from_slice(&fnv1a(&header).to_be_bytes());
        (key, iv, response_v, options, header)
    };

    stream
        .write_all(&seal_header(&cmd_key, now_secs(), &header))
        .await?;
    stream.flush().await?;

    let (response_key, response_iv) = body_keys(&key, &iv);
    Ok(VmessStream::new(
        stream,
        ChunkCodec::new(&response_key, &response_iv, options),
        ChunkCodec::new(&key, &iv, options),
        ReadStage::ResponseLength,
        Some(ResponseKeys {
            key: response_key,
            iv: response_iv,
            expected_v: response_v,
        }),
    ))
}

/// Read and authenticate one request, send the response header, and return
/// the body stream together with the requested destination.
pub async fn accept<S>(mut stream: S, allowed: &[Uuid]) -> io::Result<(VmessStream<S>, VmessDest)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut auth_id = [0u8; 16];
    stream.read_exact(&mut auth_id).await?;
    let now = now_secs();
    // Check every user so the time taken does not reveal which one matched.
    let mut matched = None;
    for uuid in allowed {
        let key = cmd_key(uuid);
        if let Some(timestamp) = open_auth_id(&key, &auth_id)
            && now.abs_diff(timestamp) <= AUTH_ID_SKEW_SECS
            && matched.is_none()
        {
            matched = Some(key);
        }
    }
    let Some(cmd_key) = matched else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vmess auth id is not valid for any allowed uuid",
        ));
    };

    let mut len_sealed = [0u8; 2 + TAG_LEN];
    stream.read_exact(&mut len_sealed).await?;
    let mut nonce = [0u8; 8];
    stream.read_exact(&mut nonce).await?;
    let len = gcm_open(
        &kdf16(&cmd_key, &[b"VMess Header AEAD Key_Length", &auth_id, &nonce]),
        &kdf12(&cmd_key, &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce]),
        &auth_id,
        &len_sealed,
    )?;
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    if !(41..=MAX_HEADER_LEN).contains(&len) {
        return Err(invalid("vmess header length is out of range"));
    }
    let mut header_sealed = vec![0u8; len + TAG_LEN];
    stream.read_exact(&mut header_sealed).await?;
    let header = gcm_open(
        &kdf16(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &nonce]),
        &kdf12(&cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &nonce]),
        &auth_id,
        &header_sealed,
    )?;

    let (checked, checksum) = header.split_at(header.len() - 4);
    if fnv1a(checked).to_be_bytes() != checksum {
        return Err(invalid("vmess header checksum mismatch"));
    }
    let mut cursor = checked;
    let mut take = |count: usize| -> io::Result<&[u8]> {
        if cursor.len() < count {
            return Err(invalid("vmess header is truncated"));
        }
        let (head, rest) = cursor.split_at(count);
        cursor = rest;
        Ok(head)
    };
    if take(1)?[0] != VERSION {
        return Err(invalid("unsupported vmess version"));
    }
    let iv: [u8; 16] = take(16)?.try_into().unwrap();
    let key: [u8; 16] = take(16)?.try_into().unwrap();
    let response_v = take(1)?[0];
    let options = take(1)?[0];
    let padding_security = take(1)?[0];
    take(1)?;
    let cmd = take(1)?[0];
    if cmd != CMD_TCP {
        return Err(invalid(format!("unsupported vmess command {cmd}")));
    }
    if padding_security & 0x0f != SECURITY_AES_128_GCM {
        return Err(invalid("only vmess aes-128-gcm is supported"));
    }
    if options & OPTION_CHUNK_STREAM == 0 || options & !SUPPORTED_OPTIONS != 0 {
        return Err(invalid(format!("unsupported vmess options {options:#x}")));
    }
    let port = u16::from_be_bytes(take(2)?.try_into().unwrap());
    let addr = match take(1)?[0] {
        ATYP_IPV4 => {
            let octets: [u8; 4] = take(4)?.try_into().unwrap();
            VmessAddr::Ip(std::net::Ipv4Addr::from(octets).into())
        }
        ATYP_DOMAIN => {
            let len = usize::from(take(1)?[0]);
            VmessAddr::Domain(
                String::from_utf8(take(len)?.to_vec())
                    .map_err(|_| invalid("vmess domain is not utf-8"))?,
            )
        }
        ATYP_IPV6 => {
            let octets: [u8; 16] = take(16)?.try_into().unwrap();
            VmessAddr::Ip(std::net::Ipv6Addr::from(octets).into())
        }
        other => return Err(invalid(format!("unknown vmess address type {other}"))),
    };
    take(usize::from(padding_security >> 4))?;

    let (response_key, response_iv) = body_keys(&key, &iv);
    let mut response = VmessStream::new(
        stream,
        ChunkCodec::new(&key, &iv, options),
        ChunkCodec::new(&response_key, &response_iv, options),
        ReadStage::Chunks,
        None,
    );
    response.send_response_header(&response_key, &response_iv, response_v).await?;
    Ok((response, VmessDest { addr, port }))
}

impl<S> VmessStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    async fn send_response_header(
        &mut self,
        key: &[u8; 16],
        iv: &[u8; 16],
        response_v: u8,
    ) -> io::Result<()> {
        let header = [response_v, 0, 0, 0];
        let len_sealed = gcm_seal(
            &kdf16(key, &[b"AEAD Resp Header Len Key"]),
            &kdf12(iv, &[b"AEAD Resp Header Len IV"]),
            &[],
            &(header.len() as u16).to_be_bytes(),
        );
        let header_sealed = gcm_seal(
            &kdf16(key, &[b"AEAD Resp Header Key"]),
            &kdf12(iv, &[b"AEAD Resp Header IV"]),
            &[],
            &header,
        );
        self.inner.write_all(&len_sealed).await?;
        self.inner.write_all(&header_sealed).await?;
        self.inner.flush().await
    }
}

impl<S: AsyncWrite + Unpin> VmessStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let written =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_pos..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += written;
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VmessStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_CHUNK_PAYLOAD);
        this.writer.encode(&buf[..take], &mut this.out);
        // The chunk is buffered; a pending drain finishes on the next call.
        match this.poll_drain(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            _ => Poll::Ready(Ok(take)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        if !this.shutdown_sent {
            this.shutdown_sent = true;
            this.writer.encode(&[], &mut this.out);
            ready!(this.poll_drain(cx))?;
        }
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S> VmessStream<S> {
    /// Try to make progress on already buffered bytes. `Ok(true)` means more
    /// plaintext (or EOF) is available, `Ok(false)` means more input is needed.
    fn advance(&mut self) -> io::Result<bool> {
        loop {
            match self.stage {
                ReadStage::Eof => return Ok(true),
                ReadStage::ResponseLength => {
                    let Some(keys) = &self.response else {
                        return Err(invalid("missing vmess response keys"));
                    };
                    if self.raw.len() < 2 + TAG_LEN {
                        return Ok(false);
                    }
                    let sealed = self.raw.split_to(2 + TAG_LEN);
                    let len = gcm_open(
                        &kdf16(&keys.key, &[b"AEAD Resp Header Len Key"]),
                        &kdf12(&keys.iv, &[b"AEAD Resp Header Len IV"]),
                        &[],
                        &sealed,
                    )?;
                    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
                    if !(4..=MAX_HEADER_LEN).contains(&len) {
                        return Err(invalid("vmess response header length is out of range"));
                    }
                    self.stage = ReadStage::ResponseBody(len);
                }
                ReadStage::ResponseBody(len) => {
                    if self.raw.len() < len + TAG_LEN {
                        return Ok(false);
                    }
                    let Some(keys) = &self.response else {
                        return Err(invalid("missing vmess response keys"));
                    };
                    let sealed = self.raw.split_to(len + TAG_LEN);
                    let header = gcm_open(
                        &kdf16(&keys.key, &[b"AEAD Resp Header Key"]),
                        &kdf12(&keys.iv, &[b"AEAD Resp Header IV"]),
                        &[],
                        &sealed,
                    )?;
                    if header[0] != keys.expected_v {
                        return Err(invalid("vmess response header mismatch"));
                    }
                    self.stage = ReadStage::Chunks;
                }
                ReadStage::Chunks => {
                    if !self.plain.is_empty() {
                        return Ok(true);
                    }
                    if self.pending.is_none() {
                        if self.raw.len() < 2 {
                            return Ok(false);
                        }
                        let padding = self.reader.padding_len();
                        let wire = u16::from_be_bytes([self.raw[0], self.raw[1]])
                            ^ self.reader.size_mask();
                        self.raw.advance(2);
                        let wire_len = usize::from(wire);
                        if wire_len < padding + TAG_LEN {
                            return Err(invalid("vmess chunk is shorter than its overhead"));
                        }
                        self.pending = Some(PendingChunk { wire_len, padding });
                    }
                    let Some(PendingChunk { wire_len, padding }) = self.pending else {
                        unreachable!("pending chunk was just set");
                    };
                    if self.raw.len() < wire_len {
                        return Ok(false);
                    }
                    self.pending = None;
                    let chunk = self.raw.split_to(wire_len);
                    let nonce = self.reader.nonce();
                    let plain = self
                        .reader
                        .cipher
                        .decrypt(Nonce::from_slice(&nonce), &chunk[..wire_len - padding])
                        .map_err(|_| invalid("vmess chunk authentication failed"))?;
                    if plain.is_empty() {
                        self.stage = ReadStage::Eof;
                        return Ok(true);
                    }
                    self.plain.extend_from_slice(&plain);
                }
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VmessStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.advance()? {
                if matches!(this.stage, ReadStage::Eof) && this.plain.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let take = this.plain.len().min(buf.remaining());
                buf.put_slice(&this.plain.split_to(take));
                return Poll::Ready(Ok(()));
            }
            let mut scratch = [0u8; 16 * 1024];
            let mut read_buf = ReadBuf::new(&mut scratch);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read_buf))?;
            if read_buf.filled().is_empty() {
                return Poll::Ready(if this.raw.is_empty() && this.pending.is_none() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            this.raw.extend_from_slice(read_buf.filled());
        }
    }
}

impl<S: VirtualTcpSocket> VirtualTcpSocket for VmessStream<S> {
    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn peer_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.peer_addr()
    }

    fn transport_label(&self) -> Option<&str> {
        self.inner.transport_label()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::duplex;

    fn dest() -> VmessDest {
        VmessDest {
            addr: VmessAddr::Domain("relay.example.com".to_owned()),
            port: 11015,
        }
    }

    #[test]
    fn kdf_depends_on_every_path_element() {
        let base = kdf(b"key", &[b"a", b"b"]);
        assert_ne!(base, kdf(b"key", &[b"a"]));
        assert_ne!(base, kdf(b"key", &[b"b", b"a"]));
        assert_ne!(base, kdf(b"other", &[b"a", b"b"]));
        assert_eq!(base, kdf(b"key", &[b"a", b"b"]));
        // A single level is a plain HMAC-SHA256 keyed by the path element.
        let one = kdf(b"key", &[b"p"]);
        assert_eq!(one, hmac(&|d| hmac(&sha256, KDF_SALT, d), b"p", b"key"));
    }

    #[test]
    fn auth_id_round_trips_and_rejects_other_keys() {
        let key = cmd_key(&Uuid::from_u128(1));
        let id = create_auth_id(&key, 1_700_000_000);
        assert_eq!(open_auth_id(&key, &id), Some(1_700_000_000));
        assert_eq!(open_auth_id(&cmd_key(&Uuid::from_u128(2)), &id), None);
    }

    #[test]
    fn fnv1a_matches_reference_vector() {
        assert_eq!(fnv1a(b""), 0x811c_9dc5);
        assert_eq!(fnv1a(b"a"), 0xe40c_292c);
    }

    #[tokio::test]
    async fn client_and_server_exchange_data_in_both_directions() {
        let uuid = Uuid::new_v4();
        let (client_io, server_io) = duplex(1 << 16);
        let server = tokio::spawn(async move {
            let (mut stream, dest) = accept(server_io, &[Uuid::new_v4(), uuid]).await.unwrap();
            let mut got = vec![0u8; 100_000];
            stream.read_exact(&mut got).await.unwrap();
            stream.write_all(b"reply").await.unwrap();
            stream.shutdown().await.unwrap();
            (dest, got)
        });

        let mut client = connect(client_io, &uuid, &dest()).await.unwrap();
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).await.unwrap();
        client.flush().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");

        let (accepted, got) = server.await.unwrap();
        assert_eq!(accepted, dest());
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn unknown_uuid_is_rejected() {
        let (client_io, server_io) = duplex(1 << 16);
        let server = tokio::spawn(async move { accept(server_io, &[Uuid::new_v4()]).await.map(|_| ()) });
        let _client = connect(client_io, &Uuid::new_v4(), &dest()).await.unwrap();
        let error = server.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn stale_timestamp_is_rejected() {
        let uuid = Uuid::new_v4();
        let key = cmd_key(&uuid);
        let (mut client_io, server_io) = duplex(1 << 16);
        let server = tokio::spawn(async move { accept(server_io, &[uuid]).await.map(|_| ()) });
        let header = vec![0u8; 50];
        client_io
            .write_all(&seal_header(&key, now_secs() - 3600, &header))
            .await
            .unwrap();
        let error = server.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn chunk_codec_detects_modified_ciphertext_and_roundtrips_padding() {
        let key = [7u8; 16];
        let iv = [9u8; 16];
        let mut enc = ChunkCodec::new(&key, &iv, SUPPORTED_OPTIONS);
        let mut dec = ChunkCodec::new(&key, &iv, SUPPORTED_OPTIONS);
        for round in 0..5usize {
            let payload = vec![round as u8; 10 + round * 37];
            let mut wire = Vec::new();
            enc.encode(&payload, &mut wire);

            let padding = dec.padding_len();
            let size = u16::from_be_bytes([wire[0], wire[1]]) ^ dec.size_mask();
            assert_eq!(usize::from(size), wire.len() - 2);
            let nonce = dec.nonce();
            let body = &wire[2..2 + usize::from(size) - padding];
            assert_eq!(
                dec.cipher.decrypt(Nonce::from_slice(&nonce), body).unwrap(),
                payload
            );
        }
        let mut wire = Vec::new();
        enc.encode(b"payload", &mut wire);
        let padding = dec.padding_len();
        let _ = dec.size_mask();
        let nonce = dec.nonce();
        let mut body = wire[2..wire.len() - padding].to_vec();
        body[0] ^= 1;
        assert!(dec.cipher.decrypt(Nonce::from_slice(&nonce), body.as_slice()).is_err());
    }

    #[test]
    fn address_types_are_supported() {
        // Parsing is exercised by accept(); here we only pin the constants.
        assert_eq!((ATYP_IPV4, ATYP_DOMAIN, ATYP_IPV6), (1, 2, 3));
        let _ = Ipv4Addr::LOCALHOST;
    }

    /// Manual interop against a real Xray, mirroring the vless test:
    /// `XRAY_VMESS_CLIENT_ADDR` is an Xray vmess inbound forwarding to an echo
    /// server at 127.0.0.1:20010, `XRAY_VMESS_SERVER_BIND` is where this test
    /// listens for an Xray vmess outbound. Both use `XRAY_UUID`.
    #[tokio::test]
    #[ignore = "needs a running Xray, see the doc comment"]
    async fn xray_interop() {
        let uuid: Uuid = std::env::var("XRAY_UUID").unwrap().parse().unwrap();
        if let Ok(addr) = std::env::var("XRAY_VMESS_CLIENT_ADDR") {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let target = VmessDest {
                addr: VmessAddr::Ip(Ipv4Addr::LOCALHOST.into()),
                port: 20010,
            };
            let mut client = connect(stream, &uuid, &target).await.unwrap();
            client.write_all(b"through-xray-vmess").await.unwrap();
            client.flush().await.unwrap();
            let mut got = [0u8; 18];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"through-xray-vmess");
        }
        if let Ok(bind) = std::env::var("XRAY_VMESS_SERVER_BIND") {
            let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let (mut stream, _dest) = accept(stream, &[uuid]).await.unwrap();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
            stream.flush().await.unwrap();
            let _ = stream.read(&mut buf).await;
        }
    }
}
