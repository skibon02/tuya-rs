use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use thiserror::Error;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::crypto;

/// Connection parameters for a Tuya device over local network.
///
/// # Examples
///
/// ```
/// use tuya_rs::connection::DeviceConfig;
///
/// let config = DeviceConfig {
///     dev_id: "my_device_id".into(),
///     address: "192.168.1.100".into(),
///     local_key: "0123456789abcdef".into(),
///     ..Default::default()
/// };
/// assert_eq!(config.version, 3.3);
/// assert_eq!(config.port, 6668);
/// ```
#[derive(Debug, Clone)]
pub struct DeviceConfig {
    /// Tuya device ID (`devId`).
    pub dev_id: String,
    /// Device IP address on local network.
    pub address: String,
    /// AES-128 local key (16 ASCII characters).
    pub local_key: String,
    /// Protocol version (default 3.3).
    pub version: f32,
    /// TCP port (default 6668).
    pub port: u16,
    /// TCP connect timeout (default 5 s).
    pub connect_timeout: Duration,
    /// Socket read timeout (default 5 s).
    pub read_timeout: Duration,
}

impl DeviceConfig {
    /// Build config from environment variables: DEVICE_IP, DEVICE_ID, LOCAL_KEY.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use tuya_rs::connection::DeviceConfig;
    ///
    /// // Requires DEVICE_ID, DEVICE_IP, LOCAL_KEY env vars
    /// let config = DeviceConfig::from_env().expect("env vars not set");
    /// ```
    pub fn from_env() -> Result<Self, String> {
        Ok(Self {
            dev_id: std::env::var("DEVICE_ID").map_err(|_| "DEVICE_ID not set")?,
            address: std::env::var("DEVICE_IP").map_err(|_| "DEVICE_IP not set")?,
            local_key: std::env::var("LOCAL_KEY").map_err(|_| "LOCAL_KEY not set")?,
            ..Default::default()
        })
    }
}

impl Default for DeviceConfig {
    fn default() -> Self {
        Self {
            dev_id: String::new(),
            address: String::new(),
            local_key: String::new(),
            version: 3.3,
            port: 6668,
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(5),
        }
    }
}

/// Error type for device operations.
#[derive(Debug, Error)]
pub enum DeviceError {
    /// TCP connection could not be established.
    #[error("TCP connection failed: {0}")]
    ConnectionFailed(String),
    /// AES decryption produced invalid data.
    #[error("AES decryption failed")]
    DecryptionFailed,
    /// Socket read timed out.
    #[error("socket timeout")]
    Timeout,
    /// Response packet is malformed.
    #[error("invalid response: {0}")]
    InvalidResponse(String),
    /// TCP connection was dropped.
    #[error("connection dropped")]
    Disconnected,
}

// ── Tuya v3.3 packet format ────────────────────────────────

const MAGIC_PREFIX: u32 = 0x000055AA;
const MAGIC_SUFFIX: u32 = 0x0000AA55;
/// v3.5 (6699) frame magic — a different wire format from 55AA.
const MAGIC_PREFIX_6699: u32 = 0x00006699;
const MAGIC_SUFFIX_6699: u32 = 0x00009966;
/// Maximum allowed packet payload size (64 KB). Protects against
/// malformed packets that would otherwise cause unbounded allocation.
const MAX_PACKET_SIZE: usize = 65_536;

/// Tuya command codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum TuyaCommand {
    /// Session key negotiation start (cmd 3).
    SessKeyNegStart = 3,
    /// Session key negotiation response (cmd 4).
    SessKeyNegResp = 4,
    /// Session key negotiation finish (cmd 5).
    SessKeyNegFinish = 5,
    /// Set device DPS values (cmd 7).
    Control = 7,
    /// Status push from device (cmd 8).
    Status = 8,
    /// Keep-alive ping (cmd 9).
    Heartbeat = 9,
    /// Query device DPS state (cmd 10).
    DpQuery = 10,
    /// New-style control for v3.4+ (cmd 13).
    ControlNew = 13,
    /// New-style DP query for v3.4+ (cmd 16).
    DpQueryNew = 16,
    /// Request refresh of specific DPS (cmd 18).
    UpdateDps = 18,
}

/// A raw Tuya v3.3 packet.
#[derive(Debug, Clone, PartialEq)]
pub struct TuyaPacket {
    /// Sequence number.
    pub seq_num: u32,
    /// Command code.
    pub command: u32,
    /// Decrypted payload bytes (typically JSON).
    pub payload: Vec<u8>,
    /// Protocol version string (e.g. "3.3", "3.4").
    pub version: String,
}

impl TuyaPacket {
    /// Encode a packet to bytes.
    ///
    /// v3.1-3.3: AES-ECB encrypt payload, prepend version header, append CRC32.
    /// v3.4: AES-ECB encrypt (version_header + payload), append HMAC-SHA256.
    /// v3.5: AES-GCM over (version_header + payload) with the 18-byte 6699
    /// header as AAD; a 12-byte nonce is prepended and a 16-byte tag appended.
    pub fn to_bytes(&self, key: &[u8; 16]) -> Vec<u8> {
        let is_v35 = self.version.starts_with("3.5");
        let is_v34 = self.version.starts_with("3.4");

        // Commands that skip the protocol header
        let needs_header = !matches!(
            self.command,
            3 | 4 | 5 | 9 | 10 | 16 | 18 // SessKeyNeg*, Heartbeat, DpQuery, DpQueryNew, UpdateDps
        );

        let mut version_header = [0u8; 15];
        let header_bytes: &[u8] = if needs_header {
            let v = self.version.as_bytes();
            let len = v.len().min(15);
            version_header[..len].copy_from_slice(&v[..len]);
            &version_header
        } else {
            b""
        };

        if is_v35 {
            return self.to_bytes_6699(key, header_bytes);
        }

        let encrypted = if is_v34 && needs_header {
            // v3.4: encrypt version header together with payload
            let mut combined = Vec::with_capacity(header_bytes.len() + self.payload.len());
            combined.extend_from_slice(header_bytes);
            combined.extend_from_slice(&self.payload);
            crypto::aes_ecb_encrypt(key, &combined)
        } else {
            crypto::aes_ecb_encrypt(key, &self.payload)
        };

        let data_len = if is_v34 {
            // v3.4: always HMAC(32) + suffix(4)
            (if needs_header { 0 } else { header_bytes.len() }) + encrypted.len() + 32 + 4
        } else {
            header_bytes.len() + encrypted.len() + 8 // +4 CRC +4 suffix
        };

        let mut buf = Vec::with_capacity(16 + data_len);
        buf.extend_from_slice(&MAGIC_PREFIX.to_be_bytes());
        buf.extend_from_slice(&self.seq_num.to_be_bytes());
        buf.extend_from_slice(&self.command.to_be_bytes());
        buf.extend_from_slice(&(data_len as u32).to_be_bytes());

        if is_v34 && needs_header {
            // v3.4 with header: encrypted data only (header is inside encrypted blob)
            buf.extend_from_slice(&encrypted);
        } else {
            buf.extend_from_slice(header_bytes);
            buf.extend_from_slice(&encrypted);
        }

        if is_v34 {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
            mac.update(&buf);
            let hmac_result = mac.finalize().into_bytes();
            buf.extend_from_slice(&hmac_result);
        } else {
            let crc = crc32fast::hash(&buf);
            buf.extend_from_slice(&crc.to_be_bytes());
        }
        buf.extend_from_slice(&MAGIC_SUFFIX.to_be_bytes());

        buf
    }

    /// Encode a v3.5 (6699) packet.
    ///
    /// Wire layout: `prefix(4) unknown(2) seq(4) cmd(4) len(4)` header, then
    /// `nonce(12) || ciphertext || tag(16)`, then `suffix(4)`. The 14 bytes
    /// following the prefix are authenticated as AAD. `len` counts the
    /// nonce + ciphertext + tag (i.e. excludes only the suffix).
    fn to_bytes_6699(&self, key: &[u8; 16], header_bytes: &[u8]) -> Vec<u8> {
        let mut plaintext = Vec::with_capacity(header_bytes.len() + self.payload.len());
        plaintext.extend_from_slice(header_bytes);
        plaintext.extend_from_slice(&self.payload);

        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).expect("OS RNG unavailable");

        // Header without prefix: unknown(u16) + seq(u32) + cmd(u32) + len(u32).
        // len = nonce(12) + ciphertext + tag(16); ciphertext len == plaintext len for GCM.
        let ct_len = plaintext.len();
        let len_field = (12 + ct_len + 16) as u32;
        let mut header_tail = Vec::with_capacity(14);
        header_tail.extend_from_slice(&0u16.to_be_bytes()); // unknown
        header_tail.extend_from_slice(&self.seq_num.to_be_bytes());
        header_tail.extend_from_slice(&self.command.to_be_bytes());
        header_tail.extend_from_slice(&len_field.to_be_bytes());

        let sealed = crypto::aes_gcm_encrypt(key, &nonce, &plaintext, &header_tail);
        // sealed = nonce(12) || ciphertext || tag(16); we already have nonce.

        let mut buf = Vec::with_capacity(18 + sealed.len() + 4);
        buf.extend_from_slice(&MAGIC_PREFIX_6699.to_be_bytes());
        buf.extend_from_slice(&header_tail);
        buf.extend_from_slice(&sealed);
        buf.extend_from_slice(&MAGIC_SUFFIX_6699.to_be_bytes());
        buf
    }

    /// Decode a packet from bytes, decrypting the payload.
    ///
    /// Supports v3.1-3.3 (CRC32), v3.4 (HMAC-SHA256), and v3.5 (6699/AES-GCM).
    pub fn from_bytes(data: &[u8], key: &[u8; 16]) -> Result<Self, DeviceError> {
        if data.len() < 24 {
            return Err(DeviceError::InvalidResponse("packet too short".into()));
        }

        let prefix = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if prefix == MAGIC_PREFIX_6699 {
            return Self::from_bytes_6699(data, key);
        }
        if prefix != MAGIC_PREFIX {
            return Err(DeviceError::InvalidResponse(format!(
                "bad prefix: 0x{prefix:08X}"
            )));
        }

        let seq_num = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let command = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
        let total_len = u32::from_be_bytes([data[12], data[13], data[14], data[15]]) as usize;

        // Verify suffix
        let suffix_start = 16 + total_len - 4;
        if data.len() < suffix_start + 4 {
            return Err(DeviceError::InvalidResponse("packet truncated".into()));
        }
        let suffix = u32::from_be_bytes([
            data[suffix_start],
            data[suffix_start + 1],
            data[suffix_start + 2],
            data[suffix_start + 3],
        ]);
        if suffix != MAGIC_SUFFIX {
            return Err(DeviceError::InvalidResponse(format!(
                "bad suffix: 0x{suffix:08X}"
            )));
        }

        // Try CRC32 first (v3.1-3.3), then HMAC (v3.4+)
        let crc_start = suffix_start.saturating_sub(4);
        let crc_valid = suffix_start >= 4 && {
            let received_crc = u32::from_be_bytes([
                data[crc_start], data[crc_start + 1], data[crc_start + 2], data[crc_start + 3],
            ]);
            let computed_crc = crc32fast::hash(&data[..crc_start]);
            received_crc == computed_crc
        };

        let hmac_valid = suffix_start >= 48 && {
            let hmac_start = suffix_start - 32;
            let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
            mac.update(&data[..hmac_start]);
            mac.verify_slice(&data[hmac_start..suffix_start]).is_ok()
        };

        let (data_end, is_v34) = if crc_valid {
            (crc_start, false)
        } else if hmac_valid {
            (suffix_start - 32, true)
        } else {
            return Err(DeviceError::InvalidResponse(
                "integrity check failed (neither CRC32 nor HMAC matched)".into()
            ));
        };

        let offset = 16usize;

        if data_end <= offset {
            return Ok(TuyaPacket {
                seq_num,
                command,
                payload: Vec::new(),
                version: String::new(),
            });
        }

        let raw = &data[offset..data_end];

        // For v3.4+, the raw data is the encrypted blob (version header encrypted inside)
        // For v3.1-3.3, try the existing decode logic
        if is_v34 {
            // v3.4+ raw data: retcode(4) + encrypted_payload
            if raw.len() < 4 {
                return Ok(TuyaPacket {
                    seq_num, command,
                    payload: Vec::new(),
                    version: String::new(),
                });
            }
            let encrypted = &raw[4..];
            if encrypted.is_empty() || !encrypted.len().is_multiple_of(16) {
                return Ok(TuyaPacket {
                    seq_num, command,
                    payload: Vec::new(),
                    version: String::new(),
                });
            }
            let decrypted = crypto::aes_ecb_decrypt(key, encrypted)
                .map_err(|_| DeviceError::DecryptionFailed)?;
            // Strip version header ("3.4\0...") if present
            let payload = if decrypted.len() > 15 && decrypted[0] == b'3' && decrypted[1] == b'.' {
                decrypted[15..].to_vec()
            } else {
                decrypted
            };
            return Ok(TuyaPacket {
                seq_num, command, payload,
                version: String::new(),
            });
        }

        // Try all known v3.3 response formats and return the first that works.
        if let Some(payload) = Self::try_decode(raw, key) {
            return Ok(TuyaPacket {
                seq_num,
                command,
                payload,
                version: String::new(),
            });
        }

        // Nothing worked — include hex dump for debugging
        let hex: String = raw
            .iter()
            .take(64)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        Err(DeviceError::InvalidResponse(format!(
            "cannot decode seq={seq_num} cmd={command} data={}b: {hex}{}",
            raw.len(),
            if raw.len() > 64 { "..." } else { "" }
        )))
    }

    /// Decode a v3.5 (6699) packet.
    ///
    /// Layout: `prefix(4) unknown(2) seq(4) cmd(4) len(4)` header, then
    /// `nonce(12) || ciphertext || tag(16)`, then `suffix(4)`. The 14 header
    /// bytes after the prefix are the GCM AAD. `len` = nonce + ciphertext + tag.
    fn from_bytes_6699(data: &[u8], key: &[u8; 16]) -> Result<Self, DeviceError> {
        const HEADER_LEN: usize = 18;
        if data.len() < HEADER_LEN + 12 + 16 + 4 {
            return Err(DeviceError::InvalidResponse("6699 packet too short".into()));
        }

        let seq_num = u32::from_be_bytes([data[6], data[7], data[8], data[9]]);
        let command = u32::from_be_bytes([data[10], data[11], data[12], data[13]]);
        let len_field = u32::from_be_bytes([data[14], data[15], data[16], data[17]]) as usize;

        // len_field = nonce(12) + ciphertext + tag(16); suffix(4) follows.
        let body_end = HEADER_LEN + len_field;
        if data.len() < body_end + 4 {
            return Err(DeviceError::InvalidResponse("6699 packet truncated".into()));
        }
        let suffix = u32::from_be_bytes([
            data[body_end],
            data[body_end + 1],
            data[body_end + 2],
            data[body_end + 3],
        ]);
        if suffix != MAGIC_SUFFIX_6699 {
            return Err(DeviceError::InvalidResponse(format!(
                "bad 6699 suffix: 0x{suffix:08X}"
            )));
        }

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&data[HEADER_LEN..HEADER_LEN + 12]);
        let ct_start = HEADER_LEN + 12;
        let ct_end = body_end - 16;
        if ct_end < ct_start {
            return Err(DeviceError::InvalidResponse("6699 empty ciphertext".into()));
        }
        let ciphertext = &data[ct_start..ct_end];
        let tag = &data[ct_end..body_end];
        let aad = &data[4..HEADER_LEN];

        let decrypted = crypto::aes_gcm_decrypt(key, &nonce, ciphertext, aad, tag)
            .map_err(|_| DeviceError::DecryptionFailed)?;

        // A 6699 frame's plaintext always begins with a 4-byte return code;
        // strip it, then strip the 15-byte version header if present.
        let mut payload: &[u8] = &decrypted;
        if payload.len() >= 4 {
            payload = &payload[4..];
        }
        if payload.len() > 15 && payload[0] == b'3' && payload[1] == b'.' {
            payload = &payload[15..];
        }

        Ok(TuyaPacket {
            seq_num,
            command,
            payload: payload.to_vec(),
            version: String::new(),
        })
    }

    /// Try to decode the data region of a v3.3 packet.
    ///
    /// The device can send data in several formats:
    ///   A. `prefix(15) + encrypted`              — command responses (prefix first)
    ///   B. `prefix(15) + retcode(4) + encrypted`  — command ACKs with data
    ///   C. `retcode(4) + prefix(15) + encrypted`  — status pushes (retcode first!)
    ///   D. `retcode(4) + encrypted`               — responses without prefix
    ///   E. `retcode(4) + plaintext`               — error messages (retcode=1)
    ///   F. `retcode(4)` only                      — ACK with no data
    ///   G. `encrypted` only                       — bare encrypted payload
    fn try_decode(raw: &[u8], key: &[u8; 16]) -> Option<Vec<u8>> {
        if raw.is_empty() {
            return Some(Vec::new());
        }

        let has_prefix_at = |off: usize| -> bool {
            raw.len() > off + 2 && raw[off] == b'3' && raw[off + 1] == b'.' && raw[off + 2] == b'3'
        };

        let try_aes = |slice: &[u8]| -> Option<Vec<u8>> {
            if !slice.is_empty() && slice.len().is_multiple_of(16) {
                let decrypted = crypto::aes_ecb_decrypt(key, slice).ok()?;
                if decrypted.is_empty() {
                    return Some(decrypted);
                }
                // Tuya encrypted payloads are always JSON objects.
                // Reject false-positive PKCS7 padding matches.
                if decrypted.first() == Some(&b'{') {
                    Some(decrypted)
                } else {
                    None
                }
            } else {
                None
            }
        };

        // Format A: prefix(15) + encrypted
        if has_prefix_at(0) && raw.len() > 15 {
            let after_prefix = &raw[15..];
            if let Some(payload) = try_aes(after_prefix) {
                return Some(payload);
            }

            // Format B: prefix(15) + retcode(4) + encrypted/plaintext
            if after_prefix.len() >= 4 {
                let retcode = u32::from_be_bytes(after_prefix[..4].try_into().unwrap());
                let after_rc = &after_prefix[4..];
                if retcode == 1 {
                    return Some(after_rc.to_vec()); // plaintext error
                }
                if retcode == 0 {
                    if after_rc.is_empty() {
                        return Some(Vec::new());
                    }
                    if let Some(payload) = try_aes(after_rc) {
                        return Some(payload);
                    }
                }
            }
        }

        // Check for retcode at position 0
        if raw.len() >= 4 {
            let retcode = u32::from_be_bytes(raw[..4].try_into().unwrap());

            if retcode <= 1 {
                let after_rc = &raw[4..];

                // Format F: retcode only
                if after_rc.is_empty() {
                    return Some(Vec::new());
                }

                // Format E: retcode(1) + plaintext error
                if retcode == 1 {
                    return Some(after_rc.to_vec());
                }

                // Format C: retcode(0) + prefix(15) + encrypted
                if has_prefix_at(4) && after_rc.len() > 15 {
                    let after_both = &after_rc[15..];
                    if let Some(payload) = try_aes(after_both) {
                        return Some(payload);
                    }
                }

                // Format D: retcode(0) + encrypted
                if let Some(payload) = try_aes(after_rc) {
                    return Some(payload);
                }
            }
        }

        // Format G: bare encrypted (no prefix, no retcode)
        if let Some(payload) = try_aes(raw) {
            return Some(payload);
        }

        // Last resort: plaintext
        if raw.iter().all(|&b| b.is_ascii_graphic() || b == b' ') {
            return Some(raw.to_vec());
        }

        None
    }
}

// ── Transport trait ──────────────────────────────────────────

/// Abstraction over the Tuya device communication channel.
///
/// Implemented by [`TuyaConnection`] for real TCP connections.
/// Can be mocked for testing without a physical device.
pub trait Transport {
    /// Return the device ID.
    fn dev_id(&self) -> &str;
    /// Send a command and read one response.
    fn send(&mut self, command: TuyaCommand, payload: Vec<u8>) -> Result<TuyaPacket, DeviceError>;
    /// Read one packet from the device.
    fn recv(&mut self) -> Result<TuyaPacket, DeviceError>;
}

// ── TCP connection ───────────────────────────────────────────

/// Live TCP connection to a Tuya device.
pub struct TuyaConnection {
    dev_id: String,
    key: [u8; 16],
    stream: TcpStream,
    seq: u32,
    version: String,
}

impl TuyaConnection {
    /// Connect to a device over TCP/6668 (5 s timeout).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use tuya_rs::connection::{DeviceConfig, TuyaConnection, TuyaCommand, Transport};
    ///
    /// let config = DeviceConfig {
    ///     dev_id: "my_device_id".into(),
    ///     address: "192.168.1.100".into(),
    ///     local_key: "0123456789abcdef".into(),
    ///     ..Default::default()
    /// };
    /// let mut conn = TuyaConnection::connect(&config).unwrap();
    /// let response = conn.send(TuyaCommand::DpQuery, b"{}".to_vec()).unwrap();
    /// println!("payload: {:?}", String::from_utf8_lossy(&response.payload));
    /// ```
    pub fn connect(config: &DeviceConfig) -> Result<Self, DeviceError> {
        let addr = format!("{}:{}", config.address, config.port);
        let sock_addr: std::net::SocketAddr = addr
            .parse()
            .map_err(|e: std::net::AddrParseError| DeviceError::ConnectionFailed(e.to_string()))?;

        let mut stream = TcpStream::connect_timeout(&sock_addr, config.connect_timeout)
            .map_err(|e| DeviceError::ConnectionFailed(e.to_string()))?;
        stream
            .set_nodelay(true)
            .map_err(|e| DeviceError::ConnectionFailed(e.to_string()))?;
        stream
            .set_read_timeout(Some(config.read_timeout))
            .map_err(|e| DeviceError::ConnectionFailed(e.to_string()))?;

        let key_bytes = config.local_key.as_bytes();
        if key_bytes.len() != 16 {
            return Err(DeviceError::ConnectionFailed(format!(
                "local_key must be exactly 16 bytes, got {}",
                key_bytes.len()
            )));
        }
        let mut real_key = [0u8; 16];
        real_key.copy_from_slice(key_bytes);

        let version = format!("{}", config.version);
        let is_v34 = version.starts_with("3.4") || version.starts_with("3.5");

        let key = if is_v34 {
            Self::negotiate_session_key(&mut stream, &real_key, &version)?
        } else {
            real_key
        };

        Ok(Self {
            dev_id: config.dev_id.clone(),
            key,
            stream,
            seq: if is_v34 { 2 } else { 0 },
            version,
        })
    }

    /// v3.4+ session key negotiation.
    fn negotiate_session_key(
        mut stream: &mut TcpStream,
        real_key: &[u8; 16],
        version: &str,
    ) -> Result<[u8; 16], DeviceError> {
        let is_v35 = version.starts_with("3.5");
        // Fresh random client nonce per negotiation (avoids GCM nonce reuse
        // across sessions under the derived key).
        let mut local_nonce = [0u8; 16];
        getrandom::fill(&mut local_nonce).expect("OS RNG unavailable");

        // Step 1: send SESS_KEY_NEG_START with local nonce
        let pkt = TuyaPacket {
            seq_num: 1,
            command: TuyaCommand::SessKeyNegStart as u32,
            payload: local_nonce.to_vec(),
            version: version.into(),
        };
        let bytes = pkt.to_bytes(real_key);
        stream.write_all(&bytes).map_err(|_| DeviceError::Disconnected)?;

        // Step 2: receive SESS_KEY_NEG_RESP
        let resp = Self::read_packet(&mut stream, real_key)?;
        if resp.command != TuyaCommand::SessKeyNegResp as u32 || resp.payload.len() < 48 {
            return Err(DeviceError::InvalidResponse(format!(
                "session key negotiation step 2 failed: cmd={} len={}", resp.command, resp.payload.len()
            )));
        }

        let remote_nonce = &resp.payload[..16];
        let expected_hmac = {
            let mut mac = Hmac::<Sha256>::new_from_slice(real_key).unwrap();
            mac.update(&local_nonce);
            mac.finalize().into_bytes()
        };
        if resp.payload[16..48] != expected_hmac[..] {
            return Err(DeviceError::InvalidResponse("session key HMAC mismatch".into()));
        }

        // Step 3: send SESS_KEY_NEG_FINISH
        let finish_hmac = {
            let mut mac = Hmac::<Sha256>::new_from_slice(real_key).unwrap();
            mac.update(remote_nonce);
            mac.finalize().into_bytes()
        };
        let pkt = TuyaPacket {
            seq_num: 2,
            command: TuyaCommand::SessKeyNegFinish as u32,
            payload: finish_hmac.to_vec(),
            version: version.into(),
        };
        let bytes = pkt.to_bytes(real_key);
        stream.write_all(&bytes).map_err(|_| DeviceError::Disconnected)?;

        // Small delay after session key negotiation before using the new key
        std::thread::sleep(Duration::from_millis(100));

        // Derive session key: XOR the two nonces, then encrypt with the real key.
        let mut xored = [0u8; 16];
        for i in 0..16 {
            xored[i] = local_nonce[i] ^ remote_nonce[i];
        }
        let mut key = [0u8; 16];
        if is_v35 {
            // v3.5: AES-GCM with iv = local_nonce[..12]; take the ciphertext
            // (skip the 12-byte nonce prefix, drop the 16-byte tag).
            let mut iv = [0u8; 12];
            iv.copy_from_slice(&local_nonce[..12]);
            let sealed = crypto::aes_gcm_encrypt(real_key, &iv, &xored, &[]);
            key.copy_from_slice(&sealed[12..28]);
        } else {
            // v3.4: AES-ECB encrypt (no padding).
            let session_key = crypto::aes_ecb_encrypt_no_pad(real_key, &xored);
            key.copy_from_slice(&session_key[..16]);
        }

        Ok(key)
    }

    /// Read a single packet from the stream (used during negotiation before Self exists).
    fn read_packet(stream: &mut TcpStream, key: &[u8; 16]) -> Result<TuyaPacket, DeviceError> {
        let read_err = |e: std::io::Error| match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => DeviceError::Timeout,
            _ => DeviceError::Disconnected,
        };

        let mut header = [0u8; 16];
        stream.read_exact(&mut header).map_err(read_err)?;

        let prefix = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);

        let (header_tail, body_len) = if prefix == MAGIC_PREFIX_6699 {
            // 6699 header is 18 bytes: prefix(4) unknown(2) seq(4) cmd(4) len(4).
            // We already read the first 16; read the last 2 to complete len.
            let mut extra = [0u8; 2];
            stream.read_exact(&mut extra).map_err(read_err)?;
            let len_field =
                u32::from_be_bytes([header[14], header[15], extra[0], extra[1]]) as usize;
            // body = nonce+ciphertext+tag(len_field) + suffix(4)
            (Some(extra), len_field + 4)
        } else if prefix == MAGIC_PREFIX {
            // 55AA header is 16 bytes: prefix, seq, cmd, len.
            let data_len =
                u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
            (None, data_len)
        } else {
            return Err(DeviceError::InvalidResponse(format!(
                "bad prefix: 0x{prefix:08X}"
            )));
        };

        if body_len > MAX_PACKET_SIZE {
            return Err(DeviceError::InvalidResponse(format!(
                "packet too large: {body_len} bytes (max {MAX_PACKET_SIZE})"
            )));
        }

        let mut full = Vec::with_capacity(16 + header_tail.map_or(0, |_| 2) + body_len);
        full.extend_from_slice(&header);
        if let Some(extra) = header_tail {
            full.extend_from_slice(&extra);
        }

        let mut rest = vec![0u8; body_len];
        stream.read_exact(&mut rest).map_err(read_err)?;
        full.extend_from_slice(&rest);

        TuyaPacket::from_bytes(&full, key)
    }

    /// Read one packet from the device.
    fn recv_packet(&mut self) -> Result<TuyaPacket, DeviceError> {
        let key = self.key;
        Self::read_packet(&mut self.stream, &key)
    }
}

impl Transport for TuyaConnection {
    fn dev_id(&self) -> &str {
        &self.dev_id
    }

    fn send(&mut self, command: TuyaCommand, payload: Vec<u8>) -> Result<TuyaPacket, DeviceError> {
        self.seq += 1;
        let packet = TuyaPacket {
            seq_num: self.seq,
            command: command as u32,
            payload,
            version: self.version.clone(),
        };
        let bytes = packet.to_bytes(&self.key);

        self.stream
            .write_all(&bytes)
            .map_err(|_| DeviceError::Disconnected)?;

        self.recv_packet()
    }

    fn recv(&mut self) -> Result<TuyaPacket, DeviceError> {
        self.recv_packet()
    }
}

// ── Helpers ─────────────────────────────────────────────────

/// Build a JSON payload for setting DPS values.
///
/// # Examples
///
/// ```
/// use tuya_rs::connection::build_dps_json;
/// use serde_json::json;
///
/// let payload = build_dps_json("device123", 1700000000, &[("1", json!(true))]);
/// let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
/// assert_eq!(parsed["devId"], "device123");
/// assert_eq!(parsed["dps"]["1"], true);
/// ```
pub fn build_dps_json(dev_id: &str, timestamp: u64, dps: &[(&str, serde_json::Value)]) -> String {
    let mut dps_map = serde_json::Map::new();
    for (k, v) in dps {
        dps_map.insert(k.to_string(), v.clone());
    }

    serde_json::json!({
        "devId": dev_id,
        "uid": "",
        "t": timestamp,
        "dps": dps_map,
    })
    .to_string()
}

/// Return current UNIX timestamp in seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Possible DP value types for raw access.
#[derive(Debug, Clone, PartialEq)]
pub enum DpValue {
    /// Boolean value.
    Boolean(bool),
    /// Integer value.
    Integer(i64),
    /// String value.
    String(String),
    /// Raw bytes (sent as base64).
    Raw(Vec<u8>),
}

/// Raw DPS update from the device.
#[derive(Debug, Clone, PartialEq)]
pub struct DpsUpdate {
    /// List of (DP number, value string) pairs.
    pub dps: Vec<(u8, String)>,
    /// Optional update timestamp.
    pub timestamp: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn build_dps_json_format() {
        let json = build_dps_json("devId123", 1770808371, &[("1", json!(true))]);
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["devId"], "devId123");
        assert_eq!(parsed["uid"], "");
        assert_eq!(parsed["t"], 1770808371u64);
        assert_eq!(parsed["dps"]["1"], true);
    }

    // ── DeviceConfig ────────────────────────────────────────

    #[test]
    fn device_config_default() {
        let cfg = DeviceConfig::default();
        assert!(cfg.dev_id.is_empty());
        assert!(cfg.address.is_empty());
        assert!(cfg.local_key.is_empty());
        assert_eq!(cfg.version, 3.3);
        assert_eq!(cfg.port, 6668);
    }

    #[test]
    fn device_config_from_env_missing_vars() {
        // All env vars are almost certainly unset in test
        assert!(DeviceConfig::from_env().is_err());
    }

    // ── Packet encode (no-header commands) ──────────────────

    #[test]
    fn packet_encode_heartbeat_no_header() {
        let key = b"0123456789abcdef";
        let pkt = TuyaPacket {
            seq_num: 1,
            command: TuyaCommand::Heartbeat as u32,
            payload: b"{}".to_vec(),
            version: "3.3".into(),
        };
        let bytes = pkt.to_bytes(key);
        // Heartbeat should NOT have the "3.3\0..." header after the 16-byte fixed header
        // The encrypted data starts right at offset 16
        assert_ne!(&bytes[16..19], b"3.3");
    }

    #[test]
    fn packet_encode_control_has_header() {
        let key = b"0123456789abcdef";
        let pkt = TuyaPacket {
            seq_num: 1,
            command: TuyaCommand::Control as u32,
            payload: b"{}".to_vec(),
            version: "3.3".into(),
        };
        let bytes = pkt.to_bytes(key);
        assert_eq!(&bytes[16..19], b"3.3");
    }

    // ── from_bytes error paths ──────────────────────────────

    /// Build a raw packet with valid envelope (prefix, CRC, suffix) around arbitrary data.
    fn build_raw_packet(seq: u32, cmd: u32, data: &[u8]) -> Vec<u8> {
        let data_len = data.len() + 8; // +8 for CRC + suffix
        let mut buf = Vec::with_capacity(16 + data_len);
        buf.extend_from_slice(&MAGIC_PREFIX.to_be_bytes());
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&cmd.to_be_bytes());
        buf.extend_from_slice(&(data_len as u32).to_be_bytes());
        buf.extend_from_slice(data);
        let crc = crc32fast::hash(&buf);
        buf.extend_from_slice(&crc.to_be_bytes());
        buf.extend_from_slice(&MAGIC_SUFFIX.to_be_bytes());
        buf
    }

    #[test]
    fn from_bytes_too_short() {
        let key = b"0123456789abcdef";
        let err = TuyaPacket::from_bytes(&[0; 20], key).unwrap_err();
        assert!(matches!(err, DeviceError::InvalidResponse(_)));
    }

    #[test]
    fn from_bytes_bad_prefix() {
        let key = b"0123456789abcdef";
        let mut pkt = build_raw_packet(1, 7, b"");
        pkt[0] = 0xFF; // corrupt prefix
        let err = TuyaPacket::from_bytes(&pkt, key).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("bad prefix"));
    }

    #[test]
    fn from_bytes_bad_suffix() {
        let key = b"0123456789abcdef";
        let mut pkt = build_raw_packet(1, 7, b"some data here!!");
        let last = pkt.len();
        pkt[last - 1] = 0xFF; // corrupt suffix
        let err = TuyaPacket::from_bytes(&pkt, key).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("bad suffix"));
    }

    #[test]
    fn from_bytes_truncated() {
        let key = b"0123456789abcdef";
        // Valid prefix but claimed length exceeds actual data
        let mut buf = Vec::new();
        buf.extend_from_slice(&MAGIC_PREFIX.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes()); // seq
        buf.extend_from_slice(&7u32.to_be_bytes()); // cmd
        buf.extend_from_slice(&255u32.to_be_bytes()); // len = 255 (way too big)
        buf.extend_from_slice(&[0u8; 8]); // not enough data
        let err = TuyaPacket::from_bytes(&buf, key).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("truncated"));
    }

    #[test]
    fn from_bytes_crc_mismatch() {
        let key = b"0123456789abcdef";
        let mut pkt = build_raw_packet(1, 7, b"some data here!!");
        // Corrupt a data byte (between header and CRC)
        pkt[16] ^= 0xFF;
        let err = TuyaPacket::from_bytes(&pkt, key).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("integrity check failed"));
    }

    #[test]
    fn from_bytes_empty_payload() {
        let key = b"0123456789abcdef";
        let pkt = build_raw_packet(42, 9, &[]);
        let decoded = TuyaPacket::from_bytes(&pkt, key).unwrap();
        assert_eq!(decoded.seq_num, 42);
        assert_eq!(decoded.command, 9);
        assert!(decoded.payload.is_empty());
    }

    #[test]
    fn from_bytes_undecryptable_data() {
        let key = b"0123456789abcdef";
        // 16 bytes of random non-decodable data (not valid AES, not plaintext, not prefix)
        let garbage = [0x80u8; 16];
        let pkt = build_raw_packet(1, 7, &garbage);
        let err = TuyaPacket::from_bytes(&pkt, key).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("cannot decode"));
    }

    // ── try_decode format coverage (via from_bytes) ─────────

    #[test]
    fn decode_format_a_prefix_plus_encrypted() {
        // Already covered by packet_encode_decode_roundtrip (Control command)
        // but let's verify explicitly for a Status command
        let key = b"0123456789abcdef";
        let pkt = TuyaPacket {
            seq_num: 1,
            command: TuyaCommand::Status as u32,
            payload: b"{\"dps\":{\"1\":true}}".to_vec(),
            version: "3.3".into(),
        };
        let bytes = pkt.to_bytes(key);
        let decoded = TuyaPacket::from_bytes(&bytes, key).unwrap();
        assert_eq!(decoded.payload, pkt.payload);
    }

    #[test]
    fn decode_format_b_prefix_retcode0_encrypted() {
        let key = b"0123456789abcdef";
        let plaintext = b"{\"result\":\"ok\"}";
        let encrypted = crypto::aes_ecb_encrypt(key, plaintext);

        let mut data = Vec::new();
        data.extend_from_slice(b"3.3\0\0\0\0\0\0\0\0\0\0\0\0"); // prefix
        data.extend_from_slice(&0u32.to_be_bytes()); // retcode = 0
        data.extend_from_slice(&encrypted);

        let pkt = build_raw_packet(1, 8, &data);
        let decoded = TuyaPacket::from_bytes(&pkt, key).unwrap();
        assert_eq!(decoded.payload, plaintext);
    }

    #[test]
    fn decode_format_b_prefix_retcode0_empty() {
        let key = b"0123456789abcdef";
        let mut data = Vec::new();
        data.extend_from_slice(b"3.3\0\0\0\0\0\0\0\0\0\0\0\0"); // prefix
        data.extend_from_slice(&0u32.to_be_bytes()); // retcode = 0
        // no encrypted data → empty

        let pkt = build_raw_packet(1, 8, &data);
        let decoded = TuyaPacket::from_bytes(&pkt, key).unwrap();
        assert!(decoded.payload.is_empty());
    }

    #[test]
    fn decode_format_b_prefix_retcode1_plaintext_error() {
        let key = b"0123456789abcdef";
        let mut data = Vec::new();
        data.extend_from_slice(b"3.3\0\0\0\0\0\0\0\0\0\0\0\0"); // prefix
        data.extend_from_slice(&1u32.to_be_bytes()); // retcode = 1
        data.extend_from_slice(b"parse data error"); // plaintext error

        let pkt = build_raw_packet(1, 8, &data);
        let decoded = TuyaPacket::from_bytes(&pkt, key).unwrap();
        assert_eq!(decoded.payload, b"parse data error");
    }

    #[test]
    fn decode_format_c_retcode0_prefix_encrypted() {
        let key = b"0123456789abcdef";
        let plaintext = b"{\"status\":\"ok\"}";
        let encrypted = crypto::aes_ecb_encrypt(key, plaintext);

        let mut data = Vec::new();
        data.extend_from_slice(&0u32.to_be_bytes()); // retcode = 0
        data.extend_from_slice(b"3.3\0\0\0\0\0\0\0\0\0\0\0\0"); // prefix
        data.extend_from_slice(&encrypted);

        let pkt = build_raw_packet(1, 8, &data);
        let decoded = TuyaPacket::from_bytes(&pkt, key).unwrap();
        assert_eq!(decoded.payload, plaintext);
    }

    #[test]
    fn decode_format_d_retcode0_encrypted() {
        let key = b"0123456789abcdef";
        let plaintext = b"{\"dps\":{\"8\":72}}";
        let encrypted = crypto::aes_ecb_encrypt(key, plaintext);

        let mut data = Vec::new();
        data.extend_from_slice(&0u32.to_be_bytes()); // retcode = 0
        data.extend_from_slice(&encrypted);

        let pkt = build_raw_packet(1, 10, &data);
        let decoded = TuyaPacket::from_bytes(&pkt, key).unwrap();
        assert_eq!(decoded.payload, plaintext);
    }

    #[test]
    fn decode_format_e_retcode1_plaintext_error() {
        let key = b"0123456789abcdef";
        let mut data = Vec::new();
        data.extend_from_slice(&1u32.to_be_bytes()); // retcode = 1
        data.extend_from_slice(b"json parse error");

        let pkt = build_raw_packet(1, 10, &data);
        let decoded = TuyaPacket::from_bytes(&pkt, key).unwrap();
        assert_eq!(decoded.payload, b"json parse error");
    }

    #[test]
    fn decode_format_f_retcode_only() {
        let key = b"0123456789abcdef";
        let data = 0u32.to_be_bytes(); // retcode = 0, nothing else

        let pkt = build_raw_packet(1, 7, &data);
        let decoded = TuyaPacket::from_bytes(&pkt, key).unwrap();
        assert!(decoded.payload.is_empty());
    }

    #[test]
    fn decode_format_g_bare_encrypted() {
        let key = b"0123456789abcdef";
        let plaintext = b"{\"bare\":true}";
        let encrypted = crypto::aes_ecb_encrypt(key, plaintext);

        // No prefix, no retcode — just encrypted
        let pkt = build_raw_packet(1, 10, &encrypted);
        let decoded = TuyaPacket::from_bytes(&pkt, key).unwrap();
        assert_eq!(decoded.payload, plaintext);
    }

    #[test]
    fn decode_plaintext_fallback() {
        let key = b"0123456789abcdef";
        // ASCII-only data that doesn't look like any known format
        // (not starting with "3.3", not a valid retcode pattern, not valid AES)
        let data = b"PLAIN TEXT ERROR MSG";

        let pkt = build_raw_packet(1, 7, data);
        let decoded = TuyaPacket::from_bytes(&pkt, key).unwrap();
        assert_eq!(decoded.payload, b"PLAIN TEXT ERROR MSG");
    }

    #[test]
    fn decode_hex_dump_truncated_at_64() {
        let key = b"0123456789abcdef";
        // 80 bytes of non-decodable binary (> 64 bytes for hex dump truncation)
        let garbage: Vec<u8> = (0..80).map(|i| 0x80 | (i & 0x0F)).collect();
        let pkt = build_raw_packet(1, 7, &garbage);
        let err = TuyaPacket::from_bytes(&pkt, key).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("..."));
    }

    // ── v3.5 (6699 / AES-GCM) ───────────────────────────────

    #[test]
    fn v35_roundtrip_control() {
        let key = b"0123456789abcdef";
        let payload = br#"{"protocol":5,"t":123,"data":{"dps":{"20":true}}}"#;
        let pkt = TuyaPacket {
            seq_num: 7,
            command: TuyaCommand::ControlNew as u32,
            payload: payload.to_vec(),
            version: "3.5".into(),
        };
        let bytes = pkt.to_bytes(key);
        // prefix/suffix are 6699/9966
        assert_eq!(&bytes[..4], &MAGIC_PREFIX_6699.to_be_bytes());
        assert_eq!(&bytes[bytes.len() - 4..], &MAGIC_SUFFIX_6699.to_be_bytes());
        // header len field counts nonce + ciphertext + tag; ciphertext is
        // version_header(15) + payload, no retcode on requests.
        let len_field =
            u32::from_be_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]) as usize;
        assert_eq!(len_field, 12 + 15 + payload.len() + 16);
    }

    #[test]
    fn v35_decode_response_frame() {
        let key = b"0123456789abcdef";
        // A device response: retcode(4) + version_header(15) + payload.
        let payload = br#"{"dps":{"20":true}}"#;
        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&0u32.to_be_bytes()); // retcode
        let mut vh = [0u8; 15];
        vh[..3].copy_from_slice(b"3.5");
        plaintext.extend_from_slice(&vh);
        plaintext.extend_from_slice(payload);

        let frame = build_6699_frame(key, 9, TuyaCommand::ControlNew as u32, &plaintext);
        let decoded = TuyaPacket::from_bytes(&frame, key).unwrap();
        assert_eq!(decoded.seq_num, 9);
        assert_eq!(decoded.command, TuyaCommand::ControlNew as u32);
        assert_eq!(decoded.payload, payload);
    }

    /// Build a 6699 frame from already-assembled plaintext (retcode included).
    fn build_6699_frame(key: &[u8; 16], seq: u32, cmd: u32, plaintext: &[u8]) -> Vec<u8> {
        let nonce = [0x11u8; 12];
        let mut header_tail = Vec::new();
        header_tail.extend_from_slice(&0u16.to_be_bytes());
        header_tail.extend_from_slice(&seq.to_be_bytes());
        header_tail.extend_from_slice(&cmd.to_be_bytes());
        let len_field = (12 + plaintext.len() + 16) as u32;
        header_tail.extend_from_slice(&len_field.to_be_bytes());
        let sealed = crypto::aes_gcm_encrypt(key, &nonce, plaintext, &header_tail);
        let mut buf = Vec::new();
        buf.extend_from_slice(&MAGIC_PREFIX_6699.to_be_bytes());
        buf.extend_from_slice(&header_tail);
        buf.extend_from_slice(&sealed);
        buf.extend_from_slice(&MAGIC_SUFFIX_6699.to_be_bytes());
        buf
    }

    #[test]
    fn v35_roundtrip_no_header_cmd() {
        let key = b"0123456789abcdef";
        // DpQueryNew (16) skips the version header; a *response* to it still
        // carries a retcode, so decode strips it and leaves the JSON.
        let payload = b"{}".to_vec();
        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&0u32.to_be_bytes()); // retcode
        plaintext.extend_from_slice(&payload);
        let frame = build_6699_frame(key, 3, TuyaCommand::DpQueryNew as u32, &plaintext);
        let decoded = TuyaPacket::from_bytes(&frame, key).unwrap();
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn v35_bad_tag_rejected() {
        let key = b"0123456789abcdef";
        let pkt = TuyaPacket {
            seq_num: 1,
            command: TuyaCommand::ControlNew as u32,
            payload: b"{\"x\":1}".to_vec(),
            version: "3.5".into(),
        };
        let mut bytes = pkt.to_bytes(key);
        // flip a ciphertext byte (body starts at 18, after the 12-byte nonce)
        bytes[18 + 12] ^= 0xFF;
        let err = TuyaPacket::from_bytes(&bytes, key).unwrap_err();
        assert!(matches!(err, DeviceError::DecryptionFailed));
    }
}
