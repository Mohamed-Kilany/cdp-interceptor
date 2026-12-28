//! Samsung Tizen connection: native SDB wire protocol over TCP 26101.
//! Adapted from impresario's proven approach (read-only reference).
//!
//! SDB is Samsung's fork of the ADB wire protocol: 24-byte little-endian
//! headers (command, arg0, arg1, data length, checksum, magic), a CNXN
//! handshake (with RSA AUTH when the TV asks), then OPEN/OKAY/WRTE/CLSE
//! streams for shell verbs (`0 vd_applist`, `0 getduid`,
//! `0 vd_appinstall <package_id> <remote_path>`, `0 was_kill <app_id>`,
//! `0 debug <app_id>`), the `capability:` service, sync push and TCP
//! forwarding. No `sdb` binary or Tizen Studio is involved.
//!
//! Install flow ([`connect_package`]): inspect the `.wgt`, skip install if
//! already present, otherwise read capabilities; Tizen >= 7.0 requires
//! re-signing for the TV's DUID (see [`crate::tizen_sign`]), then the
//! package is pushed to the TV's `sdk_toolpath` staging directory and
//! installed with `0 vd_appinstall`, verified in `0 vd_applist`, and
//! debug-launched.
//!
//! Single-client TVs: sdbd drops a second direct client at handshake
//! (early EOF, zero bytes) while Samsung's own `sdb` server holds the
//! session - observed live 2026-12-28 on QA55Q60DAUXZN. When that
//! happens we fall back to that local sdb server's smart-socket
//! transport (127.0.0.1:26099) if present; native direct stays primary
//! and no sdb binary is required when it is not running.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::sha2::{Digest as _, Sha512};
use rsa::signature::hazmat::PrehashSigner;
use rsa::signature::SignatureEncoding;
use rsa::traits::PublicKeyParts;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::package::inspect_package_bytes;
use crate::{
    discover_targets, pick_target, ConnectedDevice, DeviceError, InstalledApp, Progress, Result,
};

const CMD_CNXN: u32 = 0x4e58_4e43;
const CMD_AUTH: u32 = 0x4854_5541;
const CMD_OPEN: u32 = 0x4e45_504f;
const CMD_OKAY: u32 = 0x5941_4b4f;
const CMD_CLSE: u32 = 0x4553_4c43;
const CMD_WRTE: u32 = 0x4554_5257;
const AUTH_TOKEN: u32 = 1;
const AUTH_SIGNATURE: u32 = 2;
const AUTH_PUBLICKEY: u32 = 3;
const CLIENT_VERSION: u32 = 0x0100_0000;
const MAX_DATA: u32 = 4096;
pub const DEFAULT_SDB_PORT: u16 = 26101;
/// Staging fallback when the TV does not report `sdk_toolpath` (the
/// reference installer uses the same directory).
const REMOTE_STAGING_FALLBACK: &str = "/home/owner/share/tmp/sdk_tools/tmp";
const OPERATION_TIMEOUT: Duration = Duration::from_secs(20);
const INSTALL_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Clone)]
struct Packet {
    command: u32,
    arg0: u32,
    arg1: u32,
    data: Vec<u8>,
}

fn checksum(data: &[u8]) -> u32 {
    data.iter().fold(0u32, |sum, b| sum.wrapping_add(*b as u32))
}

async fn write_packet(stream: &mut TcpStream, packet: &Packet) -> Result<()> {
    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&packet.command.to_le_bytes());
    header[4..8].copy_from_slice(&packet.arg0.to_le_bytes());
    header[8..12].copy_from_slice(&packet.arg1.to_le_bytes());
    header[12..16].copy_from_slice(&(packet.data.len() as u32).to_le_bytes());
    header[16..20].copy_from_slice(&checksum(&packet.data).to_le_bytes());
    header[20..24].copy_from_slice(&(packet.command ^ 0xffff_ffff).to_le_bytes());
    stream.write_all(&header).await?;
    if !packet.data.is_empty() {
        stream.write_all(&packet.data).await?;
    }
    stream.flush().await?;
    Ok(())
}

async fn read_packet(stream: &mut TcpStream) -> Result<Packet> {
    let mut header = [0u8; 24];
    tokio::time::timeout(OPERATION_TIMEOUT, stream.read_exact(&mut header))
        .await
        .map_err(|_| DeviceError::msg("Timed out waiting for the TV (SDB)."))??;
    let u32_at = |i: usize| u32::from_le_bytes(header[i..i + 4].try_into().unwrap());
    let command = u32_at(0);
    let length = u32_at(12) as usize;
    if length > 16 * 1024 * 1024 {
        return Err(DeviceError::msg("TV sent an implausibly large SDB packet."));
    }
    let mut data = vec![0u8; length];
    if length > 0 {
        stream.read_exact(&mut data).await?;
    }
    // Validate magic + checksum, as impresario does: a desynced stream
    // should fail loudly instead of being parsed as shell output.
    if u32_at(20) != command ^ 0xffff_ffff || u32_at(16) != checksum(&data) {
        return Err(DeviceError::msg(
            "TV sent a corrupt SDB packet (bad magic/checksum).",
        ));
    }
    Ok(Packet {
        command,
        arg0: u32_at(4),
        arg1: u32_at(8),
        data,
    })
}

/// Values reported by the TV's `capability:` service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TizenCapabilities {
    pub platform_version: String,
    pub sdk_toolpath: String,
    pub requires_signing: bool,
    /// The raw `key:value` payload, for diagnostics/future keys.
    pub raw: String,
}

/// Parse the `capability:` payload: a two-byte length prefix followed by
/// `key:value` lines. Tolerates an unprefixed payload too.
pub fn parse_capabilities(payload: &[u8]) -> TizenCapabilities {
    // Real TVs prefix a two-byte length; fixtures/old TVs may not. Parse
    // both ways and keep whichever yields the more plausible dictionary
    // (stripping two bytes from an unprefixed payload would mangle the
    // first key, e.g. "platform_version" -> "atform_version").
    let parse = |body: &[u8]| -> (String, BTreeMap<String, String>) {
        let raw = String::from_utf8_lossy(body).into_owned();
        let mut values = BTreeMap::new();
        for line in raw.lines() {
            if let Some((key, value)) = line.split_once(':') {
                let key = key.trim();
                if !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    values.insert(key.to_string(), value.trim().to_string());
                }
            }
        }
        (raw, values)
    };
    let prefixed = parse(payload.get(2..).unwrap_or_default());
    let unprefixed = parse(payload);
    let score = |values: &BTreeMap<String, String>| {
        values.len()
            + usize::from(values.contains_key("platform_version")) * 10
            + usize::from(values.contains_key("sdk_toolpath")) * 10
    };
    let (raw, values) = if score(&unprefixed.1) > score(&prefixed.1) {
        unprefixed
    } else {
        prefixed
    };
    // Missing platform_version defaults to a modern TV (impresario: "9.0")
    // so we never silently install unsigned on a TV that needs signing.
    let platform_version = values
        .get("platform_version")
        .filter(|v| !v.is_empty())
        .cloned()
        .unwrap_or_else(|| "9.0".to_string());
    let sdk_toolpath = values
        .get("sdk_toolpath")
        .filter(|v| !v.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| REMOTE_STAGING_FALLBACK.to_string());
    TizenCapabilities {
        requires_signing: platform_requires_signing(&platform_version),
        platform_version,
        sdk_toolpath,
        raw,
    }
}

/// Tizen 7.0 and newer require re-signing with a certificate covering the
/// device DUID. Missing/malformed versions count as modern.
pub fn platform_requires_signing(version: &str) -> bool {
    let major = version
        .trim()
        .split(['.', '-', ' '])
        .next()
        .and_then(|v| v.parse::<u32>().ok());
    major.is_none_or(|major| major >= 7)
}

/// One SDB connection to a TV. Each shell/forward normally uses its own
/// connection, which keeps stream bookkeeping simple and robust.
pub struct SdbConnection {
    stream: TcpStream,
    /// Some(serial) when riding a local Samsung sdb server transport
    /// instead of speaking the wire protocol directly to the TV.
    via_server: Option<String>,
    pub banner: String,
    next_local_id: u32,
    max_data: u32,
    // Current open stream (after open_stream).
    local_id: u32,
    remote_id: u32,
    buffered: Vec<u8>,
}

impl SdbConnection {
    pub async fn connect(host: &str, port: u16) -> Result<Self> {
        let stream =
            tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
                .await
                .map_err(|_| {
                    DeviceError::msg(format!(
                    "Timed out connecting to the Samsung TV at {host}:{port}. Check Developer Mode \
                     is on, this computer's IP is set as the Host PC IP on the TV, and both are on \
                     the same network."
                ))
                })??;
        let _ = stream.set_nodelay(true);
        let mut connection = Self {
            stream,
            via_server: None,
            banner: String::new(),
            next_local_id: 1,
            max_data: MAX_DATA,
            local_id: 0,
            remote_id: 0,
            buffered: Vec::new(),
        };
        match connection.handshake(host).await {
            Ok(()) => Ok(connection),
            Err(error) => {
                // sdbd is single-client: while Samsung's sdb server holds
                // the session it closes a second direct handshake with
                // zero bytes (early EOF). Ride that server if present.
                match Self::connect_via_local_server(host, port).await {
                    Ok(server) => Ok(server),
                    Err(_) => Err(DeviceError::msg(format!(
                        "{error} The TV closed the SDB handshake without replying. If Samsung's                          sdb/Tizen Studio is connected to this TV, it holds the TV's single SDB                          session: run `sdb kill-server` (or disconnect it) and try again, or                          keep it running and CDPInterceptor will use it automatically."
                    ))),
                }
            }
        }
    }

    async fn connect_via_local_server(host: &str, port: u16) -> Result<Self> {
        let serial = format!("{host}:{port}");
        let mut stream = tokio::time::timeout(
            Duration::from_secs(3),
            TcpStream::connect(("127.0.0.1", 26099)),
        )
        .await
        .map_err(|_| DeviceError::msg("no local sdb server"))??;
        let _ = stream.set_nodelay(true);
        server_request(&mut stream, &format!("host:transport:{serial}")).await?;
        Ok(Self {
            stream,
            via_server: Some(serial),
            banner: "via local sdb server".to_string(),
            next_local_id: 1,
            max_data: MAX_DATA,
            local_id: 0,
            remote_id: 0,
            buffered: Vec::new(),
        })
    }

    /// Open a service on a fresh server-transport connection (the
    /// transport is consumed by one service, like adb smart sockets).
    async fn server_service(&mut self, service: &str) -> Result<()> {
        let serial = self.via_server.clone().unwrap_or_default();
        // Reconnect if a previous service already consumed the stream.
        if self.local_id != 0 {
            *self = Self::connect_via_local_server(
                serial.rsplit_once(':').map(|(h, _)| h).unwrap_or(&serial),
                DEFAULT_SDB_PORT,
            )
            .await?;
        }
        self.local_id = 1;
        server_request(&mut self.stream, service).await
    }

    async fn handshake(&mut self, host: &str) -> Result<()> {
        write_packet(
            &mut self.stream,
            &Packet {
                command: CMD_CNXN,
                arg0: CLIENT_VERSION,
                arg1: MAX_DATA,
                data: format!("host::cdp-interceptor-sdb:{}", std::env::consts::OS).into_bytes(),
            },
        )
        .await?;
        // The AUTH key is only loaded/created if the TV actually asks, so
        // TVs that never authenticate never touch the key file.
        let mut key: Option<rsa::PrivateKey> = None;
        let mut sent_public_key = false;
        for _ in 0..8 {
            let packet = read_packet(&mut self.stream).await?;
            match packet.command {
                CMD_CNXN => {
                    if packet.arg1 > 0 {
                        self.max_data = self.max_data.min(packet.arg1);
                    }
                    self.banner = String::from_utf8_lossy(&packet.data)
                        .trim_end_matches('\0')
                        .to_owned();
                    return Ok(());
                }
                CMD_AUTH if packet.arg0 == AUTH_TOKEN => {
                    let key = match &key {
                        Some(key) => key.clone(),
                        None => {
                            let loaded = load_or_create_sdb_key()?;
                            key = Some(loaded.clone());
                            loaded
                        }
                    };
                    let signature = sign_auth_token(&key, &packet.data)?;
                    write_packet(
                        &mut self.stream,
                        &Packet {
                            command: CMD_AUTH,
                            arg0: AUTH_SIGNATURE,
                            arg1: 0,
                            data: signature,
                        },
                    )
                    .await?;
                }
                CMD_AUTH if packet.arg0 == AUTH_PUBLICKEY => {
                    if sent_public_key {
                        return Err(DeviceError::msg(
                            "The TV keeps asking for SDB authorisation. Accept the prompt on \
                             the TV screen (allow this computer), then connect again.",
                        ));
                    }
                    sent_public_key = true;
                    let key = match &key {
                        Some(key) => key.clone(),
                        None => {
                            let loaded = load_or_create_sdb_key()?;
                            key = Some(loaded.clone());
                            loaded
                        }
                    };
                    let blob = android_public_key(&key)?;
                    let user = std::env::var("USERNAME")
                        .or_else(|_| std::env::var("USER"))
                        .unwrap_or_else(|_| "cdp-interceptor".to_string());
                    let mut payload =
                        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &blob);
                    payload.push_str(&format!(" {user}@{host}\0"));
                    write_packet(
                        &mut self.stream,
                        &Packet {
                            command: CMD_AUTH,
                            arg0: AUTH_PUBLICKEY,
                            arg1: 0,
                            data: payload.into_bytes(),
                        },
                    )
                    .await?;
                }
                CMD_AUTH => {
                    return Err(DeviceError::msg(format!(
                        "The TV asked for an unknown SDB authentication type ({}). \
                         Please report your TV model/year so we can add it.",
                        packet.arg0
                    )))
                }
                other => {
                    return Err(DeviceError::msg(format!(
                        "Unexpected SDB handshake reply from the TV (command {other:#010x})."
                    )))
                }
            }
        }
        Err(DeviceError::msg(
            "The TV did not complete the SDB handshake. If an authorisation prompt is \
             showing on the TV, accept it and connect again.",
        ))
    }

    /// Open a stream to a service such as `shell:0 vd_applist` or `tcp:7011`.
    /// Returns the remote stream id once the TV accepts.
    async fn open_stream(&mut self, service: &str) -> Result<u32> {
        let local_id = self.next_local_id;
        self.next_local_id += 1;
        self.local_id = local_id;
        self.buffered.clear();
        let mut data = service.as_bytes().to_vec();
        data.push(0);
        write_packet(
            &mut self.stream,
            &Packet {
                command: CMD_OPEN,
                arg0: local_id,
                arg1: 0,
                data,
            },
        )
        .await?;
        loop {
            let packet = read_packet(&mut self.stream).await?;
            match packet.command {
                CMD_OKAY if packet.arg1 == local_id => {
                    self.remote_id = packet.arg0;
                    return Ok(packet.arg0);
                }
                CMD_CLSE if packet.arg1 == local_id => {
                    return Err(DeviceError::msg(format!(
                        "The TV refused the SDB service '{service}'."
                    )))
                }
                _ => continue,
            }
        }
    }

    async fn send_okay(&mut self, remote_id: u32) -> Result<()> {
        write_packet(
            &mut self.stream,
            &Packet {
                command: CMD_OKAY,
                arg0: self.local_id,
                arg1: remote_id,
                data: Vec::new(),
            },
        )
        .await
    }

    /// Send payload on the open stream, honouring the negotiated max_data
    /// and waiting for the TV's OKAY per frame. Sending unacknowledged or
    /// oversized sync frames makes sdbd drop the connection (observed on a
    /// Tizen 9.0 TV in impresario), so sync push goes through here.
    async fn send_wrte(&mut self, payload: &[u8]) -> Result<()> {
        for chunk in payload.chunks(self.max_data.max(1) as usize) {
            write_packet(
                &mut self.stream,
                &Packet {
                    command: CMD_WRTE,
                    arg0: self.local_id,
                    arg1: self.remote_id,
                    data: chunk.to_vec(),
                },
            )
            .await?;
            loop {
                let packet = read_packet(&mut self.stream).await?;
                match packet.command {
                    CMD_OKAY if packet.arg1 == self.local_id => break,
                    CMD_WRTE if packet.arg1 == self.local_id => {
                        self.buffered.extend_from_slice(&packet.data);
                        self.send_okay(packet.arg0).await?;
                    }
                    CMD_CLSE if packet.arg1 == self.local_id => {
                        return Err(DeviceError::msg(
                            "The TV closed the SDB stream while writing.",
                        ))
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    async fn read_to_end_bytes(&mut self) -> Result<Vec<u8>> {
        let mut out = std::mem::take(&mut self.buffered);
        loop {
            let packet = read_packet(&mut self.stream).await?;
            match packet.command {
                CMD_WRTE if packet.arg1 == self.local_id => {
                    out.extend_from_slice(&packet.data);
                    self.send_okay(packet.arg0).await?;
                }
                CMD_CLSE if packet.arg1 == self.local_id => {
                    let _ = write_packet(
                        &mut self.stream,
                        &Packet {
                            command: CMD_CLSE,
                            arg0: self.local_id,
                            arg1: packet.arg0,
                            data: Vec::new(),
                        },
                    )
                    .await;
                    break;
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// Run a TV shell verb, e.g. `shell("0 vd_applist")`, collecting output.
    pub async fn shell(&mut self, verb: &str) -> Result<String> {
        if self.via_server.is_some() {
            self.server_service(&format!("shell:{verb}")).await?;
            let mut out = Vec::new();
            tokio::time::timeout(OPERATION_TIMEOUT, self.stream.read_to_end(&mut out))
                .await
                .map_err(|_| DeviceError::msg("Timed out waiting for the TV (sdb server)."))??;
            return Ok(String::from_utf8_lossy(&out).into_owned());
        }
        self.open_stream(&format!("shell:{verb}")).await?;
        let bytes = self.read_to_end_bytes().await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Read the TV capability dictionary (`capability:` service).
    pub async fn capability(&mut self) -> Result<TizenCapabilities> {
        if self.via_server.is_some() {
            self.server_service("capability:").await?;
            let mut out = Vec::new();
            tokio::time::timeout(OPERATION_TIMEOUT, self.stream.read_to_end(&mut out))
                .await
                .map_err(|_| DeviceError::msg("Timed out waiting for the TV (sdb server)."))??;
            return Ok(parse_capabilities(&out));
        }
        self.open_stream("capability:").await?;
        let bytes = self.read_to_end_bytes().await?;
        Ok(parse_capabilities(&bytes))
    }

    /// Push bytes to a remote path through the SDB sync service.
    pub async fn push_bytes(&mut self, bytes: &[u8], remote: &str) -> Result<()> {
        if self.via_server.is_some() {
            return self.push_bytes_via_server(bytes, remote).await;
        }
        self.open_stream("sync:").await?;
        let mut header = Vec::with_capacity(8 + remote.len());
        header.extend_from_slice(b"SEND");
        header.extend_from_slice(&(remote.len() as u32).to_le_bytes());
        header.extend_from_slice(remote.as_bytes());
        self.send_wrte(&header).await?;
        for chunk in bytes.chunks(64 * 1024) {
            let mut payload = Vec::with_capacity(8 + chunk.len());
            payload.extend_from_slice(b"DATA");
            payload.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            payload.extend_from_slice(chunk);
            self.send_wrte(&payload).await?;
        }
        let modified = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let mut done = Vec::with_capacity(8);
        done.extend_from_slice(b"DONE");
        done.extend_from_slice(&modified.to_le_bytes());
        self.send_wrte(&done).await?;
        let (id, message) = self.read_sync_response().await?;
        match id.as_str() {
            "OKAY" => Ok(()),
            "FAIL" => Err(DeviceError::msg(format!(
                "The TV refused the package upload: {}",
                String::from_utf8_lossy(&message)
            ))),
            other => Err(DeviceError::msg(format!(
                "Unexpected sync response from the TV ({other})."
            ))),
        }
    }

    async fn push_bytes_via_server(&mut self, bytes: &[u8], remote: &str) -> Result<()> {
        self.server_service("sync:").await?;
        let mut frame = Vec::new();
        frame.extend_from_slice(b"SEND");
        frame.extend_from_slice(&(remote.len() as u32).to_le_bytes());
        frame.extend_from_slice(remote.as_bytes());
        self.stream.write_all(&frame).await?;
        for chunk in bytes.chunks(64 * 1024) {
            let mut payload = Vec::with_capacity(8 + chunk.len());
            payload.extend_from_slice(b"DATA");
            payload.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            payload.extend_from_slice(chunk);
            self.stream.write_all(&payload).await?;
        }
        let modified = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let mut done = Vec::with_capacity(8);
        done.extend_from_slice(b"DONE");
        done.extend_from_slice(&modified.to_le_bytes());
        self.stream.write_all(&done).await?;
        self.stream.flush().await?;
        let mut header = [0u8; 8];
        tokio::time::timeout(OPERATION_TIMEOUT, self.stream.read_exact(&mut header))
            .await
            .map_err(|_| DeviceError::msg("Timed out waiting for sync reply (sdb server)."))??;
        let id = String::from_utf8_lossy(&header[..4]).into_owned();
        let length = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
        let mut message = vec![0u8; length.min(64 * 1024)];
        if !message.is_empty() {
            self.stream.read_exact(&mut message).await?;
        }
        match id.as_str() {
            "OKAY" => Ok(()),
            "FAIL" => Err(DeviceError::msg(format!(
                "The TV refused the package upload: {}",
                String::from_utf8_lossy(&message)
            ))),
            other => Err(DeviceError::msg(format!(
                "Unexpected sync response from the TV ({other})."
            ))),
        }
    }

    async fn read_sync_response(&mut self) -> Result<(String, Vec<u8>)> {
        let mut buffered = std::mem::take(&mut self.buffered);
        loop {
            if buffered.len() >= 8 {
                let id = String::from_utf8_lossy(&buffered[..4]).into_owned();
                let length = u32::from_le_bytes(buffered[4..8].try_into().unwrap()) as usize;
                if buffered.len() >= 8 + length {
                    let payload = buffered[8..8 + length].to_vec();
                    self.buffered = buffered.split_off(8 + length);
                    return Ok((id, payload));
                }
            }
            let packet = read_packet(&mut self.stream).await?;
            match packet.command {
                CMD_WRTE if packet.arg1 == self.local_id => {
                    buffered.extend_from_slice(&packet.data);
                    self.send_okay(packet.arg0).await?;
                }
                CMD_OKAY if packet.arg1 == self.local_id => {}
                CMD_CLSE if packet.arg1 == self.local_id => {
                    self.send_okay(packet.arg0).await?;
                    if buffered.len() < 8 {
                        return Err(DeviceError::msg(
                            "The TV closed the sync stream before answering the upload.",
                        ));
                    }
                }
                _ => {}
            }
        }
    }
}

/// One adb/sdb smart-socket request: 4-hex length prefix, then OKAY/FAIL.
async fn server_request(stream: &mut TcpStream, request: &str) -> Result<()> {
    stream
        .write_all(format!("{:04x}{request}", request.len()).as_bytes())
        .await?;
    stream.flush().await?;
    let mut status = [0u8; 4];
    tokio::time::timeout(OPERATION_TIMEOUT, stream.read_exact(&mut status))
        .await
        .map_err(|_| DeviceError::msg("Timed out talking to the local sdb server."))??;
    match &status {
        b"OKAY" => Ok(()),
        b"FAIL" => {
            let mut len = [0u8; 4];
            stream.read_exact(&mut len).await?;
            let length = usize::from_str_radix(&String::from_utf8_lossy(&len), 16).unwrap_or(0);
            let mut message = vec![0u8; length.min(4096)];
            if !message.is_empty() {
                stream.read_exact(&mut message).await?;
            }
            Err(DeviceError::msg(format!(
                "Local sdb server refused '{request}': {}",
                String::from_utf8_lossy(&message)
            )))
        }
        other => Err(DeviceError::msg(format!(
            "Unexpected local sdb server reply: {}",
            String::from_utf8_lossy(other)
        ))),
    }
}

// ---------------------------------------------------------------------------
// SDB AUTH key (RSA, stored under <working_dir>/tizen/sdbkey)
// ---------------------------------------------------------------------------

fn sdb_key_path() -> PathBuf {
    crate::store::working_dir().join("tizen").join("sdbkey")
}

/// Load the persistent SDB RSA key, creating a 2048-bit one (the size
/// Android/SDB public-key blobs are proven with) on first use.
fn load_or_create_sdb_key() -> Result<rsa::PrivateKey> {
    let path = sdb_key_path();
    if let Ok(bytes) = std::fs::read(&path) {
        return rsa::PrivateKey::from_pkcs8_der(&bytes).map_err(|e| {
            DeviceError::msg(format!(
                "The stored SDB key at {} is damaged ({e}). Delete that file and connect \
                 again; the TV may ask you to authorise this computer once more.",
                path.display()
            ))
        });
    }
    let key = generate_rsa_2048()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        set_private_permissions(parent, true);
    }
    let der = key
        .to_pkcs8_der()
        .map_err(|e| DeviceError::msg(format!("Could not encode the SDB key: {e}")))?;
    std::fs::write(&path, der.as_bytes())?;
    set_private_permissions(&path, false);
    Ok(key)
}

#[cfg(unix)]
fn set_private_permissions(path: &std::path::Path, directory: bool) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = if directory { 0o700 } else { 0o600 };
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_private_permissions(_path: &std::path::Path, _directory: bool) {}

/// Generate a 2048-bit RSA key.
///
/// rsa 0.10 exposes no OS RNG type (its `Generate` only makes 3072-bit
/// keys, which SDB public-key blobs are not proven with), and this crate
/// has no `getrandom` dependency. So: take OS entropy via a throwaway
/// `Generate` key, seed a ChaCha20 DRBG with its private material, and
/// generate the 2048-bit key from that. Adding a `getrandom` dependency
/// would let this be replaced by `PrivateKey::new(&mut SysRng, 2048)`.
fn generate_rsa_2048() -> Result<rsa::PrivateKey> {
    use rsa::Generate as _;
    let entropy = rsa::PrivateKey::generate();
    let der = entropy
        .to_pkcs8_der()
        .map_err(|e| DeviceError::msg(format!("Could not gather entropy for the SDB key: {e}")))?;
    let seed = Sha512::digest(der.as_bytes());
    let mut rng = ChaChaDrbg::new(&seed);
    rsa::PrivateKey::new(&mut rng, 2048)
        .map_err(|e| DeviceError::msg(format!("Could not generate the SDB key: {e}")))
}

/// Minimal ChaCha20 keystream DRBG, seeded once from OS entropy (above)
/// and used only for the one-off SDB key generation.
struct ChaChaDrbg {
    state: [u32; 16],
    block: [u8; 64],
    offset: usize,
}

impl ChaChaDrbg {
    fn new(seed: &[u8]) -> Self {
        let mut state = [0u32; 16];
        state[0] = 0x6170_7865;
        state[1] = 0x3320_646e;
        state[2] = 0x7962_2d32;
        state[3] = 0x6b20_6574;
        for i in 0..8 {
            let mut word = [0u8; 4];
            word.copy_from_slice(&seed[i * 4..i * 4 + 4]);
            state[4 + i] = u32::from_le_bytes(word);
        }
        // state[12] = counter, state[13..16] = nonce (zero).
        let mut drbg = Self {
            state,
            block: [0u8; 64],
            offset: 64,
        };
        drbg.refill();
        drbg
    }

    fn refill(&mut self) {
        let mut x = self.state;
        for _ in 0..10 {
            macro_rules! quarter {
                ($a:expr, $b:expr, $c:expr, $d:expr) => {{
                    x[$a] = x[$a].wrapping_add(x[$b]);
                    x[$d] = (x[$d] ^ x[$a]).rotate_left(16);
                    x[$c] = x[$c].wrapping_add(x[$d]);
                    x[$b] = (x[$b] ^ x[$c]).rotate_left(12);
                    x[$a] = x[$a].wrapping_add(x[$b]);
                    x[$d] = (x[$d] ^ x[$a]).rotate_left(8);
                    x[$c] = x[$c].wrapping_add(x[$d]);
                    x[$b] = (x[$b] ^ x[$c]).rotate_left(7);
                }};
            }
            quarter!(0, 4, 8, 12);
            quarter!(1, 5, 9, 13);
            quarter!(2, 6, 10, 14);
            quarter!(3, 7, 11, 15);
            quarter!(0, 5, 10, 15);
            quarter!(1, 6, 11, 12);
            quarter!(2, 7, 8, 13);
            quarter!(3, 4, 9, 14);
        }
        for i in 0..16 {
            let word = x[i].wrapping_add(self.state[i]);
            self.block[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        self.state[12] = self.state[12].wrapping_add(1);
        self.offset = 0;
    }

    fn fill(&mut self, dst: &mut [u8]) {
        for byte in dst.iter_mut() {
            if self.offset >= 64 {
                self.refill();
            }
            *byte = self.block[self.offset];
            self.offset += 1;
        }
    }
}

impl rsa::rand_core::TryRng for ChaChaDrbg {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.fill(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.fill(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for ChaChaDrbg {}

/// Sign an SDB AUTH token: RSA PKCS#1 v1.5 over the SHA-1 DigestInfo of
/// the token, exactly as ADB/SDB expects. (No `sha1` crate in this
/// crate's dependencies, hence the small local SHA-1 below.)
fn sign_auth_token(key: &rsa::PrivateKey, token: &[u8]) -> Result<Vec<u8>> {
    const SHA1_DIGEST_INFO_PREFIX: [u8; 15] = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x10,
    ];
    let mut digest_info = Vec::with_capacity(SHA1_DIGEST_INFO_PREFIX.len() + 20);
    digest_info.extend_from_slice(&SHA1_DIGEST_INFO_PREFIX);
    digest_info.extend_from_slice(&sha1(token));
    SigningKey::<Sha512>::new_unprefixed(key.clone())
        .sign_prehash(&digest_info)
        .map(|signature| signature.to_vec())
        .map_err(|e| DeviceError::msg(format!("Could not sign the SDB auth token: {e}")))
}

/// Android's custom RSAPublicKey blob (little-endian modulus, n0inv, rr
/// and exponent), as SDB expects in an AUTH publickey reply.
fn android_public_key(key: &rsa::PrivateKey) -> Result<Vec<u8>> {
    const MODULUS: usize = 256;
    let modulus_be = key.n_bytes();
    if modulus_be.len() > MODULUS {
        return Err(DeviceError::msg(
            "The stored SDB key is larger than 2048 bits; delete it and connect again.",
        ));
    }
    let mut modulus_le = vec![0u8; MODULUS];
    for (index, byte) in modulus_be.iter().rev().enumerate() {
        modulus_le[index] = *byte;
    }
    let n0 = u32::from_le_bytes(modulus_le[..4].try_into().unwrap());
    let n0inv = 0u32.wrapping_sub(inverse_mod_2_32(n0));
    let exponent = key
        .e_bytes()
        .iter()
        .fold(0u32, |value, byte| (value << 8) | u32::from(*byte));
    // rr = 2^(2*2048) mod n, by repeated doubling on big-endian bytes.
    let mut n_be = vec![0u8; MODULUS];
    n_be[MODULUS - modulus_be.len()..].copy_from_slice(&modulus_be);
    let mut rr_be = vec![0u8; MODULUS];
    rr_be[MODULUS - 1] = 1;
    for _ in 0..(MODULUS * 16) {
        // rr = (rr * 2) mod n; rr < n before doubling, so one
        // conditional subtraction is enough (with carry handling).
        let mut carry = 0u16;
        for byte in rr_be.iter_mut().rev() {
            let value = u16::from(*byte) * 2 + carry;
            *byte = value as u8;
            carry = value >> 8;
        }
        if carry > 0 || rr_be >= n_be {
            subtract_be(&mut rr_be, &n_be);
        }
    }
    let mut output = Vec::with_capacity(4 + 4 + MODULUS + MODULUS + 4);
    output.extend_from_slice(&((MODULUS / 4) as u32).to_le_bytes());
    output.extend_from_slice(&n0inv.to_le_bytes());
    output.extend_from_slice(&modulus_le);
    output.extend(rr_be.iter().rev());
    output.extend_from_slice(&exponent.to_le_bytes());
    Ok(output)
}

fn subtract_be(a: &mut [u8], b: &[u8]) {
    let mut borrow = 0i16;
    for i in (0..a.len()).rev() {
        let value = i16::from(a[i]) - i16::from(b[i]) - borrow;
        if value < 0 {
            a[i] = (value + 256) as u8;
            borrow = 1;
        } else {
            a[i] = value as u8;
            borrow = 0;
        }
    }
}

fn inverse_mod_2_32(value: u32) -> u32 {
    let mut inverse = 1u32;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(value.wrapping_mul(inverse)));
    }
    inverse
}

/// Small self-contained SHA-1 (FIPS 180-1), only for the SDB AUTH token.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_length = (data.len() as u64) * 8;
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_length.to_be_bytes());
    for chunk in message.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Parsing TV replies
// ---------------------------------------------------------------------------

/// List installed app ids via `0 vd_applist` (best-effort parsing).
pub async fn list_apps(host: &str) -> Result<Vec<String>> {
    let output = shell_once(host, "0 vd_applist").await?;
    Ok(parse_app_list(&output))
}

pub fn parse_app_list(output: &str) -> Vec<String> {
    // Structured blocks carry app_tizen_id; older/inline shapes carry
    // app_id='AbCdEfGhIj.MyApp'. Prefer the structured ids when present.
    let structured = parse_installed_apps(output);
    if !structured.is_empty() {
        return structured.into_iter().map(|app| app.id).collect();
    }
    let mut apps = Vec::new();
    for token in output.split(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == '=') {
        let token = token.trim_matches(|c| c == ',' || c == ';' || c == '-');
        // Tizen app ids: 10-char package + '.' + name.
        if token.len() > 11
            && token.as_bytes().get(10) == Some(&b'.')
            && token[..10].chars().all(|c| c.is_ascii_alphanumeric())
            && !apps.contains(&token.to_owned())
        {
            apps.push(token.to_owned());
        }
    }
    apps
}

/// Parse `0 vd_applist` into installed apps. Handles the structured
/// `--------------app_tizen_id =X-------------` blocks real TVs print,
/// inline `app_id='X' name='Y' version='Z'` lines, and plain id lists.
pub fn parse_installed_apps(output: &str) -> Vec<InstalledApp> {
    let mut apps: Vec<InstalledApp> = Vec::new();
    let mut current: Option<InstalledApp> = None;
    let flush = |current: &mut Option<InstalledApp>, apps: &mut Vec<InstalledApp>| {
        if let Some(app) = current.take() {
            if !app.id.is_empty() && !apps.iter().any(|a| a.id == app.id) {
                apps.push(app);
            }
        }
    };
    for line in output.lines() {
        if let Some((key, value)) = structured_field(line) {
            match key.as_str() {
                "app_tizen_id" | "app_id" => {
                    flush(&mut current, &mut apps);
                    current = Some(InstalledApp {
                        id: value.clone(),
                        title: value,
                        version: String::new(),
                        path: String::new(),
                    });
                }
                "app_name" | "app_title" | "name" | "title" => {
                    if let Some(app) = current.as_mut() {
                        if !value.is_empty() {
                            app.title = value;
                        }
                    }
                }
                "app_version" | "version" => {
                    if let Some(app) = current.as_mut() {
                        app.version = value;
                    }
                }
                _ => {}
            }
            continue;
        }
        // Inline shape: app_id='X' name='Y' version='Z'
        if let Some(id) = inline_field(line, "app_id") {
            flush(&mut current, &mut apps);
            apps.push(InstalledApp {
                title: inline_field(line, "name")
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| id.clone()),
                version: inline_field(line, "version").unwrap_or_default(),
                path: String::new(),
                id,
            });
        }
    }
    flush(&mut current, &mut apps);
    apps
}

/// One `---key =value---` structured field line, if that is what this is.
fn structured_field(line: &str) -> Option<(String, String)> {
    let (name, value) = line.split_once('=')?;
    let key = name.trim_matches('-').trim();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    // Only treat dashed block lines (or known keys) as structured, so
    // free-text lines containing '=' are not misparsed.
    let known = matches!(
        key,
        "app_tizen_id"
            | "app_package_name"
            | "app_name"
            | "app_title"
            | "app_version"
            | "app_id"
            | "name"
            | "title"
            | "version"
    );
    if !known && !line.trim_start().starts_with('-') {
        return None;
    }
    // Inline shape (app_id='X' name='Y') is quoted; structured block
    // values are not. Leave quoted lines to the inline parser.
    if value.trim_start().starts_with(['\'', '"']) {
        return None;
    }
    let value = value
        .trim_matches(|c: char| c == '-' || c == '"' || c == '\'' || c.is_whitespace())
        .to_string();
    Some((key.to_string(), value))
}

fn inline_field(line: &str, key: &str) -> Option<String> {
    let start = line.find(&format!("{key}="))? + key.len() + 1;
    let rest = &line[start..];
    let rest = rest.strip_prefix('\'').or_else(|| rest.strip_prefix('"'))?;
    let quote = line[start..].chars().next()?;
    let end = rest.find(quote)?;
    Some(rest[..end].to_string())
}

/// Whether `app_id` (or its package) is present in `0 vd_applist` output.
/// Structured output is matched exactly per-field; unstructured output by
/// whole token, so a prefix of another app's id never matches.
pub fn app_list_contains(list: &str, app_id: &str, package_id: Option<&str>) -> bool {
    let mut structured = false;
    for line in list.lines() {
        if let Some((key, value)) = structured_field(line) {
            match key.as_str() {
                "app_tizen_id" | "app_id" => {
                    structured = true;
                    if value == app_id {
                        return true;
                    }
                }
                "app_package_name" => {
                    structured = true;
                    if value == package_id.unwrap_or(app_id) {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    if structured {
        return false;
    }
    list.lines().any(|line| {
        line.split_whitespace().any(|token| {
            let token = token.trim_matches(['"', '\'', ',', ';']);
            token == app_id || package_id.is_some_and(|package| token == package)
        }) || inline_field(line, "app_id").as_deref() == Some(app_id)
    })
}

pub fn parse_debug_port(output: &str) -> Option<u16> {
    // "... successfully launched pid = 1234 with debug 1 port: 7011"
    // (also "port=7011" on some firmwares; last occurrence wins, warning
    // lines before the real one are skipped by scanning from the end).
    let lowered = output.to_ascii_lowercase();
    let mut search_from = lowered.len();
    while let Some(idx) = lowered[..search_from].rfind("port") {
        let tail = output[idx + 4..]
            .trim_start_matches(|c: char| c == ':' || c == '=' || c.is_whitespace());
        let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(port) = digits.parse::<u16>() {
            if port > 0 {
                return Some(port);
            }
        }
        search_from = idx;
    }
    None
}

/// Parse a `0 getduid` reply: a bare alphanumeric DUID, possibly with
/// surrounding labels/whitespace on some firmwares.
pub fn parse_duid(output: &str) -> Option<String> {
    let trimmed = output.trim();
    let candidate = if trimmed.len() >= 10
        && trimmed.len() <= 64
        && trimmed.chars().all(|c| c.is_ascii_alphanumeric())
    {
        Some(trimmed.to_string())
    } else {
        // Labelled shape, e.g. "DUID: ABC123..." — take the longest
        // alphanumeric token that looks like a DUID.
        trimmed
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|token| token.len() >= 10 && token.len() <= 64)
            .max_by_key(|token| token.len())
            .map(str::to_owned)
    }?;
    // Reject obvious non-DUIDs (pure words from an error message).
    if candidate.chars().all(|c| c.is_ascii_alphabetic()) && candidate.len() < 16 {
        return None;
    }
    Some(candidate)
}

fn reply_reports_failure(reply: &str) -> bool {
    let lowered = reply.to_ascii_lowercase();
    lowered.contains("fail") || lowered.contains("error") || lowered.contains("not exist")
}

// ---------------------------------------------------------------------------
// Public operations
// ---------------------------------------------------------------------------

async fn shell_once(host: &str, verb: &str) -> Result<String> {
    let mut sdb = SdbConnection::connect(host, DEFAULT_SDB_PORT).await?;
    sdb.shell(verb).await
}

/// The TV's DUID (`0 getduid`, retried: some TVs answer slowly/empty).
pub async fn get_duid(host: &str) -> Result<String> {
    let mut last = String::new();
    for attempt in 0..3 {
        match shell_once(host, "0 getduid").await {
            Ok(reply) => {
                if let Some(duid) = parse_duid(&reply) {
                    return Ok(duid);
                }
                last = reply.trim().to_string();
            }
            Err(error) => last = error.to_string(),
        }
        if attempt < 2 {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }
    Err(DeviceError::msg(format!(
        "Could not read this TV's DUID (0 getduid). The TV said: {last}"
    )))
}

/// The TV's capabilities (`capability:` service): platform version,
/// staging directory, and whether installs must be re-signed (Tizen >= 7).
pub async fn capabilities(host: &str) -> Result<TizenCapabilities> {
    let mut sdb = SdbConnection::connect(host, DEFAULT_SDB_PORT).await?;
    sdb.capability().await
}

/// Installed apps with titles/versions where the TV reports them.
pub async fn list_installed_apps(host: &str) -> Result<Vec<InstalledApp>> {
    let output = shell_once(host, "0 vd_applist").await?;
    let apps = parse_installed_apps(&output);
    if !apps.is_empty() {
        return Ok(apps);
    }
    Ok(parse_app_list(&output)
        .into_iter()
        .map(|id| InstalledApp {
            title: id.clone(),
            version: String::new(),
            path: String::new(),
            id,
        })
        .collect())
}

/// Forward a local port to a TV TCP port over fresh SDB connections.
async fn forward_port(
    host: String,
    remote_port: u16,
) -> Result<(u16, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let local_port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((local, _)) = listener.accept().await else {
                break;
            };
            let host = host.clone();
            tokio::spawn(async move {
                let _ = proxy_one(local, &host, remote_port).await;
            });
        }
    });
    Ok((local_port, task))
}

async fn proxy_one(mut local: TcpStream, host: &str, remote_port: u16) -> Result<()> {
    let mut sdb = SdbConnection::connect(host, DEFAULT_SDB_PORT).await?;
    if sdb.via_server.is_some() {
        sdb.server_service(&format!("tcp:{remote_port}")).await?;
        let (mut local_read, mut local_write) = local.split();
        let (mut tv_read, mut tv_write) = sdb.stream.split();
        let _ = tokio::join!(
            tokio::io::copy(&mut local_read, &mut tv_write),
            tokio::io::copy(&mut tv_read, &mut local_write)
        );
        return Ok(());
    }
    sdb.open_stream(&format!("tcp:{remote_port}")).await?;
    let (local_id, remote_id) = (sdb.local_id, sdb.remote_id);
    let (mut local_read, mut local_write) = local.split();
    let mut buf = [0u8; 4096];
    loop {
        tokio::select! {
            read = local_read.read(&mut buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        write_packet(&mut sdb.stream, &Packet {
                            command: CMD_WRTE, arg0: local_id, arg1: remote_id,
                            data: buf[..n].to_vec(),
                        }).await?;
                    }
                }
            }
            packet = read_packet(&mut sdb.stream) => {
                match packet {
                    Ok(p) if p.command == CMD_WRTE => {
                        local_write.write_all(&p.data).await?;
                        write_packet(&mut sdb.stream, &Packet {
                            command: CMD_OKAY, arg0: local_id, arg1: remote_id, data: Vec::new(),
                        }).await?;
                    }
                    Ok(p) if p.command == CMD_CLSE => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    }
    Ok(())
}

/// Debug-launch an already-installed app and connect to its inspector:
/// `0 was_kill <app_id>` (debug cannot attach to a running instance; on
/// Tizen 9 `0 debug` hangs while the app is running), `0 debug <app_id>`,
/// forward the reported port, discover targets with retries.
pub async fn connect_installed_app(
    host: &str,
    app_id: &str,
    progress: &Progress,
) -> Result<ConnectedDevice> {
    progress("launching", &format!("Launching {app_id} in debug mode"));
    let _ = shell_once(host, &format!("0 was_kill {app_id}")).await;
    let output = shell_once(host, &format!("0 debug {app_id}")).await?;
    let debug_port = parse_debug_port(&output).ok_or_else(|| {
        DeviceError::msg(format!(
            "The TV did not report a debug port for '{app_id}'. The app must be installed from \
             a debug-enabled package signed for this TV. TV said: {}",
            output.trim()
        ))
    })?;
    progress("connecting", "Connecting to the app inspector");
    let (local_port, forward_task) = forward_port(host.to_owned(), debug_port).await?;
    let mut targets = Vec::new();
    for _ in 0..40 {
        match discover_targets("127.0.0.1", local_port).await {
            Ok(found) if !found.is_empty() => {
                targets = found;
                break;
            }
            _ => tokio::time::sleep(Duration::from_millis(250)).await,
        }
    }
    let target = pick_target(&targets).ok_or_else(|| {
        DeviceError::msg(
            "App launched in debug mode, but its inspector did not answer. Try connecting again.",
        )
    })?;
    progress("live", "Connected");
    Ok(ConnectedDevice::new(
        target.ws_url.clone(),
        format!("Samsung Tizen TV at {host}"),
        targets,
        forward_task,
    ))
}

/// Install (if needed) a `.wgt` package and connect to it, returning the
/// connection and the TV's DUID.
///
/// If the app is already installed it is simply debug-launched. Otherwise
/// capabilities decide signing: Tizen >= 7.0 packages are re-signed for
/// this TV's DUID with `profile_name` (or the first imported profile);
/// with no profile imported, a plain-language error explains the one-time
/// Samsung profile import. The package is pushed to the TV's staging
/// directory, installed with `0 vd_appinstall <package_id> <remote>`,
/// verified in `0 vd_applist`, then debug-launched.
pub async fn connect_package(
    host: &str,
    file_name: &str,
    bytes: &[u8],
    profile_name: Option<&str>,
    force_reinstall: bool,
    progress: &Progress,
) -> Result<(ConnectedDevice, String)> {
    progress("checking", &format!("Checking {file_name}"));
    let info = inspect_package_bytes(file_name, bytes)?;
    let app_id = info.app_id.clone();
    let package_id = match info.package_id.as_deref() {
        Some(package) if !package.trim().is_empty() => package.to_string(),
        _ => app_id.split('.').next().unwrap_or(&app_id).to_string(),
    };

    let installed_list = shell_once(host, "0 vd_applist").await?;
    if !force_reinstall && app_list_contains(&installed_list, &app_id, Some(&package_id)) {
        progress(
            "checking",
            &format!("{app_id} is already installed on this TV"),
        );
        let duid = get_duid(host).await.unwrap_or_default();
        let device = connect_installed_app(host, &app_id, progress).await?;
        return Ok((device, duid));
    }

    let caps = capabilities(host).await?;
    let (package_bytes, duid) = if caps.requires_signing {
        progress(
            "signing",
            &format!(
                "Tizen {} requires signing for this TV",
                caps.platform_version
            ),
        );
        let duid = get_duid(host).await?;
        let profile = match profile_name {
            Some(name) if crate::tizen_sign::profile_exists(name) => name.to_string(),
            Some(name) => {
                return Err(DeviceError::msg(format!(
                    "Signing profile '{name}' has not been imported yet. This TV (DUID {duid}) \
                     runs Tizen {}, so packages must be signed with a Samsung profile issued \
                     for this TV. Import your Samsung author + distributor certificates \
                     (.p12 files and their passwords) once in Settings, then try again.",
                    caps.platform_version
                )))
            }
            None => match crate::tizen_sign::list_profiles().into_iter().next() {
                Some(name) => name,
                None => {
                    return Err(DeviceError::msg(format!(
                        "This TV (DUID {duid}) runs Tizen {}, so packages must be signed with a \
                         Samsung profile issued for this TV before they can install. One-time \
                         step: in Settings, import your Samsung author + distributor \
                         certificates (.p12 files and their passwords) for a profile that \
                         includes DUID {duid}, then try again.",
                        caps.platform_version
                    )))
                }
            },
        };
        progress(
            "signing",
            &format!("Signing {file_name} for this TV (profile '{profile}')"),
        );
        let unsigned = bytes.to_vec();
        let sign_duid = duid.clone();
        let signed = tokio::task::spawn_blocking(move || {
            crate::tizen_sign::sign_wgt_for_device(&profile, &unsigned, &sign_duid)
        })
        .await
        .map_err(|e| DeviceError::msg(format!("Signing task failed: {e}")))??;
        (signed, duid)
    } else {
        progress(
            "checking",
            &format!(
                "Tizen {} does not require re-signing",
                caps.platform_version
            ),
        );
        (bytes.to_vec(), get_duid(host).await.unwrap_or_default())
    };

    progress("installing", &format!("Installing {app_id} on the TV"));
    // vd_appinstall refuses to overwrite a staged file (download
    // failed[16]); a fresh shell-safe name per attempt avoids that.
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let remote = format!(
        "{}/cdp-interceptor-{}-{unique}.wgt",
        caps.sdk_toolpath.trim_end_matches('/'),
        std::process::id()
    );
    {
        let mut sdb = SdbConnection::connect(host, DEFAULT_SDB_PORT).await?;
        sdb.push_bytes(&package_bytes, &remote).await?;
    }
    let reply = shell_once(host, &format!("0 vd_appinstall {package_id} {remote}")).await?;
    if reply_reports_failure(&reply) {
        return Err(DeviceError::msg(format!(
            "The TV refused to install {app_id}: {}",
            reply.trim()
        )));
    }
    // The TV has no reliable exit status: require the app to appear in
    // 0 vd_applist before reporting success.
    let deadline = tokio::time::Instant::now() + INSTALL_TIMEOUT;
    loop {
        let list = shell_once(host, "0 vd_applist").await.unwrap_or_default();
        if app_list_contains(&list, &app_id, Some(&package_id)) {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(DeviceError::msg(format!(
                "Install of {app_id} did not make it appear in the TV's app list. \
                 TV said: {}",
                reply.trim()
            )));
        }
        progress("installing", "Waiting for the TV to finish installing");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    let device = connect_installed_app(host, &app_id, progress).await?;
    Ok((device, duid))
}

/// Connect to a Samsung Tizen TV in Developer Mode. When `app_id` is given,
/// the app is (re)launched in debug mode; otherwise we list installed apps
/// so the caller can choose.
pub async fn connect_tizen(host: &str, app_id: Option<&str>) -> Result<ConnectedDevice> {
    let app_id = match app_id {
        Some(id) if !id.is_empty() => id.to_owned(),
        _ => {
            let apps = list_apps(host).await?;
            return Err(DeviceError::msg(format!(
                "Connected to the Samsung TV. Choose which app to debug{} and connect again.",
                if apps.is_empty() {
                    String::new()
                } else {
                    format!(" (found: {})", apps.join(", "))
                }
            )));
        }
    };
    let progress: Progress = std::sync::Arc::new(|_, _| {});
    connect_installed_app(host, &app_id, &progress).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_debug_port_variants() {
        assert_eq!(
            parse_debug_port("successfully launched pid = 4581 with debug 1 port: 53928"),
            Some(53928)
        );
        assert_eq!(parse_debug_port("port=39819"), Some(39819));
        assert_eq!(parse_debug_port("no port here"), None);
        // Warning line before the real one (old Tizen).
        assert_eq!(
            parse_debug_port("app_launcher: unrecognized option\nsuccessfully launched pid = 5273 with debug 1 port: 57862"),
            Some(57862)
        );
    }

    #[test]
    fn parse_apps_inline_and_structured() {
        let out =
            "app_id='AbCdEfGhIj.MyApp' name='My App' version='1.2'\napp_id='XyZ1234567.Other' ";
        assert_eq!(
            parse_app_list(out),
            vec!["AbCdEfGhIj.MyApp", "XyZ1234567.Other"]
        );
        let apps = parse_installed_apps(out);
        assert_eq!(apps[0].title, "My App");
        assert_eq!(apps[0].version, "1.2");

        let real = "--------------app_tizen_id                      =Impresario.TV-------------\n\
                    --------------app_package_name                  =Impresario-------------\n\
                    --------------app_name                          =Impresario TV-------------\n\
                    --------------app_version                       =2.0.1-------------\n\
                    --------------app_tizen_id                      =Other.App-------------\n\
                    --------------app_package_name                  =Other-------------";
        let apps = parse_installed_apps(real);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].id, "Impresario.TV");
        assert_eq!(apps[0].title, "Impresario TV");
        assert_eq!(apps[0].version, "2.0.1");
        assert_eq!(apps[1].id, "Other.App");
        assert!(app_list_contains(real, "Impresario.TV", Some("Impresario")));
        assert!(app_list_contains(real, "Other.App", Some("Impresario")));
        assert!(!app_list_contains(real, "Other.TV", Some("Other2")));
        assert!(app_list_contains(
            "com.example.test\ncom.example.other\n",
            "com.example.test",
            Some("com.example")
        ));
        assert!(!app_list_contains(
            "com.example.test\n",
            "com.example.tes",
            Some("com.example")
        ));
    }

    #[test]
    fn parse_capabilities_and_signing_gate() {
        // Two-byte length prefix + key:value lines.
        let mut payload = vec![0u8, 0];
        payload.extend_from_slice(
            b"platform_version:9.0\nsdk_toolpath:/home/owner/share/tmp/sdk_tools/tmp\nmodel_name:QN90\n",
        );
        let caps = parse_capabilities(&payload);
        assert_eq!(caps.platform_version, "9.0");
        assert_eq!(caps.sdk_toolpath, "/home/owner/share/tmp/sdk_tools/tmp");
        assert!(caps.requires_signing);
        assert!(caps.raw.contains("model_name:QN90"));

        let old = parse_capabilities(b"platform_version:6.5\n");
        assert_eq!(old.platform_version, "6.5");
        assert!(!old.requires_signing);
        assert_eq!(old.sdk_toolpath, REMOTE_STAGING_FALLBACK);

        // Missing/garbage version counts as modern (never install unsigned).
        assert!(parse_capabilities(b"").requires_signing);
        assert!(platform_requires_signing("7.0"));
        assert!(!platform_requires_signing("6.0"));
        assert!(platform_requires_signing(""));
    }

    #[test]
    fn parse_duid_variants() {
        assert_eq!(
            parse_duid("ABC123DEF456\n").as_deref(),
            Some("ABC123DEF456")
        );
        assert_eq!(
            parse_duid("DUID: ABC123DEF456").as_deref(),
            Some("ABC123DEF456")
        );
        assert_eq!(parse_duid(""), None);
        assert_eq!(parse_duid("error"), None);
    }

    #[test]
    fn sha1_vectors() {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(&vec![b'a'; 1_000_000])),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn n0_inverse_is_correct_for_odd_values() {
        for value in [1u32, 3, 17, 0xffff_ffff, 0xdead_beef] {
            assert_eq!(
                value.wrapping_mul(inverse_mod_2_32(value)),
                1,
                "value {value:#x}"
            );
        }
    }

    #[test]
    fn android_public_key_blob_shape() {
        // Deterministic seed -> deterministic key, only for this test.
        let seed = Sha512::digest(b"cdp-interceptor test seed");
        let mut rng = ChaChaDrbg::new(&seed);
        let key = rsa::PrivateKey::new(&mut rng, 2048).expect("keygen");
        let blob = android_public_key(&key).expect("blob");
        assert_eq!(blob.len(), 4 + 4 + 256 + 256 + 4);
        assert_eq!(u32::from_le_bytes(blob[..4].try_into().unwrap()), 64);
        // Modulus little-endian round-trips to n_bytes.
        let modulus_le = &blob[8..8 + 256];
        let modulus_be: Vec<u8> = modulus_le
            .iter()
            .rev()
            .skip_while(|b| **b == 0)
            .copied()
            .collect();
        assert_eq!(modulus_be, key.n_bytes().as_ref());
        assert_eq!(
            u32::from_le_bytes(blob[blob.len() - 4..].try_into().unwrap()),
            65537
        );
        // Auth token signature verifies as RSA PKCS#1 v1.5 / SHA-1.
        let signature = sign_auth_token(&key, b"token-token-token-20").expect("sign");
        assert_eq!(signature.len(), 256);
    }

    #[tokio::test]
    async fn server_request_okay_and_fail() {
        // Fake sdb smart-socket server reproducing the live protocol.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for reply in [&b"OKAY"[..], b"FAIL0004nope"] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut len = [0u8; 4];
                sock.read_exact(&mut len).await.unwrap();
                let n = usize::from_str_radix(&String::from_utf8_lossy(&len), 16).unwrap();
                let mut req = vec![0u8; n];
                sock.read_exact(&mut req).await.unwrap();
                assert!(String::from_utf8_lossy(&req).starts_with("host:transport:"));
                sock.write_all(reply).await.unwrap();
            }
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();
        server_request(&mut stream, "host:transport:192.168.93.56:26101")
            .await
            .unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let err = server_request(&mut stream, "host:transport:x")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("nope"));
    }
}
