//! Samsung Tizen connection: native SDB wire protocol over TCP 26101.
//! Adapted from impresario's proven approach (read-only reference).
//!
//! SDB is Samsung's fork of the ADB wire protocol: 24-byte little-endian
//! headers (command, arg0, arg1, data length, checksum, magic), a CNXN
//! handshake, then OPEN/OKAY/WRTE/CLSE streams for shell verbs and TCP
//! forwarding. No `sdb` binary or Tizen Studio is involved.

use crate::{discover_targets, pick_target, ConnectedDevice, DeviceError, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CMD_CNXN: u32 = 0x4e58_4e43;
const CMD_AUTH: u32 = 0x4854_5541;
const CMD_OPEN: u32 = 0x4e45_504f;
const CMD_OKAY: u32 = 0x5941_4b4f;
const CMD_CLSE: u32 = 0x4553_4c43;
const CMD_WRTE: u32 = 0x4554_5257;
const CLIENT_VERSION: u32 = 0x0100_0000;
const MAX_DATA: u32 = 4096;
pub const DEFAULT_SDB_PORT: u16 = 26101;

#[derive(Debug, Clone)]
struct Packet {
    command: u32,
    arg0: u32,
    arg1: u32,
    data: Vec<u8>,
}

fn checksum(data: &[u8]) -> u32 {
    data.iter().map(|b| *b as u32).sum()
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
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        stream.read_exact(&mut header),
    )
    .await
    .map_err(|_| DeviceError::msg("Timed out waiting for the TV (SDB)."))??;
    let u32_at = |i: usize| u32::from_le_bytes(header[i..i + 4].try_into().unwrap());
    let command = u32_at(0);
    let length = u32_at(12) as usize;
    if length > 1024 * 1024 {
        return Err(DeviceError::msg("TV sent an implausibly large SDB packet."));
    }
    let mut data = vec![0u8; length];
    if length > 0 {
        stream.read_exact(&mut data).await?;
    }
    Ok(Packet {
        command,
        arg0: u32_at(4),
        arg1: u32_at(8),
        data,
    })
}

/// One SDB connection to a TV. Each shell/forward uses its own connection,
/// which keeps stream bookkeeping simple and robust.
pub struct SdbConnection {
    stream: TcpStream,
    pub banner: String,
    next_local_id: u32,
}

impl SdbConnection {
    pub async fn connect(host: &str, port: u16) -> Result<Self> {
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            TcpStream::connect((host, port)),
        )
        .await
        .map_err(|_| {
            DeviceError::msg(format!(
                "Timed out connecting to the Samsung TV at {host}:{port}. Check Developer Mode \
                 is on, this computer's IP is set as the Host PC IP on the TV, and both are on \
                 the same network."
            ))
        })??;
        write_packet(
            &mut stream,
            &Packet {
                command: CMD_CNXN,
                arg0: CLIENT_VERSION,
                arg1: MAX_DATA,
                data: b"host::\0".to_vec(),
            },
        )
        .await?;
        let reply = read_packet(&mut stream).await?;
        match reply.command {
            CMD_CNXN => Ok(Self {
                stream,
                banner: String::from_utf8_lossy(&reply.data)
                    .trim_end_matches('\0')
                    .to_owned(),
                next_local_id: 1,
            }),
            CMD_AUTH => Err(DeviceError::msg(
                "The TV asked for SDB authentication, which this build does not support yet. \
                 Please report your TV model/year so we can add it.",
            )),
            other => Err(DeviceError::msg(format!(
                "Unexpected SDB handshake reply from the TV (command {other:#010x})."
            ))),
        }
    }

    /// Open a stream to a service such as `shell:0 vd_applist` or `tcp:7011`.
    /// Returns the remote stream id once the TV accepts.
    async fn open_stream(&mut self, service: &str) -> Result<u32> {
        let local_id = self.next_local_id;
        self.next_local_id += 1;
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
                CMD_OKAY => return Ok(packet.arg0),
                CMD_CLSE => {
                    return Err(DeviceError::msg(format!(
                        "The TV refused the SDB service '{service}'."
                    )))
                }
                _ => continue,
            }
        }
    }

    /// Run a TV shell verb, e.g. `shell("0 vd_applist")`, collecting output.
    pub async fn shell(&mut self, verb: &str) -> Result<String> {
        let remote_id = self.open_stream(&format!("shell:{verb}")).await?;
        let local_id = self.next_local_id - 1;
        let mut out = Vec::new();
        loop {
            let packet = read_packet(&mut self.stream).await?;
            match packet.command {
                CMD_WRTE => {
                    out.extend_from_slice(&packet.data);
                    write_packet(
                        &mut self.stream,
                        &Packet {
                            command: CMD_OKAY,
                            arg0: local_id,
                            arg1: remote_id,
                            data: Vec::new(),
                        },
                    )
                    .await?;
                }
                CMD_CLSE => break,
                _ => {}
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

/// List installed app ids via `0 vd_applist` (best-effort parsing).
pub async fn list_apps(host: &str) -> Result<Vec<String>> {
    let mut sdb = SdbConnection::connect(host, DEFAULT_SDB_PORT).await?;
    let output = sdb.shell("0 vd_applist").await?;
    Ok(parse_app_list(&output))
}

pub fn parse_app_list(output: &str) -> Vec<String> {
    // Lines look like: "app_id='AbCdEfGhIj.MyApp' ..." in various firmwares.
    let mut apps = Vec::new();
    for token in output.split(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == '=') {
        let token = token.trim_matches(|c| c == ',' || c == ';');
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

pub fn parse_debug_port(output: &str) -> Option<u16> {
    // "... successfully launched pid = 1234 with debug 1 port: 7011"
    let idx = output.rfind("port:")?;
    let digits: String = output[idx + 5..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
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
    let remote_id = sdb.open_stream(&format!("tcp:{remote_port}")).await?;
    let local_id = sdb.next_local_id - 1;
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

/// Connect to a Samsung Tizen TV in Developer Mode. When `app_id` is given,
/// the app is (re)launched in debug mode; otherwise we look for an already
/// debuggable app on the usual inspector flow.
pub async fn connect_tizen(host: &str, app_id: Option<&str>) -> Result<ConnectedDevice> {
    let mut sdb = SdbConnection::connect(host, DEFAULT_SDB_PORT).await?;
    let app_id = match app_id {
        Some(id) if !id.is_empty() => id.to_owned(),
        _ => {
            let apps = parse_app_list(&sdb.shell("0 vd_applist").await?);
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
    // Debug launch cannot attach to a running app; kill first (best effort).
    let package = app_id.split('.').next().unwrap_or(&app_id).to_owned();
    let _ = sdb.shell(&format!("0 was_kill {package}")).await;
    let output = sdb.shell(&format!("0 debug {app_id}")).await?;
    let debug_port = parse_debug_port(&output).ok_or_else(|| {
        DeviceError::msg(format!(
            "The TV did not report a debug port for '{app_id}'. The app must be installed from \
             a debug-enabled package signed for this TV. TV said: {}",
            output.trim()
        ))
    })?;
    let (local_port, forward_task) = forward_port(host.to_owned(), debug_port).await?;
    // Give the inspector a moment to come up.
    let mut targets = Vec::new();
    for _ in 0..20 {
        match discover_targets("127.0.0.1", local_port).await {
            Ok(found) if !found.is_empty() => {
                targets = found;
                break;
            }
            _ => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
        }
    }
    let target = pick_target(&targets).ok_or_else(|| {
        DeviceError::msg(
            "App launched in debug mode, but its inspector did not answer. Try connecting again.",
        )
    })?;
    Ok(ConnectedDevice::new(
        target.ws_url.clone(),
        format!("Samsung Tizen TV at {host}"),
        targets,
        forward_task,
    ))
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
        assert_eq!(parse_debug_port("no port here"), None);
        // Warning line before the real one (old Tizen).
        assert_eq!(
            parse_debug_port("app_launcher: unrecognized option\nsuccessfully launched pid = 5273 with debug 1 port: 57862"),
            Some(57862)
        );
    }

    #[test]
    fn parse_apps() {
        let out = "app_id='AbCdEfGhIj.MyApp' name='My App'\napp_id='XyZ1234567.Other' ";
        assert_eq!(
            parse_app_list(out),
            vec!["AbCdEfGhIj.MyApp", "XyZ1234567.Other"]
        );
    }
}
