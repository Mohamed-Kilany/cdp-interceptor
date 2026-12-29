//! LG webOS connection: Developer Mode key fetch + SSH + luna calls +
//! inspector forwarding. Adapted from impresario's proven approach
//! (read-only reference): SFTP upload with an exec-`cat` fallback, the
//! `com.webos.appInstallService/dev/install` subscription, plain
//! `com.webos.applicationManager` launch (close + retry once), then the
//! inspector on port 9998 forwarded over `direct-tcpip` channels.

use crate::package::{inspect_package_bytes, Platform};
use crate::{
    http_probe, parse_root_listing, parse_targets, pick_target_for_app, ws_handshake_probe,
    ConnectedDevice, DeviceError, InstalledApp, Progress, Result, Target,
};
use russh::client::{self, Handler};
use russh::keys::decode_secret_key;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const SSH_USER: &str = "prisoner";
const KEY_SERVICE_PORT: u16 = 9991;
const SSH_PORT: u16 = 9922;
const INSPECTOR_PORT: u16 = 9998;
/// Where ares/impresario stage uploads on the TV.
const REMOTE_TEMP_DIR: &str = "/media/developer/temp";
const EXEC_TIMEOUT: Duration = Duration::from_secs(30);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const INSTALL_TIMEOUT: Duration = Duration::from_secs(180);
/// How long to keep reading an install subscription after its initial
/// acknowledgement when the firmware never sends a terminal state; the
/// result is then proven (or not) through `listApps`.
const INSTALL_ACK_GRACE: Duration = Duration::from_secs(60);
/// How long `listApps` is given to reflect a completed install.
const INSTALL_VERIFY_TIMEOUT: Duration = Duration::from_secs(90);
/// Inspector probing budget per launch attempt (two attempts are made).
const INSPECTOR_TIMEOUT: Duration = Duration::from_secs(20);
/// Short per-probe timeout so one silent endpoint cannot eat the budget.
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

struct TvHandler;

impl Handler for TvHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // Developer Mode TVs generate their own host key; there is no CA to
        // verify against and the key rotates with dev-mode sessions. This is
        // a LAN developer connection the user explicitly asked for, matching
        // ares-cli behaviour. The passphrase-protected client key is the
        // actual credential.
        Ok(true)
    }
}

/// Algorithm preferences that work on both new TVs and legacy OpenSSH 6.1
/// servers (NISTP ECDH + AES-CTR + ssh-rsa), as proven in impresario.
#[allow(clippy::field_reassign_with_default)]
fn legacy_friendly_config() -> client::Config {
    let mut preferred = russh::Preferred::default();
    preferred.kex = Cow::Owned(vec![
        russh::kex::CURVE25519,
        russh::kex::ECDH_SHA2_NISTP256,
        russh::kex::ECDH_SHA2_NISTP384,
        russh::kex::ECDH_SHA2_NISTP521,
    ]);
    preferred.cipher = Cow::Owned(vec![
        russh::cipher::AES_256_CTR,
        russh::cipher::AES_192_CTR,
        russh::cipher::AES_128_CTR,
    ]);
    preferred.key = Cow::Owned(vec![
        russh::keys::Algorithm::Ed25519,
        russh::keys::Algorithm::Ecdsa {
            curve: russh::keys::EcdsaCurve::NistP256,
        },
        russh::keys::Algorithm::Rsa {
            hash: Some(russh::keys::HashAlg::Sha256),
        },
        russh::keys::Algorithm::Rsa {
            hash: Some(russh::keys::HashAlg::Sha512),
        },
        russh::keys::Algorithm::Rsa { hash: None },
    ]);
    let mut config = client::Config::default();
    config.preferred = preferred;
    config.inactivity_timeout = None;
    config
}

/// An authenticated SSH session to a webOS TV in Developer Mode.
pub struct WebOsClient {
    host: String,
    session: Arc<tokio::sync::Mutex<client::Handle<TvHandler>>>,
}

impl WebOsClient {
    /// Fetch the Developer Mode key from the TV and open the SSH session.
    /// `passphrase` is the code shown in the Developer Mode app (Key
    /// Server on); nothing needs to be installed on this computer.
    pub async fn connect(host: &str, passphrase: &str) -> Result<Self> {
        // ares-style key caching: after the first successful fetch the
        // decrypted private key lives in the working directory, so the
        // TV's Key Server never needs to be enabled again. Only when the
        // cached key is missing or rejected do we fetch a fresh one.
        if let Some(cached) = crate::store::load_cached_webos_key(host) {
            if let Ok(key) = decode_secret_key(&cached, None) {
                match Self::ssh_session(host, key).await {
                    Ok(session) => {
                        return Ok(Self {
                            host: host.to_string(),
                            session: Arc::new(tokio::sync::Mutex::new(session)),
                        });
                    }
                    Err(e) => {
                        crate::store::append_diagnostic_log(&format!(
                            "webos {host}: cached key rejected ({e}); refetching from Key Server"
                        ));
                    }
                }
            }
        }
        let key_pem = crate::http_get(host, KEY_SERVICE_PORT, "/webos_rsa")
            .await
            .map_err(|e| {
                DeviceError::msg(format!(
                    "Could not fetch the Developer Mode key from the TV ({e}). \
                     This is only needed once: open the Developer Mode app on the TV, \
                     switch Dev Mode and Key Server on, check the IP address, and connect \
                     again — afterwards the key is cached on this computer and the Key \
                     Server can stay off."
                ))
            })?;
        let key = decode_tv_key(&key_pem, passphrase).map_err(|_| {
            DeviceError::msg(
                "The passphrase did not unlock the TV key. Re-read the code in the Developer \
                 Mode app — it is case-sensitive and changes when Developer Mode is renewed.",
            )
        })?;
        // Cache the decrypted key for next time (restricted permissions,
        // never logged or returned by any API).
        if let Ok(openssh) = key.to_openssh(russh::keys::ssh_key::LineEnding::LF) {
            let _ = crate::store::save_cached_webos_key(host, &openssh);
        }
        let session = Self::ssh_session(host, key).await?;
        Ok(Self {
            host: host.to_string(),
            session: Arc::new(tokio::sync::Mutex::new(session)),
        })
    }

    /// Open the SSH session and authenticate with `key`.
    async fn ssh_session(
        host: &str,
        key: russh::keys::PrivateKey,
    ) -> Result<client::Handle<TvHandler>> {
        let config = Arc::new(legacy_friendly_config());
        let mut session = tokio::time::timeout(
            Duration::from_secs(15),
            client::connect(config, (host, SSH_PORT), TvHandler),
        )
        .await
        .map_err(|_| {
            DeviceError::msg(format!(
                "Timed out connecting to the TV at {host}:{SSH_PORT}. Check Developer Mode is \
                 on and the TV and this computer are on the same network."
            ))
        })?
        .map_err(|e| {
            DeviceError::msg(format!(
                "SSH connection to the TV failed ({e}). Check Developer Mode is on and the TV \
                 and this computer are on the same network."
            ))
        })?;
        // Legacy webOS SSH servers only offer ssh-rsa (SHA-1); newer sets
        // negotiate rsa-sha2-256/512. Ask the server which RSA hash it
        // supports instead of forcing SHA-256, which legacy TVs reject
        // even with the correct key (as impresario does).
        let hash = rsa_hash_for_auth(session.best_supported_rsa_hash().await.map_err(|e| {
            DeviceError::msg(format!(
                "Could not negotiate SSH authentication with the TV ({e})."
            ))
        })?);
        let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), hash);
        let auth = session
            .authenticate_publickey(SSH_USER, key)
            .await
            .map_err(|e| DeviceError::msg(format!("TV rejected the Developer Mode key ({e}).")))?;
        if !auth.success() {
            return Err(DeviceError::msg(
                "TV rejected the Developer Mode key. The passphrase may have rotated — reopen \
                 the Developer Mode app and try the current code.",
            ));
        }
        Ok(session)
    }

    /// Apps installed on the TV, sorted by title.
    pub async fn list_apps(&self) -> Result<Vec<InstalledApp>> {
        let value = self
            .luna(
                "com.webos.applicationManager",
                Some("dev"),
                "listApps",
                &serde_json::json!({ "subscribe": false }),
            )
            .await?;
        require_luna_success(&value, "listApps")?;
        parse_installed_apps(&value)
    }

    pub async fn is_installed(&self, app_id: &str) -> Result<bool> {
        Ok(self.installed_version(app_id).await?.is_some())
    }

    async fn installed_version(&self, app_id: &str) -> Result<Option<String>> {
        Ok(self.installed_app(app_id).await?.map(|app| app.version))
    }

    async fn installed_app(&self, app_id: &str) -> Result<Option<InstalledApp>> {
        Ok(self
            .list_apps()
            .await?
            .into_iter()
            .find(|app| app.id == app_id))
    }

    /// Upload and install an `.ipk`. The upload is skipped only when the
    /// same version is already installed *as a Developer Mode build*
    /// (see [`decide_install`]); a store build of the same app id/version
    /// is always replaced, because store apps cannot be inspected.
    /// Completion is proven through
    /// `listApps`, not just the install subscription, because some
    /// firmware acknowledges the subscription and never sends a terminal
    /// state (impresario's hard-won lesson).
    pub async fn install_ipk(
        &self,
        file_name: &str,
        bytes: &[u8],
        force_reinstall: bool,
        progress: &Progress,
    ) -> Result<()> {
        let info = inspect_package_bytes(file_name, bytes)?;
        if info.platform != Platform::WebOs {
            return Err(DeviceError::msg(format!(
                "'{file_name}' is a Tizen package; it cannot be installed on a webOS TV."
            )));
        }
        let app_id = info.app_id.clone();
        let expected_version = info.version.clone();

        let installed = self.installed_app(&app_id).await.ok().flatten();
        match decide_install(
            installed.as_ref(),
            expected_version.as_deref(),
            force_reinstall,
        ) {
            InstallDecision::Skip(reason) => {
                progress("installing", &format!("{app_id}: {reason}"));
                return Ok(());
            }
            InstallDecision::Install(reason) => {
                progress("installing", &format!("{app_id}: {reason}"));
            }
        }
        if installed.is_some() {
            // Updating a running app works, but closing it first avoids a
            // long "app closing" phase. Failure is not fatal.
            let _ = self.close(&app_id).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        let remote = format!(
            "{REMOTE_TEMP_DIR}/cdp-interceptor-{}.ipk",
            safe_component(&app_id)
        );
        let _ = self
            .exec(&format!("mkdir -p {}", shell_quote(REMOTE_TEMP_DIR)))
            .await;
        progress(
            "installing",
            &format!(
                "Uploading {file_name} ({:.1} MB) to the TV…",
                bytes.len() as f64 / 1_000_000.0
            ),
        );
        self.upload(&remote, bytes).await?;
        progress("installing", &format!("Installing {app_id} on the TV…"));
        let payload = serde_json::json!({
            "id": app_id,
            "ipkUrl": remote,
            "subscribe": true,
        })
        .to_string();
        let url = luna_url("com.webos.appInstallService", Some("dev"), "install");
        let command = format!("luna-send-pub -i -f {url} {}", shell_quote(&payload));
        let result = self.install_subscription(&command, progress).await;
        // The reference installer removes its temporary upload; a cleanup
        // failure must not turn a successful install into a failure.
        let _ = self.exec(&format!("rm -f {}", shell_quote(&remote))).await;
        result?;
        self.verify_installed(&app_id, expected_version.as_deref())
            .await?;
        progress("installing", &format!("Installed {app_id}."));
        Ok(())
    }

    /// Wait for `listApps` to report the app (at the expected version, when
    /// known). The install subscription alone is not proof of completion.
    async fn verify_installed(&self, app_id: &str, expected_version: Option<&str>) -> Result<()> {
        let deadline = tokio::time::Instant::now() + INSTALL_VERIFY_TIMEOUT;
        loop {
            if let Ok(installed) = self.installed_version(app_id).await {
                let ok = match (installed.as_deref(), expected_version) {
                    (Some(version), Some(expected)) => version == expected,
                    (Some(_), None) => true,
                    _ => false,
                };
                if ok {
                    return Ok(());
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(DeviceError::msg(match expected_version {
                    Some(expected) => format!(
                        "Install did not make '{app_id}' report version '{expected}' on the TV. \
                         Check the TV has enough free space and Developer Mode is still on."
                    ),
                    None => format!(
                        "Install did not make '{app_id}' appear in the TV's app list. \
                         Check the TV has enough free space and Developer Mode is still on."
                    ),
                }));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Stream an install subscription until a terminal state, an
    /// acknowledgement grace period expires, or the overall deadline hits.
    async fn install_subscription(&self, command: &str, progress: &Progress) -> Result<()> {
        let mut channel = self
            .session
            .lock()
            .await
            .channel_open_session()
            .await
            .map_err(|e| DeviceError::msg(format!("Could not open install channel: {e}")))?;
        channel
            .exec(true, command.as_bytes())
            .await
            .map_err(|e| DeviceError::msg(format!("Could not start install on the TV: {e}")))?;
        let deadline = tokio::time::Instant::now() + INSTALL_TIMEOUT;
        let mut pending = String::new();
        let mut terminal: Option<InstallTerminal> = None;
        let mut ack_deadline: Option<tokio::time::Instant> = None;
        'install: loop {
            let wait_until = ack_deadline.map_or(deadline, |grace| grace.min(deadline));
            let message = match tokio::time::timeout_at(wait_until, channel.wait()).await {
                Ok(message) => message,
                // Acknowledged but no terminal state: let listApps decide.
                Err(_) if ack_deadline.is_some() => break,
                Err(_) => {
                    let _ = channel.close().await;
                    return Err(DeviceError::msg(
                        "Installing on the TV did not finish in time. Check the TV screen and \
                         try again.",
                    ));
                }
            };
            let Some(message) = message else { break };
            match message {
                russh::ChannelMsg::Data { data } => {
                    pending.push_str(&String::from_utf8_lossy(&data));
                    // luna-send-pub pretty-prints each reply object, so a
                    // newline is not a reply boundary.
                    while let Some(reply) = take_json_object(&mut pending) {
                        if let Some(state) = install_state(&reply) {
                            progress("installing", &format!("TV install state: {state}"));
                        }
                        if let Some(found) = parse_install_line(&reply) {
                            terminal = Some(found);
                            break 'install;
                        }
                        if install_accepted_without_terminal(&reply) && ack_deadline.is_none() {
                            ack_deadline = Some(tokio::time::Instant::now() + INSTALL_ACK_GRACE);
                        }
                    }
                }
                russh::ChannelMsg::ExitStatus { exit_status } if exit_status != 0 => break,
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
        if terminal.is_none() {
            while let Some(reply) = take_json_object(&mut pending) {
                if let Some(found) = parse_install_line(&reply) {
                    terminal = Some(found);
                    break;
                }
            }
        }
        // Closing the channel asks the remote luna client to stop cleanly.
        let _ = channel.close().await;
        if let Some(InstallTerminal::Failed(message)) = terminal {
            return Err(DeviceError::msg(format!(
                "The TV refused the install: {message}"
            )));
        }
        Ok(())
    }

    /// Close any running instance, launch the app, wait for its inspector,
    /// forward it to a local port, and discover the debuggable target.
    ///
    /// Inspector discovery is deliberately redundant (real LG 2022 bench:
    /// the app launched but a single `/json/list` read timed out): each
    /// round probes the forwarded `/json/list`, the forwarded root
    /// listing, a direct WebSocket handshake at the forwarded root, and
    /// the same three directly against the TV IP (ares-inspect forwards,
    /// but 9998 is often network-open too). Short per-probe timeouts, a
    /// readiness poll for the inspector port, one close+relaunch retry,
    /// and a diagnostic summary of every probe on failure.
    pub async fn launch_inspect(
        &self,
        app_id: &str,
        progress: &Progress,
    ) -> Result<ConnectedDevice> {
        let (local_port, forward_task) = self.forward_inspector().await?;
        let mut diagnostics: BTreeMap<String, String> = BTreeMap::new();
        for attempt in 1..=2 {
            progress(
                "launching",
                &if attempt == 1 {
                    format!("Launching {app_id} on the TV…")
                } else {
                    format!("Inspector stayed silent; relaunching {app_id} once more…")
                },
            );
            // A fresh launch guarantees the inspector belongs to this
            // instance; "not running" is fine.
            let _ = self.close(app_id).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            if let Err(first) = self.launch(app_id).await {
                let _ = self.close(app_id).await;
                tokio::time::sleep(Duration::from_millis(300)).await;
                if let Err(e) = self.launch(app_id).await {
                    let _ = first;
                    forward_task.abort();
                    return Err(DeviceError::msg(format!(
                        "Could not launch '{app_id}' on the TV: {e}"
                    )));
                }
            }
            progress("connecting", "Waiting for the app inspector on the TV…");
            let ready = self.wait_for_inspector_port(Duration::from_secs(5)).await;
            diagnostics.insert(
                "inspector port 9998 (via SSH)".to_string(),
                if ready {
                    "listening".to_string()
                } else {
                    "not listening within 5s".to_string()
                },
            );
            let deadline = tokio::time::Instant::now() + INSPECTOR_TIMEOUT;
            loop {
                if let Some((ws_url, targets)) = self
                    .probe_inspector(local_port, app_id, &mut diagnostics)
                    .await
                {
                    crate::store::append_diagnostic_log(&format!(
                        "webos {} app {app_id}: inspector connected via {ws_url}; probes: {}",
                        self.host,
                        format_diagnostics(&diagnostics)
                    ));
                    progress("live", &format!("Connected to {app_id} on the TV."));
                    return Ok(ConnectedDevice::new(
                        ws_url,
                        format!("LG webOS TV at {}", self.host),
                        targets,
                        (self.session.clone(), forward_task),
                    ));
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        forward_task.abort();
        crate::store::append_diagnostic_log(&format!(
            "webos {} app {app_id}: inspector FAILED after 2 launches; probes: {}",
            self.host,
            format_diagnostics(&diagnostics)
        ));
        Err(DeviceError::msg(format!(
            "Launched '{app_id}' twice, but its inspector did not answer. Probes tried: {}. \
             If every probe was refused/timed out, the running build is probably not a \
             Developer Mode build (store apps cannot be inspected) — tick \
             \u{201c}Always reinstall the package\u{201d} and connect again so the provided \
             .ipk replaces it.",
            format_diagnostics(&diagnostics)
        )))
    }

    /// Poll until the TV inspector port accepts a direct-tcpip channel
    /// (impresario's `wait_for_remote_port` readiness check).
    async fn wait_for_inspector_port(&self, budget: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            let opened = {
                let session = self.session.lock().await;
                tokio::time::timeout(
                    PROBE_TIMEOUT,
                    session.channel_open_direct_tcpip(
                        "127.0.0.1",
                        u32::from(INSPECTOR_PORT),
                        "127.0.0.1",
                        0,
                    ),
                )
                .await
            };
            if matches!(opened, Ok(Ok(_))) {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }

    /// One round of inspector probes. Records the latest result of each
    /// probe in `diagnostics`; returns the chosen target on success.
    async fn probe_inspector(
        &self,
        local_port: u16,
        app_id: &str,
        diagnostics: &mut BTreeMap<String, String>,
    ) -> Option<(String, Vec<Target>)> {
        // Direct to the TV first: verified on a real LG 2022 that
        // http://<tv>:9998/ and /json/list answer directly while the SSH
        // direct-tcpip forward times out. Forward is the fallback.
        let endpoints = [
            ("direct TV", self.host.clone(), INSPECTOR_PORT),
            ("forwarded", "127.0.0.1".to_string(), local_port),
        ];
        for (label, host, port) in &endpoints {
            // 1. /json/list
            let key = format!("{label} /json/list");
            match http_probe(host, *port, "/json/list", PROBE_TIMEOUT).await {
                Ok(probe) if probe.status == 200 => match parse_targets(&probe.body, host, *port) {
                    Ok(targets) if !targets.is_empty() => {
                        diagnostics.insert(key, format!("{} target(s)", targets.len()));
                        let target =
                            pick_target_for_app(&targets, app_id).expect("non-empty targets");
                        return Some((target.ws_url.clone(), targets));
                    }
                    Ok(_) => {
                        diagnostics.insert(key, "HTTP 200, no targets yet".to_string());
                    }
                    Err(_) => {
                        diagnostics.insert(key, "HTTP 200, body was not a target list".to_string());
                    }
                },
                Ok(probe) => {
                    diagnostics.insert(key, format!("HTTP {}", probe.status));
                }
                Err(e) => {
                    diagnostics.insert(key, e);
                }
            }
            // 2. Root listing (older inspectors serve HTML here).
            let key = format!("{label} / (root listing)");
            match http_probe(host, *port, "/", PROBE_TIMEOUT).await {
                Ok(probe) if probe.status == 200 => {
                    let targets = parse_root_listing(&probe.body, host, *port);
                    if targets.is_empty() {
                        diagnostics.insert(key, "HTTP 200, no devtools links found".to_string());
                    } else {
                        diagnostics.insert(key, format!("{} target(s)", targets.len()));
                        let target =
                            pick_target_for_app(&targets, app_id).expect("non-empty targets");
                        return Some((target.ws_url.clone(), targets));
                    }
                }
                Ok(probe) => {
                    diagnostics.insert(key, format!("HTTP {}", probe.status));
                }
                Err(e) => {
                    diagnostics.insert(key, e);
                }
            }
            // 3. Direct WebSocket at the root (oldest inspectors).
            let key = format!("{label} ws:// root handshake");
            match ws_handshake_probe(host, *port, "/", PROBE_TIMEOUT).await {
                Ok(()) => {
                    diagnostics.insert(key, "101 Switching Protocols".to_string());
                    let ws_url = format!("ws://{host}:{port}/");
                    let target = Target {
                        id: app_id.to_string(),
                        title: app_id.to_string(),
                        url: String::new(),
                        ws_url: ws_url.clone(),
                        target_type: "page".to_string(),
                    };
                    return Some((ws_url, vec![target]));
                }
                Err(e) => {
                    diagnostics.insert(key, e);
                }
            }
        }
        None
    }

    async fn launch(&self, app_id: &str) -> Result<()> {
        let value = self
            .luna(
                "com.webos.applicationManager",
                None,
                "launch",
                &serde_json::json!({ "id": app_id }),
            )
            .await?;
        require_luna_success(&value, "launch")
    }

    /// Close an app; "not running" is not a failure.
    async fn close(&self, app_id: &str) -> Result<()> {
        let value = self
            .luna(
                "com.webos.applicationManager",
                Some("dev"),
                "closeByAppId",
                &serde_json::json!({ "id": app_id }),
            )
            .await?;
        match value.get("returnValue").and_then(|v| v.as_bool()) {
            Some(true) => Ok(()),
            Some(false) => {
                let text = luna_error_text(&value);
                if text.to_ascii_lowercase().contains("not running") {
                    Ok(())
                } else {
                    Err(DeviceError::msg(text))
                }
            }
            None => Err(DeviceError::msg("closeByAppId response has no returnValue")),
        }
    }

    /// Forward the TV inspector port (9998) to a fresh loopback listener.
    /// Each accepted connection opens a `direct-tcpip` channel.
    async fn forward_inspector(&self) -> Result<(u16, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let local_port = listener.local_addr()?.port();
        let session = self.session.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut local, _)) = listener.accept().await else {
                    break;
                };
                let session = session.clone();
                tokio::spawn(async move {
                    let channel = {
                        let session = session.lock().await;
                        session
                            .channel_open_direct_tcpip(
                                "127.0.0.1",
                                u32::from(INSPECTOR_PORT),
                                "127.0.0.1",
                                0,
                            )
                            .await
                    };
                    if let Ok(channel) = channel {
                        let mut remote = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                    }
                });
            }
        });
        Ok((local_port, task))
    }

    /// Upload one file through the SFTP subsystem, falling back to an
    /// acknowledged `cat` over an exec channel when the TV's SFTP server
    /// refuses writes (impresario's approach).
    async fn upload(&self, remote_path: &str, bytes: &[u8]) -> Result<()> {
        match self.upload_sftp(remote_path, bytes).await {
            Ok(()) => Ok(()),
            Err(sftp_error) => self
                .upload_cat(remote_path, bytes)
                .await
                .map_err(|cat_error| {
                    DeviceError::msg(format!(
                    "Uploading to the TV failed (SFTP: {sftp_error}; cat fallback: {cat_error})."
                ))
                }),
        }
    }

    async fn upload_sftp(&self, remote_path: &str, bytes: &[u8]) -> Result<()> {
        let channel = self
            .session
            .lock()
            .await
            .channel_open_session()
            .await
            .map_err(|e| DeviceError::msg(format!("open SFTP channel: {e}")))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| DeviceError::msg(format!("request sftp: {e}")))?;
        let future = async {
            let sftp = russh_sftp::client::SftpSession::new(channel.into_stream())
                .await
                .map_err(|e| DeviceError::msg(format!("start SFTP: {e}")))?;
            sftp.write(remote_path, bytes)
                .await
                .map_err(|e| DeviceError::msg(format!("upload {remote_path}: {e}")))?;
            let _ = sftp.close().await;
            Ok::<(), DeviceError>(())
        };
        tokio::time::timeout(UPLOAD_TIMEOUT, future)
            .await
            .map_err(|_| DeviceError::msg("SFTP upload to the TV timed out"))?
    }

    async fn upload_cat(&self, remote_path: &str, bytes: &[u8]) -> Result<()> {
        let command = format!("cat > {}", shell_quote(remote_path));
        let future = async {
            let mut channel = self
                .session
                .lock()
                .await
                .channel_open_session()
                .await
                .map_err(|e| DeviceError::msg(format!("open cat channel: {e}")))?;
            channel
                .exec(true, command.as_bytes())
                .await
                .map_err(|e| DeviceError::msg(format!("exec cat: {e}")))?;
            for chunk in bytes.chunks(64 * 1024) {
                channel
                    .data_bytes(chunk.to_vec())
                    .await
                    .map_err(|e| DeviceError::msg(format!("write cat stdin: {e}")))?;
            }
            channel
                .eof()
                .await
                .map_err(|e| DeviceError::msg(format!("close cat stdin: {e}")))?;
            let mut stderr = Vec::new();
            let mut exit_status = None;
            while let Some(message) = channel.wait().await {
                match message {
                    russh::ChannelMsg::ExtendedData { data, ext: 1 } => {
                        stderr.extend_from_slice(&data);
                    }
                    russh::ChannelMsg::ExitStatus { exit_status: code } => {
                        exit_status = Some(code);
                    }
                    russh::ChannelMsg::Close => break,
                    _ => {}
                }
            }
            if exit_status == Some(0) {
                Ok(())
            } else {
                Err(DeviceError::msg(format!(
                    "cat upload exited {exit_status:?}: {}",
                    String::from_utf8_lossy(&stderr).trim()
                )))
            }
        };
        tokio::time::timeout(UPLOAD_TIMEOUT, future)
            .await
            .map_err(|_| DeviceError::msg("cat upload to the TV timed out"))?
    }

    /// Run one command and collect stdout/stderr/exit status.
    async fn exec(&self, command: &str) -> Result<ExecOutput> {
        let future = async {
            let mut channel = self
                .session
                .lock()
                .await
                .channel_open_session()
                .await
                .map_err(|e| DeviceError::msg(format!("Could not open SSH channel: {e}")))?;
            channel
                .exec(true, command.as_bytes())
                .await
                .map_err(|e| DeviceError::msg(format!("Could not run command on the TV: {e}")))?;
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut exit_status = None;
            while let Some(message) = channel.wait().await {
                match message {
                    russh::ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                    russh::ChannelMsg::ExtendedData { data, ext: 1 } => {
                        stderr.extend_from_slice(&data);
                    }
                    russh::ChannelMsg::ExitStatus { exit_status: code } => {
                        exit_status = Some(code);
                    }
                    russh::ChannelMsg::Close => break,
                    _ => {}
                }
            }
            Ok::<ExecOutput, DeviceError>(ExecOutput {
                stdout,
                stderr,
                exit_status,
            })
        };
        tokio::time::timeout(EXEC_TIMEOUT, future)
            .await
            .map_err(|_| DeviceError::msg("A command on the TV did not finish in time."))?
    }

    /// Call one luna method and return the parsed JSON response.
    async fn luna(
        &self,
        service: &str,
        folder: Option<&str>,
        method: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let url = luna_url(service, folder, method);
        let command = format!(
            "luna-send-pub -n 1 -f {url} {}",
            shell_quote(&payload.to_string())
        );
        let output = self.exec(&command).await?;
        parse_luna_response(&output, &url)
    }
}

struct ExecOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
}

impl ExecOutput {
    fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// Connect to the inspector of an app that is already running on the TV
/// (the original v0.3 behaviour: no install, no launch).
pub async fn connect_webos(host: &str, passphrase: &str) -> Result<ConnectedDevice> {
    let client = WebOsClient::connect(host, passphrase).await?;
    let (local_port, forward_task) = client.forward_inspector().await?;
    let mut diagnostics: BTreeMap<String, String> = BTreeMap::new();
    let deadline = tokio::time::Instant::now() + INSPECTOR_TIMEOUT;
    loop {
        if let Some((ws_url, targets)) = client
            .probe_inspector(local_port, "", &mut diagnostics)
            .await
        {
            return Ok(ConnectedDevice::new(
                ws_url,
                format!("LG webOS TV at {host}"),
                targets,
                (client.session.clone(), forward_task),
            ));
        }
        if tokio::time::Instant::now() >= deadline {
            forward_task.abort();
            return Err(DeviceError::msg(format!(
                "Connected to the TV, but no debuggable app answered. Probes tried: {}. \
                 Open your Developer Mode app on the TV first — store apps cannot be inspected.",
                format_diagnostics(&diagnostics)
            )));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Inspect a package, install it if the TV does not already have that
/// version, launch it, and connect to its inspector.
///
/// Progress stages: "checking", "installing", "launching", "connecting",
/// "live".
pub async fn connect_package(
    host: &str,
    passphrase: &str,
    file_name: &str,
    bytes: &[u8],
    force_reinstall: bool,
    progress: &Progress,
) -> Result<ConnectedDevice> {
    progress("checking", &format!("Inspecting {file_name}…"));
    let info = inspect_package_bytes(file_name, bytes)?;
    if info.platform != Platform::WebOs {
        return Err(DeviceError::msg(format!(
            "'{file_name}' is a Tizen package; choose a webOS TV or a .ipk file."
        )));
    }
    progress(
        "checking",
        &format!(
            "Connecting to the TV at {host} to check for {}…",
            info.app_id
        ),
    );
    let client = WebOsClient::connect(host, passphrase).await?;
    let installed = client.installed_app(&info.app_id).await.ok().flatten();
    match decide_install(installed.as_ref(), info.version.as_deref(), force_reinstall) {
        InstallDecision::Skip(reason) => {
            progress("checking", &format!("{}: {reason}", info.app_id));
        }
        InstallDecision::Install(reason) => {
            progress("checking", &format!("{}: {reason}", info.app_id));
            client
                .install_ipk(file_name, bytes, force_reinstall, progress)
                .await?;
        }
    }
    client.launch_inspect(&info.app_id, progress).await
}

/// List the apps installed on a TV.
pub async fn list_installed_apps(host: &str, passphrase: &str) -> Result<Vec<InstalledApp>> {
    WebOsClient::connect(host, passphrase)
        .await?
        .list_apps()
        .await
}

/// Launch an already-installed app and connect to its inspector.
pub async fn connect_installed_app(
    host: &str,
    passphrase: &str,
    app_id: &str,
    progress: &Progress,
) -> Result<ConnectedDevice> {
    progress(
        "checking",
        &format!("Connecting to the TV at {host} to check for {app_id}…"),
    );
    let client = WebOsClient::connect(host, passphrase).await?;
    if !client.is_installed(app_id).await? {
        return Err(DeviceError::msg(format!(
            "'{app_id}' is not installed on this TV. Install its .ipk first."
        )));
    }
    client.launch_inspect(app_id, progress).await
}

/// Whether a provided package must be (re)installed, with the reason to
/// show the user.
#[derive(Debug, PartialEq, Eq)]
enum InstallDecision {
    Skip(String),
    Install(String),
}

/// Decide install vs skip for a user-provided package. Skipping is only
/// safe when listApps proves the *same version* is installed *as a
/// Developer Mode build* (under `/media/developer/`): a store build of
/// the same app id — even the same version — has no inspector, which is
/// exactly how the LG 2022 bench failed. Unknown install path counts as
/// not proven, so we install.
fn decide_install(
    installed: Option<&InstalledApp>,
    expected_version: Option<&str>,
    force_reinstall: bool,
) -> InstallDecision {
    if force_reinstall {
        return InstallDecision::Install("reinstalling the provided package (forced).".to_string());
    }
    let Some(installed) = installed else {
        return InstallDecision::Install("not installed yet; installing the package.".to_string());
    };
    let developer_build = installed.path.starts_with("/media/developer/");
    match expected_version {
        Some(expected) if installed.version == expected && developer_build => {
            InstallDecision::Skip(format!(
                "version {expected} already installed as a Developer Mode build; skipping upload."
            ))
        }
        Some(expected) if installed.version == expected => InstallDecision::Install(format!(
            "version {expected} is installed, but not as a Developer Mode build{}; \
             installing the provided package so it can be inspected.",
            if installed.path.is_empty() {
                String::new()
            } else {
                format!(" (at {})", installed.path)
            }
        )),
        Some(expected) => InstallDecision::Install(format!(
            "installed version {} differs from package version {expected}; installing.",
            if installed.version.is_empty() {
                "unknown"
            } else {
                &installed.version
            }
        )),
        None => InstallDecision::Install(
            "package version unknown; installing to be sure the TV runs this build.".to_string(),
        ),
    }
}

/// One-line probe summary for error messages: `label: result; label: …`.
fn format_diagnostics(diagnostics: &BTreeMap<String, String>) -> String {
    if diagnostics.is_empty() {
        return "none".to_string();
    }
    diagnostics
        .iter()
        .map(|(label, result)| format!("{label}: {result}"))
        .collect::<Vec<_>>()
        .join("; ")
}

// ---------------------------------------------------------------------------
// luna parsing helpers (adapted from impresario)
// ---------------------------------------------------------------------------

/// Parse a `listApps` response into installed apps, sorted by title.
/// Entries without an id are skipped rather than failing the whole list.
fn parse_installed_apps(value: &serde_json::Value) -> Result<Vec<InstalledApp>> {
    let apps = value
        .get("apps")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DeviceError::msg("listApps response has no apps array"))?;
    let mut installed: Vec<InstalledApp> = apps
        .iter()
        .filter_map(|app| {
            let id = app.get("id").and_then(|v| v.as_str())?.to_string();
            let title = app
                .get("title")
                .and_then(|v| v.as_str())
                .or_else(|| app.get("name").and_then(|v| v.as_str()))
                .filter(|t| !t.is_empty())
                .unwrap_or(&id)
                .to_string();
            let version = app
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let path = app
                .get("folderPath")
                .and_then(|v| v.as_str())
                .or_else(|| app.get("appPath").and_then(|v| v.as_str()))
                .or_else(|| app.get("installPath").and_then(|v| v.as_str()))
                .or_else(|| app.get("path").and_then(|v| v.as_str()))
                .unwrap_or_default()
                .to_string();
            Some(InstalledApp {
                id,
                title,
                version,
                path,
            })
        })
        .collect();
    installed.sort_by(|a, b| {
        a.title
            .to_ascii_lowercase()
            .cmp(&b.title.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(installed)
}

fn luna_url(service: &str, folder: Option<&str>, method: &str) -> String {
    match folder {
        Some(folder) if !folder.is_empty() => format!("luna://{service}/{folder}/{method}"),
        _ => format!("luna://{service}/{method}"),
    }
}

/// POSIX single-quote escaping. The returned value includes the quotes.
fn shell_quote(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 2);
    output.push('\'');
    for (index, part) in value.split('\'').enumerate() {
        if index > 0 {
            output.push_str("'\\''");
        }
        output.push_str(part);
    }
    output.push('\'');
    output
}

fn safe_component(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

fn parse_luna_response(output: &ExecOutput, url: &str) -> Result<serde_json::Value> {
    let text = output.stdout_lossy();
    if let Ok(value) = serde_json::from_str(text.trim()) {
        return Ok(value);
    }
    for line in text.lines().rev() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        if let Ok(value) = serde_json::from_str(line) {
            return Ok(value);
        }
    }
    // Pretty-printed object embedded in other output.
    let mut pending = text.clone();
    while let Some(object) = take_json_object(&mut pending) {
        if let Ok(value) = serde_json::from_str(&object) {
            return Ok(value);
        }
    }
    Err(DeviceError::msg(format!(
        "{url} exited {:?}: {}{}",
        output.exit_status,
        text.trim(),
        if output.stderr_lossy().trim().is_empty() {
            String::new()
        } else {
            format!(" ({})", output.stderr_lossy().trim())
        }
    )))
}

fn luna_error_text(value: &serde_json::Value) -> String {
    value
        .get("errorText")
        .and_then(|v| v.as_str())
        .or_else(|| value.get("error").and_then(|v| v.as_str()))
        .unwrap_or("luna returned returnValue:false")
        .to_string()
}

/// Luna methods used here always answer with an explicit boolean; a missing
/// `returnValue` is a malformed reply, not an implicit success.
fn require_luna_success(value: &serde_json::Value, operation: &str) -> Result<()> {
    match value.get("returnValue").and_then(|v| v.as_bool()) {
        Some(true) => Ok(()),
        Some(false) => Err(DeviceError::msg(format!(
            "{operation} failed on the TV: {}",
            luna_error_text(value)
        ))),
        None => Err(DeviceError::msg(format!(
            "{operation} response has no returnValue"
        ))),
    }
}

enum InstallTerminal {
    Installed,
    Failed(String),
}

/// Take the first complete JSON object from `buffer`, leaving any partial
/// tail for the next read. `luna-send-pub` formats each reply over multiple
/// lines, so line-delimited parsing misses progress and terminal objects.
fn take_json_object(buffer: &mut String) -> Option<String> {
    let start = buffer.find('{')?;
    if start > 0 {
        buffer.drain(..start);
    }
    let mut depth = 0_u32;
    let mut in_string = false;
    let mut escaped = false;
    for (index, character) in buffer.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            continue;
        }
        match character {
            '"' => in_string = true,
            '{' => depth = depth.saturating_add(1),
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let end = index + character.len_utf8();
                    let object = buffer[..end].to_string();
                    buffer.drain(..end);
                    return Some(object);
                }
            }
            _ => {}
        }
    }
    None
}

fn install_state(reply: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(reply).ok()?;
    value
        .pointer("/details/state")
        .or_else(|| value.get("state"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// Interpret one install-service reply object. Progress states return
/// `None`.
fn parse_install_line(line: &str) -> Option<InstallTerminal> {
    let line = line.trim();
    if !line.starts_with('{') {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    if value.get("returnValue").and_then(|v| v.as_bool()) == Some(false) {
        return Some(InstallTerminal::Failed(luna_error_text(&value)));
    }
    let state = install_state(line)?.to_ascii_lowercase();
    if state.contains("fail") || state.contains("error") || state.contains("cancel") {
        return Some(InstallTerminal::Failed(
            value
                .get("errorText")
                .and_then(|v| v.as_str())
                .map_or_else(|| format!("install state: {state}"), str::to_string),
        ));
    }
    if matches!(
        state.as_str(),
        "installed" | "complete" | "completed" | "succeeded" | "success"
    ) {
        return Some(InstallTerminal::Installed);
    }
    None
}

/// True for the subscription acknowledgement on firmware that never follows
/// it with a terminal state. Not success by itself — `listApps` must prove
/// the installed version.
fn install_accepted_without_terminal(line: &str) -> bool {
    let line = line.trim();
    if !line.starts_with('{') {
        return false;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
        return false;
    };
    value.get("returnValue").and_then(|v| v.as_bool()) == Some(true)
        && value.get("subscribed").and_then(|v| v.as_bool()) == Some(true)
        && value
            .pointer("/details/state")
            .or_else(|| value.get("state"))
            .is_none()
}

/// Map russh's negotiated RSA hash to the hash to sign auth with.
///
/// `best_supported_rsa_hash` returns `Some(Some(hash))` when the server
/// supports rsa-sha2-256/512, `Some(None)` when it only offers legacy
/// ssh-rsa (SHA-1), and `None` when it advertised no RSA support at
/// all — in which case ssh-rsa is still the only thing worth trying
/// with a Developer Mode RSA key.
fn rsa_hash_for_auth(
    negotiated: Option<Option<russh::keys::HashAlg>>,
) -> Option<russh::keys::HashAlg> {
    negotiated.flatten()
}

/// Decode the TV's Developer Mode private key.
///
/// Newer TVs serve an OpenSSH-format key that russh decodes directly.
/// Older webOS (for example the 2022 / webOS 4.6 sets) serves a legacy
/// OpenSSL PEM key (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: AES-*-CBC,...`)
/// that russh cannot read, so we fall back to decrypting it ourselves,
/// as impresario does.
fn decode_tv_key(
    key_pem: &str,
    passphrase: &str,
) -> std::result::Result<russh::keys::PrivateKey, ()> {
    if let Ok(key) = decode_secret_key(key_pem, Some(passphrase)) {
        return Ok(key);
    }
    // Some TVs include PEM headers russh chokes on; retry header-stripped.
    let stripped: String = key_pem
        .lines()
        .filter(|line| !line.contains(':') || line.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("\n");
    if stripped != key_pem {
        if let Ok(key) = decode_secret_key(&stripped, Some(passphrase)) {
            return Ok(key);
        }
    }
    decrypt_legacy_pem(key_pem, passphrase)
}

/// Decrypt a legacy OpenSSL PEM private key (AES-128/192/256-CBC with
/// EVP BytesToKey MD5 key derivation, IV doubling as salt) and parse the
/// resulting PKCS#1 DER into an russh private key.
fn decrypt_legacy_pem(
    key_pem: &str,
    passphrase: &str,
) -> std::result::Result<russh::keys::PrivateKey, ()> {
    use base64::Engine;
    use cbc::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
    use md5::{Digest, Md5};

    let mut cipher_name = None;
    let mut iv_hex = None;
    let mut body = String::new();
    for line in key_pem.lines().map(str::trim) {
        if let Some(dek) = line.strip_prefix("DEK-Info:") {
            let mut parts = dek.trim().splitn(2, ',');
            cipher_name = parts.next().map(str::to_string);
            iv_hex = parts.next().map(str::to_string);
        } else if !line.is_empty() && !line.starts_with("-----") && !line.contains(':') {
            body.push_str(line);
        }
    }
    let key_len = match cipher_name.as_deref() {
        Some("AES-128-CBC") => 16,
        Some("AES-192-CBC") => 24,
        Some("AES-256-CBC") => 32,
        _ => return Err(()),
    };
    let iv = hex_decode(iv_hex.as_deref().ok_or(())?)?;
    if iv.len() != 16 {
        return Err(());
    }
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| ())?;

    // EVP BytesToKey with MD5, one iteration, salt = first 8 IV bytes.
    let salt = &iv[..8];
    let mut derived = Vec::with_capacity(key_len);
    let mut block: Vec<u8> = Vec::new();
    while derived.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&block);
        hasher.update(passphrase.as_bytes());
        hasher.update(salt);
        block = hasher.finalize().to_vec();
        derived.extend_from_slice(&block);
    }
    derived.truncate(key_len);

    let mut buf = ciphertext;
    let der: &[u8] = match key_len {
        16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(&derived, &iv)
            .map_err(|_| ())?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map_err(|_| ())?,
        24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(&derived, &iv)
            .map_err(|_| ())?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map_err(|_| ())?,
        _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(&derived, &iv)
            .map_err(|_| ())?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map_err(|_| ())?,
    };

    use rsa::pkcs1::DecodeRsaPrivateKey;
    let rsa_key = rsa::PrivateKey::from_pkcs1_der(der).map_err(|_| ())?;
    let keypair = russh::keys::ssh_key::private::RsaKeypair::try_from(rsa_key).map_err(|_| ())?;
    Ok(russh::keys::PrivateKey::from(keypair))
}

fn hex_decode(s: &str) -> std::result::Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 {
        return Err(());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated with:
    //   openssl genrsa -aes256 -passout pass:TestPass123 -traditional 2048
    // This is the legacy PEM format older webOS TVs serve.
    const LEGACY_PEM: &str = "-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-256-CBC,CB4BA99FC9632543828D427A2CE0376B

8R8JALhfaeyv1uivkpvdej3ZKvS//b/3rigfA2EWZVorwiZfQWHp9l4++W6lIsLr
llv0rb/dwRrTRzs/F0RvYtOjxt4zenH3avFAItlfhqE4qiP3xJiTxOW4T6DTiLE8
Cy4MaO97Ni224AtItCsbJkUHXe1Xge5OO1vLo0rokwPmizuPoQXJXd3+Viy6qLtX
QHaRZlzgzSvrEKkxY3DKtvIlxmnBw6buXt6+A0rncgFNhg1knqPGRRtt/pOa8DyP
0GD4P087oPrb/S7D8cEPYFG+ww25DXk6CwuktyKcJGJYzHnowYb1GEVFCQ7K7Z8P
TQl+3iufgUc87fdttNiw5Fg3z/rNcEGUhJeiOtm1BdPyoQeZ7/AMVPJpAq7tYLM6
Zp1bOeMn85fpTuKANKS4REYxz6zLPWvcNiuqpTBZG96Y0gaiCv4uteC1MUwb5Pgu
0yh51fBeOyYabbVrdLxWZTuafR7eBiq7lYhXw5wCDoVPJU9b/3wCET6Gnkb+Tba/
sYl92BXgfHNgio1U+CEUXKEDXR/9zsQlgdyG+eHEkgGu/aTRqAn3noluFZlo3dA8
daoEf2In0Lb57W1VKTXQX9wmUoDHqe6DdlmRJzO3XJrYGwXurJrV8YNE3c/v6WLl
YBMMYe1WYYjXNxsftQNT9i6yu/vox/2N1beSttDfZfqMriRNnrITkTFmgw6EQWiU
vgBmejQUqEjuqjpqtTlfyFmoubgpUF6hFGDPC32QvA0OUks0uLrqchZL2K8E3CPQ
SO+JTOGYIsnYTNw9krOtT6iLZ3VJoOloA2DtmhpaH9y8tXjg4gooKBnhfyC5rGLp
nU5so10uTWiKcVAA8YUaZFpM7kCxgUSVUH56DcyBU36ALQ5o1G6ianNDD7rvhJQZ
q0rTb1l4tuB2FchbbGH5TpT2e0k/YG6WbHiRfI0Em/ppazt53W8NEVmuNSG11f6f
6kn8/ODHz4ag3gKhjPEeweZLwa4sYnIy5hIpLFFGsgnrnXYRfBvxEy0JmO7iboee
jrx+eHaNJnZ8+L1becgELsUHUGqk7lfJrF1WQE0L20juBCB+o1aEvG/HyUfjZrnY
4ME5mUtd9qIbcAzKs36nxLvA6k+wnEUhwZZRHH/meIlOwUvf1Iv5ZXorGK9cbex4
2bUKL/SY6nmQwZmjBhxWzWChxJ8GTi57JHXr5+MpB0eZnXBkowK10htSZasKMSlN
N2wUleL2r+DGGK3qjheUhMNHQRpn/ZcPc8zt76TWilwZ5AnSweZPrd7RLGQWhw5P
rtcKc+QetPHcrqIilty7D8MPHu1egbPZXVQVx+dq3quctyJPxleA7VqRNV9BT5e9
R4K5sGyDRuurJVlHYEj7Tc2yUVXN2WVtLsF0wHnslMQTGkJRHMaUBuvyi1Z50ccs
e56zIxZDSDQdk08UdWTr1kvijsvuqx2pSPZZs2qgqIAj3od3wxYLOf7lG714dmhT
oz+h+Px2ul8U8Lo/vCwlgegm0gnsHKivUFm2spEgPqs2y9YbO1cC+GPS69CFazKU
xwKx5Gn0ubM4JJwAer5ID7eutEanUX3amW5xOrLZApvGLfu5pDwBXHmBaFyLnSLz
-----END RSA PRIVATE KEY-----
";

    // Generated with: ssh-keygen -t rsa -b 2048 -N TestPass123
    const MODERN_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABCC9a/G/G
R8SPgSj3zrUoV4AAAAGAAAAAEAAAEXAAAAB3NzaC1yc2EAAAADAQABAAABAQCySRCkxQTC
i1UhkideYYMRqzIPSMDLzQbXu9wxZ7RrELJ18tIEwTL9rJ9lNEtEGpLhICRjBBibfSDnCA
j19Wqfu3smeDVNJXxWA83XTrTVfFaemiJLN8K1u5M21JvfKJEEAMUebbnaTb8dEJlVbs6h
0m+4PdIgwJ2C5xvZ13nlWosTx9OgOhMovB7FyuOD8Ur0mB6nv2N35xr0gGnofXMcsRkY5h
qn8G/5STvE4cSoE2YgKGhEFMjbvlr4b1r1Z/4UQaO9TcFRs1tEcuWmZg33BeSC1JDlMxVu
5g8pRXlsjo+TcqP6pZbMRYhfQErg9yt3uUdjaIaayBsgYkNWbibBAAAD0CMFo/f3pHNB1s
MYz7xl/MVE4xJdxY1CUty8pCFhKWXeH6W+eSDMgvzjwHJvwYZGCh7GsXX4n/T1+Iv+fP3l
lhzXJFHqw2baiJ3rNxCLRgDRPQPzT1LIoYNF7vgSbcy44fJclxV+fPVx9sB9zu9nuRo/M9
+GhBhRzNrjIMCvuVabvCH3m8vbYGYumrcj1Qa605LlYCvaoNM9UUFrh66/xukaBfkvU1ue
TXTO3T/PBgVmGG/7jdIuSu1J3mZY4poEREdh+a0Ap8Kv4vTw0RICfwF6qUUWxLm2jbYYGR
0w7BkgzC98odaxLL2lWgnQVT7CwOlYgsDZDKfjWAQovaCAeE/V8UhhSyz3YdRjQGhN6TD3
GyFSKxtRm/GtfYvhDKss5jpoSL3lmWNxZXLWsPVeHOphMZOagkx30F3W5oGDNlqDbwCNNr
uPklEOQCK8jL3Ao8C9B3CJEKkJoFUivHjNk7HvWOrooQuMrm+kbvxwKUEQXJINls6QVycX
Zj7jowGs4CtzrLQ9GL5FQ/zyVqxW6R8cnUEcYc+E576DAAwvHJmfsrpjpFPhJKU7eFc709
Y18DXbm6+v3YXIQYL76WIuimcyTm7RCvJ1oVPiMCSn2y6aeDn4ftyYxpyvRb0+OqsupdQe
GllW84TuWfJMbuLfbZBMbqbdiOXfbXXKqzJ5qtmH+UaZJ7UJggc9TTE9PcYOcEwlbKTRrf
fYz3cvcCXwyWvjxCZqo3Z5wehImWNaoNnjUcmh0fVROL/T6F9cF9pKv5CoI1iNrNGyO7aj
w7IuyAmbnk3zbtSFw45YaEmQz4FhzK5veZViDThKLhO96oaCmfsLMTuoGgsDoxGN5pTbn5
AVQQKAiWe5+0UcAbV6ZMVbZl6MSiMrHJpk3My9re/3T3+6Rb93TclEqaxO2AmI2mJWBqbx
JB+IMzNLpft29fThiwDvbw2R/KWrMsbZZ6nuINQUi1lR4PiCSELxlUfZaHYuFs8pVD0SUY
t1sBKnchSr2cNI0L3VZk4SJ1KXqNtc0KPiunm+Lb6xi0lY4EinlwbopYaL932iyFKvZf9X
QT22WVbcefCyfr/1tKCt7MURWC1fy799KUXsvGhMg9M/1VteXUkrvgN72hxurcl4NBl6EN
iWqYc9epVSXCU7lseOyu8Vb6GqVUCMfGV3OMxQF/L5LMBxKVRMU1zZuHHe90Cn5ptLx7+F
TZgZ+wLmAxjZ0x/u2PB3mbIW0YfMPkBFHi6n7xmI4XPXhjj3mQPAJ8VRVZnzgntIG27DRR
ZNz7je2xaQqzxg8AoLBnYoNLXe4rI=
-----END OPENSSH PRIVATE KEY-----
";

    #[test]
    fn legacy_pem_key_decrypts() {
        let key = decode_tv_key(LEGACY_PEM, "TestPass123").expect("legacy key should decode");
        assert_eq!(key.algorithm(), russh::keys::Algorithm::Rsa { hash: None });
    }

    #[test]
    fn legacy_pem_wrong_passphrase_fails() {
        assert!(decode_tv_key(LEGACY_PEM, "WrongPass").is_err());
    }

    #[test]
    fn rsa_hash_negotiation() {
        // Newer TV: rsa-sha2-256 negotiated, sign with SHA-256.
        assert_eq!(
            rsa_hash_for_auth(Some(Some(russh::keys::HashAlg::Sha256))),
            Some(russh::keys::HashAlg::Sha256)
        );
        assert_eq!(
            rsa_hash_for_auth(Some(Some(russh::keys::HashAlg::Sha512))),
            Some(russh::keys::HashAlg::Sha512)
        );
        // Legacy TV (e.g. LG 2022 / webOS 4.6): only ssh-rsa offered,
        // so sign with SHA-1 (None) instead of forcing SHA-256.
        assert_eq!(rsa_hash_for_auth(Some(None)), None);
        // No RSA advertised: still fall back to ssh-rsa.
        assert_eq!(rsa_hash_for_auth(None), None);
    }

    #[test]
    fn modern_openssh_key_still_works() {
        let key = decode_tv_key(MODERN_KEY, "TestPass123").expect("modern key should decode");
        assert_eq!(key.algorithm(), russh::keys::Algorithm::Rsa { hash: None });
        assert!(decode_tv_key(MODERN_KEY, "WrongPass").is_err());
    }

    #[test]
    fn list_apps_parsing_and_installed_check() {
        // Shape of a real com.webos.applicationManager/dev/listApps reply.
        let value: serde_json::Value = serde_json::from_str(
            r#"{"returnValue":true,"apps":[
                {"id":"com.example.myapp","title":"My App","version":"1.2.3","type":"web","folderPath":"/media/developer/apps/usr/palm/applications/com.example.myapp"},
                {"id":"com.webos.app.home","title":"Home","version":"4.0.0"},
                {"id":"com.example.untitled","version":"0.1"},
                {"title":"no id, skipped"}
            ]}"#,
        )
        .unwrap();
        let apps = parse_installed_apps(&value).unwrap();
        assert_eq!(apps.len(), 3);
        // Sorted by title; missing title falls back to the id.
        assert_eq!(apps[0].id, "com.example.untitled");
        assert_eq!(apps[0].title, "com.example.untitled");
        assert!(apps.iter().any(|a| a.id == "com.example.myapp"
            && a.version == "1.2.3"
            && a.path.starts_with("/media/developer/")));
        assert!(!apps.iter().any(|a| a.id == "com.example.absent"));
        assert!(parse_installed_apps(&serde_json::json!({"returnValue":true})).is_err());
    }

    #[test]
    fn install_decision_store_vs_developer() {
        let app = |version: &str, path: &str| InstalledApp {
            id: "com.example.app".into(),
            title: "App".into(),
            version: version.into(),
            path: path.into(),
        };
        let dev = app(
            "6.2.1",
            "/media/developer/apps/usr/palm/applications/com.example.app",
        );
        let store = app("6.2.1", "/usr/palm/applications/com.example.app");
        let unknown_path = app("6.2.1", "");
        // Same version + developer path: skip.
        assert!(matches!(
            decide_install(Some(&dev), Some("6.2.1"), false),
            InstallDecision::Skip(_)
        ));
        // Same version but store build: install (the LG 2022 failure).
        assert!(matches!(
            decide_install(Some(&store), Some("6.2.1"), false),
            InstallDecision::Install(_)
        ));
        // Unknown path is not proof: install.
        assert!(matches!(
            decide_install(Some(&unknown_path), Some("6.2.1"), false),
            InstallDecision::Install(_)
        ));
        // Version differs, absent, unknown package version, forced.
        assert!(matches!(
            decide_install(Some(&dev), Some("6.2.2"), false),
            InstallDecision::Install(_)
        ));
        assert!(matches!(
            decide_install(None, Some("6.2.1"), false),
            InstallDecision::Install(_)
        ));
        assert!(matches!(
            decide_install(Some(&dev), None, false),
            InstallDecision::Install(_)
        ));
        assert!(matches!(
            decide_install(Some(&dev), Some("6.2.1"), true),
            InstallDecision::Install(_)
        ));
    }

    #[test]
    fn diagnostics_format() {
        let mut d = BTreeMap::new();
        d.insert(
            "forwarded /json/list".to_string(),
            "connection refused".to_string(),
        );
        d.insert(
            "direct TV ws:// root handshake".to_string(),
            "HTTP 404 (no WebSocket upgrade)".to_string(),
        );
        let text = format_diagnostics(&d);
        assert!(text.contains("forwarded /json/list: connection refused"));
        assert!(text.contains("direct TV ws:// root handshake: HTTP 404"));
        assert_eq!(format_diagnostics(&BTreeMap::new()), "none");
    }

    #[test]
    fn install_reply_parsing() {
        assert!(matches!(
            parse_install_line(r#"{"returnValue":true,"details":{"state":"installed"}}"#),
            Some(InstallTerminal::Installed)
        ));
        assert!(matches!(
            parse_install_line(r#"{"returnValue":false,"errorText":"no space"}"#),
            Some(InstallTerminal::Failed(_))
        ));
        assert!(matches!(
            parse_install_line(r#"{"details":{"state":"install failed"}}"#),
            Some(InstallTerminal::Failed(_))
        ));
        // Progress and ack are not terminal.
        assert!(
            parse_install_line(r#"{"details":{"state":"installing","progress":42}}"#).is_none()
        );
        assert!(install_accepted_without_terminal(
            r#"{"returnValue":true,"subscribed":true}"#
        ));
        assert!(!install_accepted_without_terminal(
            r#"{"returnValue":true,"subscribed":true,"details":{"state":"installing"}}"#
        ));
    }

    #[test]
    fn luna_helpers() {
        assert_eq!(
            luna_url("com.webos.appInstallService", Some("dev"), "install"),
            "luna://com.webos.appInstallService/dev/install"
        );
        assert_eq!(
            luna_url("com.webos.applicationManager", None, "launch"),
            "luna://com.webos.applicationManager/launch"
        );
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
        // Pretty-printed replies arrive split across reads.
        let mut pending = "noise\n{\n  \"returnValue\": true,\n  \"details\": {\"state\": \"installed\"}\n}\n{\"partial\"".to_string();
        let object = take_json_object(&mut pending).unwrap();
        assert!(matches!(
            parse_install_line(&object),
            Some(InstallTerminal::Installed)
        ));
        assert!(take_json_object(&mut pending).is_none());
    }
}
