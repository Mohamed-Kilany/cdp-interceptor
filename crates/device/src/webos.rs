//! LG webOS connection: Developer Mode key fetch + SSH + inspector forward.
//! Adapted from impresario's proven approach (read-only reference).

use crate::{discover_targets, pick_target, ConnectedDevice, DeviceError, Result};
use russh::client::{self, Handler};
use russh::keys::decode_secret_key;
use std::borrow::Cow;
use std::sync::Arc;
use tokio::net::TcpListener;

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

/// Connect to an LG webOS TV in Developer Mode.
///
/// `passphrase` is the code shown in the Developer Mode app (Key Server on).
/// The encrypted private key is fetched from the TV itself; nothing needs to
/// be installed on this computer.
pub async fn connect_webos(host: &str, passphrase: &str) -> Result<ConnectedDevice> {
    // 1. Fetch the Developer Mode private key from the TV key server.
    let key_pem = crate::http_get(host, 9991, "/webos_rsa")
        .await
        .map_err(|e| {
            DeviceError::msg(format!(
                "Could not fetch the Developer Mode key from the TV ({e}). \
             Open the Developer Mode app on the TV, make sure Dev Mode and Key Server are on, \
             and check the IP address."
            ))
        })?;
    let key = decode_secret_key(&key_pem, Some(passphrase)).map_err(|_| {
        DeviceError::msg(
            "The passphrase did not unlock the TV key. Re-read the code in the Developer Mode \
             app — it is case-sensitive and changes when Developer Mode is renewed.",
        )
    })?;

    // 2. SSH to prisoner@<tv>:9922.
    let config = Arc::new(legacy_friendly_config());
    let mut session = client::connect(config, (host, 9922), TvHandler)
        .await
        .map_err(|e| {
            DeviceError::msg(format!(
                "SSH connection to the TV failed ({e}). Check Developer Mode is on and the TV \
                 and this computer are on the same network."
            ))
        })?;
    let key =
        russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), Some(russh::keys::HashAlg::Sha256));
    let auth = session
        .authenticate_publickey("prisoner", key)
        .await
        .map_err(|e| DeviceError::msg(format!("TV rejected the Developer Mode key ({e}).")))?;
    if !auth.success() {
        return Err(DeviceError::msg(
            "TV rejected the Developer Mode key. The passphrase may have rotated — reopen the \
             Developer Mode app and try the current code.",
        ));
    }
    let session = Arc::new(tokio::sync::Mutex::new(session));

    // 3. Forward a local port to the TV inspector (9998) via direct-tcpip.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let local_port = listener.local_addr()?.port();
    let forward_session = session.clone();
    let forward_task = tokio::spawn(async move {
        loop {
            let Ok((mut local, _)) = listener.accept().await else {
                break;
            };
            let session = forward_session.clone();
            tokio::spawn(async move {
                let channel = {
                    let session = session.lock().await;
                    session
                        .channel_open_direct_tcpip("127.0.0.1", 9998, "127.0.0.1", 0)
                        .await
                };
                if let Ok(channel) = channel {
                    let mut remote = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                }
            });
        }
    });

    // 4. Discover the app target through the tunnel.
    let targets = discover_targets("127.0.0.1", local_port)
        .await
        .map_err(|e| {
            DeviceError::msg(format!(
                "Connected to the TV, but no debuggable app answered ({e}). Open your app on the \
             TV first — store apps cannot be inspected, the app must be a Developer Mode build."
            ))
        })?;
    let target = pick_target(&targets).ok_or_else(|| {
        DeviceError::msg("Connected to the TV, but no debuggable app is running. Open your app, then connect again.")
    })?;

    Ok(ConnectedDevice::new(
        target.ws_url.clone(),
        format!("LG webOS TV at {host}"),
        targets,
        (session, forward_task),
    ))
}
