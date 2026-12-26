//! Local browser support: detect Chromium-family browsers, launch one with
//! an isolated profile + remote debugging, or attach to a running endpoint.
//!
//! The isolated `--user-data-dir` matters: a clean state for testing, and
//! no clash with the user's everyday browser profile (which also refuses
//! remote debugging on the default profile in recent Chrome versions).

use crate::{connect_chromium, discover_targets, ConnectedDevice, DeviceError, Result, Target};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

#[derive(Debug, Clone, Serialize)]
pub struct BrowserInfo {
    pub id: String,
    pub name: String,
    pub path: String,
    pub installed: bool,
}

fn candidate_paths() -> Vec<(&'static str, &'static str, Vec<String>)> {
    let mut out: Vec<(&str, &str, Vec<String>)> = Vec::new();
    if cfg!(target_os = "macos") {
        let apps = [
            (
                "chrome",
                "Google Chrome",
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            ),
            (
                "chromium",
                "Chromium",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
            ),
            (
                "edge",
                "Microsoft Edge",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            ),
            (
                "brave",
                "Brave",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            ),
            ("arc", "Arc", "/Applications/Arc.app/Contents/MacOS/Arc"),
        ];
        for (id, name, path) in apps {
            out.push((id, name, vec![path.to_owned()]));
        }
    } else if cfg!(target_os = "windows") {
        let roots = [
            std::env::var("PROGRAMFILES").unwrap_or_else(|_| r"C:\Program Files".into()),
            std::env::var("PROGRAMFILES(X86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into()),
            std::env::var("LOCALAPPDATA").unwrap_or_default(),
        ];
        let apps = [
            (
                "chrome",
                "Google Chrome",
                r"Google\Chrome\Application\chrome.exe",
            ),
            ("chromium", "Chromium", r"Chromium\Application\chrome.exe"),
            (
                "edge",
                "Microsoft Edge",
                r"Microsoft\Edge\Application\msedge.exe",
            ),
            (
                "brave",
                "Brave",
                r"BraveSoftware\Brave-Browser\Application\brave.exe",
            ),
            ("arc", "Arc", r"Arc\Arc.exe"),
        ];
        for (id, name, rel) in apps {
            out.push((
                id,
                name,
                roots
                    .iter()
                    .filter(|r| !r.is_empty())
                    .map(|r| format!(r"{r}\{rel}"))
                    .collect(),
            ));
        }
    } else {
        // Linux and other Unix.
        let apps: [(&str, &str, &[&str]); 5] = [
            (
                "chrome",
                "Google Chrome",
                &[
                    "google-chrome",
                    "google-chrome-stable",
                    "/opt/google/chrome/chrome",
                ],
            ),
            (
                "chromium",
                "Chromium",
                &[
                    "chromium",
                    "chromium-browser",
                    "/usr/bin/chromium",
                    "/snap/bin/chromium",
                ],
            ),
            (
                "edge",
                "Microsoft Edge",
                &[
                    "microsoft-edge",
                    "microsoft-edge-stable",
                    "/opt/microsoft/msedge/msedge",
                ],
            ),
            (
                "brave",
                "Brave",
                &["brave-browser", "brave", "/usr/bin/brave-browser"],
            ),
            ("arc", "Arc", &["arc"]),
        ];
        for (id, name, paths) in apps {
            out.push((id, name, paths.iter().map(|p| p.to_string()).collect()));
        }
    }
    out
}

fn on_path(name: &str) -> Option<PathBuf> {
    if name.contains('/') || name.contains('\\') {
        let path = PathBuf::from(name);
        return path.exists().then_some(path);
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.exists() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{name}.exe"));
            if exe.exists() {
                return Some(exe);
            }
        }
    }
    None
}

/// Detect installed Chromium-family browsers on this machine.
pub fn detect_browsers() -> Vec<BrowserInfo> {
    candidate_paths()
        .into_iter()
        .map(|(id, name, paths)| {
            let found = paths.iter().find_map(|p| on_path(p));
            BrowserInfo {
                id: id.to_owned(),
                name: name.to_owned(),
                path: found
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| paths.first().cloned().unwrap_or_default()),
                installed: found.is_some(),
            }
        })
        .collect()
}

pub fn browser_by_id(id: &str) -> Option<BrowserInfo> {
    detect_browsers().into_iter().find(|b| b.id == id)
}

/// Build the launch command line (pure, unit-tested).
pub fn launch_args(port: u16, profile_dir: &Path, start_url: &str) -> Vec<String> {
    let mut args = vec![
        format!("--remote-debugging-port={port}"),
        "--remote-debugging-address=127.0.0.1".to_owned(),
        format!("--user-data-dir={}", profile_dir.display()),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
        "--disable-features=Translate".to_owned(),
    ];
    let url = start_url.trim();
    args.push(if url.is_empty() {
        "about:blank".to_owned()
    } else {
        url.to_owned()
    });
    args
}

pub fn profile_dir(browser_id: &str) -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    base.join("cdp-interceptor")
        .join(format!("browser-profile-{browser_id}"))
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(9222)
}

/// Launch a detected (or custom-path) browser and attach to its first tab.
pub async fn launch_browser(
    browser_id: &str,
    custom_path: Option<&str>,
    start_url: &str,
) -> Result<ConnectedDevice> {
    let (name, path) = match custom_path.map(str::trim).filter(|p| !p.is_empty()) {
        Some(path) => ("Custom browser".to_owned(), path.to_owned()),
        None => {
            let info = browser_by_id(browser_id).ok_or_else(|| {
                DeviceError::msg(format!("Unknown browser '{browser_id}'. Pick one from the list or enter a custom path."))
            })?;
            if !info.installed {
                return Err(DeviceError::msg(format!(
                    "{} was not found on this machine (looked for {}). Install it, pick another browser, or enter a custom path.",
                    info.name, info.path
                )));
            }
            (info.name, info.path)
        }
    };
    let port = free_port();
    let profile = profile_dir(if browser_id.is_empty() {
        "custom"
    } else {
        browser_id
    });
    let _ = std::fs::create_dir_all(&profile);
    let args = launch_args(port, &profile, start_url);
    let child = Command::new(&path)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| DeviceError::msg(format!("Could not launch {name} ({path}): {e}")))?;
    let guard = ChildGuard(Some(child));
    // Wait for the debugging endpoint, then attach.
    let mut last_error = String::new();
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        match discover_targets("127.0.0.1", port).await {
            Ok(targets) if targets.iter().any(|t| !t.ws_url.is_empty()) => {
                let mut device = connect_chromium("127.0.0.1", port).await?;
                device.label = format!("{name} (local browser, isolated profile)");
                // Keep the child alive with the connection.
                return Ok(ConnectedDevice::new(
                    device.ws_url.clone(),
                    device.label.clone(),
                    device.targets.clone(),
                    guard,
                ));
            }
            Ok(_) => last_error = "browser started but no tab is debuggable yet".into(),
            Err(e) => last_error = e.to_string(),
        }
    }
    Err(DeviceError::msg(format!(
        "{name} launched but its debugging endpoint on port {port} never answered ({last_error}). \
         If a window opened, close it and try again; some builds need the isolated profile folder to be writable."
    )))
}

/// Attach to an already-running browser debugging endpoint, optionally a
/// specific tab/target id.
pub async fn attach_browser(
    host: &str,
    port: u16,
    target_id: Option<&str>,
) -> Result<ConnectedDevice> {
    let targets = discover_targets(host, port).await.map_err(|e| {
        DeviceError::msg(format!(
            "Could not reach a browser debugging endpoint at {host}:{port} ({e}). \
             Launch the browser from CDPInterceptor, or start it yourself with --remote-debugging-port={port} and a separate --user-data-dir."
        ))
    })?;
    let chosen = match target_id.map(str::trim).filter(|t| !t.is_empty()) {
        Some(id) => targets
            .iter()
            .find(|t| t.id == id)
            .cloned()
            .ok_or_else(|| {
                DeviceError::msg("That tab is no longer available. Fetch the tab list again.")
            })?,
        None => crate::pick_target(&targets).ok_or_else(|| {
            DeviceError::msg("No debuggable tab found. Open a page in the browser, then try again.")
        })?,
    };
    Ok(ConnectedDevice::new(
        chosen.ws_url.clone(),
        format!(
            "Local browser tab: {}",
            if chosen.title.is_empty() {
                &chosen.url
            } else {
                &chosen.title
            }
        ),
        targets,
        (),
    ))
}

pub async fn list_targets(host: &str, port: u16) -> Result<Vec<Target>> {
    discover_targets(host, port).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_command_is_isolated_and_debuggable() {
        let args = launch_args(9223, Path::new("/tmp/profile"), "https://example.com/app");
        assert!(args.contains(&"--remote-debugging-port=9223".to_owned()));
        assert!(args.contains(&"--user-data-dir=/tmp/profile".to_owned()));
        assert_eq!(args.last().unwrap(), "https://example.com/app");
        let blank = launch_args(9223, Path::new("/tmp/p"), "");
        assert_eq!(blank.last().unwrap(), "about:blank");
    }

    #[test]
    fn detection_covers_the_family() {
        let browsers = detect_browsers();
        let ids: Vec<&str> = browsers.iter().map(|b| b.id.as_str()).collect();
        for expected in ["chrome", "chromium", "edge", "brave", "arc"] {
            assert!(ids.contains(&expected), "missing {expected}");
        }
        // Installed flag must agree with path existence for absolute paths.
        for b in &browsers {
            if b.installed {
                assert!(
                    Path::new(&b.path).exists(),
                    "{} marked installed but {} missing",
                    b.name,
                    b.path
                );
            }
        }
    }
}
