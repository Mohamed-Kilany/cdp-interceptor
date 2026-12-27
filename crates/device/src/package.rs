//! Inspect webOS `.ipk` and Tizen `.wgt` packages without extracting them.
//!
//! - `.ipk` is an `ar` archive holding `data.tar.gz` (plain `data.tar` is
//!   also accepted); the app metadata lives in `appinfo.json` inside it,
//!   normally at `usr/palm/applications/<id>/appinfo.json`.
//! - `.wgt` is a zip holding `config.xml`; the identity lives in the
//!   `<tizen:application id="…" package="…"/>` element, with the title and
//!   version on the surrounding `<widget>` element.
//!
//! Everything is read in memory and size-capped: a package is untrusted
//! input, and we only ever need its small metadata file.

use crate::{DeviceError, Result};
use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read};
use std::path::Path;

/// Cap on a metadata file (`appinfo.json` / `config.xml`) read from a
/// package. Real ones are a few kilobytes.
const MAX_METADATA_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    WebOs,
    Tizen,
}

impl Platform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Platform::WebOs => "webos",
            Platform::Tizen => "tizen",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageInfo {
    pub platform: Platform,
    pub app_id: String,
    /// Tizen package id (the prefix of the app id). For webOS the package
    /// id is the app id itself, so this mirrors `app_id`.
    pub package_id: Option<String>,
    pub title: Option<String>,
    pub version: Option<String>,
    pub file_name: String,
}

/// Inspect a package held in memory. The platform is taken from the file
/// extension (`.ipk` / `.wgt`), falling back to magic bytes so a renamed
/// upload still works.
pub fn inspect_package_bytes(file_name: &str, bytes: &[u8]) -> Result<PackageInfo> {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".ipk") {
        inspect_ipk(file_name, bytes)
    } else if lower.ends_with(".wgt") {
        inspect_wgt(file_name, bytes)
    } else if bytes.starts_with(b"!<arch>\n") {
        inspect_ipk(file_name, bytes)
    } else if bytes.starts_with(b"PK\x03\x04") {
        inspect_wgt(file_name, bytes)
    } else {
        Err(DeviceError::msg(format!(
            "'{file_name}' is not a recognised TV package. Choose a webOS .ipk or a Tizen .wgt file."
        )))
    }
}

/// Inspect a package on disk.
pub fn inspect_package_path(path: &Path) -> Result<PackageInfo> {
    let bytes = std::fs::read(path).map_err(|e| {
        DeviceError::msg(format!("Could not read package '{}': {e}", path.display()))
    })?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    inspect_package_bytes(&file_name, &bytes)
}

// ---------------------------------------------------------------------------
// webOS .ipk
// ---------------------------------------------------------------------------

fn inspect_ipk(file_name: &str, bytes: &[u8]) -> Result<PackageInfo> {
    let entries = parse_ar(bytes)
        .map_err(|e| DeviceError::msg(format!("'{file_name}' is not a valid .ipk: {e}")))?;
    let find = |name: &str| {
        entries
            .iter()
            .find(|(entry_name, _)| entry_name == name)
            .map(|(_, data)| *data)
    };
    let data_tar: Vec<u8> = if let Some(gz) = find("data.tar.gz") {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(gz)
            .read_to_end(&mut out)
            .map_err(|e| {
                DeviceError::msg(format!(
                    "'{file_name}': data.tar.gz could not be decompressed: {e}"
                ))
            })?;
        out
    } else if let Some(tar) = find("data.tar") {
        tar.to_vec()
    } else if find("data.tar.xz").is_some() {
        return Err(DeviceError::msg(format!(
            "'{file_name}' uses xz-compressed data.tar.xz, which is not supported. \
             Repackage it with gzip compression (the ares default)."
        )));
    } else {
        return Err(DeviceError::msg(format!(
            "'{file_name}' is not a valid .ipk: it contains no data.tar.gz."
        )));
    };

    let appinfo = read_tar_entry(&data_tar, "appinfo.json").ok_or_else(|| {
        DeviceError::msg(format!(
            "'{file_name}' is not a valid .ipk: no appinfo.json inside data.tar.gz."
        ))
    })?;
    let value: serde_json::Value = serde_json::from_slice(&appinfo).map_err(|e| {
        DeviceError::msg(format!(
            "'{file_name}': appinfo.json is not valid JSON: {e}"
        ))
    })?;
    let app_id = json_string(&value, "id").ok_or_else(|| {
        DeviceError::msg(format!(
            "'{file_name}': appinfo.json has no \"id\", so the app cannot be identified."
        ))
    })?;
    Ok(PackageInfo {
        platform: Platform::WebOs,
        package_id: Some(app_id.clone()),
        app_id,
        title: json_string(&value, "title"),
        version: json_string(&value, "version"),
        file_name: file_name.to_string(),
    })
}

fn json_string(value: &serde_json::Value, key: &str) -> Option<String> {
    match value.get(key) {
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        // Some packagers write a bare number for version; accept it.
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

/// Minimal `ar` archive reader: enough for `.ipk` files, including the GNU
/// long-name table (`//`) and BSD long names (`#1/<len>`), so no extra
/// dependency is needed for a 60-byte-header format.
fn parse_ar(bytes: &[u8]) -> std::result::Result<Vec<(String, &[u8])>, String> {
    const MAGIC: &[u8] = b"!<arch>\n";
    if !bytes.starts_with(MAGIC) {
        return Err("missing ar archive header".to_string());
    }
    let mut offset = MAGIC.len();
    let mut long_names: &[u8] = &[];
    let mut entries = Vec::new();
    while offset + 60 <= bytes.len() {
        let header = &bytes[offset..offset + 60];
        if &header[58..60] != b"`\n" {
            return Err(format!("corrupt ar entry header at offset {offset}"));
        }
        let raw_name = String::from_utf8_lossy(&header[0..16]).trim().to_string();
        let size: usize = String::from_utf8_lossy(&header[48..58])
            .trim()
            .parse()
            .map_err(|_| format!("corrupt ar entry size at offset {offset}"))?;
        let data_start = offset + 60;
        let data_end = data_start
            .checked_add(size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "ar entry extends past the end of the file".to_string())?;
        let data = &bytes[data_start..data_end];

        if raw_name == "//" {
            long_names = data;
        } else if raw_name != "/" {
            // "/" is the symbol table; it carries no package payload.
            let (name, payload) = if let Some(len) = raw_name.strip_prefix("#1/") {
                // BSD style: the name is prepended to the data.
                let len: usize = len
                    .parse()
                    .map_err(|_| "corrupt BSD ar long name".to_string())?;
                if len > data.len() {
                    return Err("BSD ar long name extends past the entry".to_string());
                }
                (
                    String::from_utf8_lossy(&data[..len]).into_owned(),
                    &data[len..],
                )
            } else if let Some(index) = raw_name.strip_prefix('/') {
                // GNU style: /<offset> into the long-name table.
                let index: usize = index
                    .parse()
                    .map_err(|_| "corrupt GNU ar long name".to_string())?;
                let rest = long_names
                    .get(index..)
                    .ok_or_else(|| "GNU ar long name is out of range".to_string())?;
                let end = rest
                    .iter()
                    .position(|b| *b == b'\n' || *b == 0)
                    .unwrap_or(rest.len());
                let name = String::from_utf8_lossy(&rest[..end])
                    .trim_end_matches('/')
                    .to_string();
                (name, data)
            } else {
                // Plain names may carry a trailing '/' terminator.
                (raw_name.trim_end_matches('/').to_string(), data)
            };
            entries.push((name, payload));
        }
        // Entries are padded to an even offset.
        offset = data_end + (size % 2);
    }
    Ok(entries)
}

/// Read the shallowest tar entry whose file name is `wanted`
/// (`appinfo.json` at the root beats a nested copy).
fn read_tar_entry(tar_bytes: &[u8], wanted: &str) -> Option<Vec<u8>> {
    let mut archive = tar::Archive::new(Cursor::new(tar_bytes));
    let mut best: Option<(usize, Vec<u8>)> = None;
    for entry in archive.entries().ok()? {
        let mut entry = entry.ok()?;
        let path = entry.path().ok()?.into_owned();
        let is_match = path
            .file_name()
            .map(|n| n.to_string_lossy() == wanted)
            .unwrap_or(false);
        if !is_match {
            continue;
        }
        let depth = path.components().count();
        if best.as_ref().map(|(d, _)| depth >= *d).unwrap_or(false) {
            continue;
        }
        let mut data = Vec::new();
        entry
            .by_ref()
            .take(MAX_METADATA_BYTES)
            .read_to_end(&mut data)
            .ok()?;
        best = Some((depth, data));
        if depth == 1 {
            break;
        }
    }
    best.map(|(_, data)| data)
}

// ---------------------------------------------------------------------------
// Tizen .wgt
// ---------------------------------------------------------------------------

fn inspect_wgt(file_name: &str, bytes: &[u8]) -> Result<PackageInfo> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| DeviceError::msg(format!("'{file_name}' is not a valid .wgt (zip): {e}")))?;
    // config.xml normally sits at the root; accept a nested copy too,
    // preferring the shallowest.
    let mut candidates: Vec<(usize, String)> = archive
        .file_names()
        .filter(|name| {
            name.rsplit('/')
                .next()
                .map(|base| base.eq_ignore_ascii_case("config.xml"))
                .unwrap_or(false)
        })
        .map(|name| (name.matches('/').count(), name.to_string()))
        .collect();
    candidates.sort();
    let config_name = candidates
        .first()
        .map(|(_, name)| name.clone())
        .ok_or_else(|| {
            DeviceError::msg(format!(
                "'{file_name}' is not a valid .wgt: it contains no config.xml."
            ))
        })?;
    let mut config = String::new();
    archive
        .by_name(&config_name)
        .map_err(|e| DeviceError::msg(format!("'{file_name}': cannot read config.xml: {e}")))?
        .take(MAX_METADATA_BYTES)
        .read_to_string(&mut config)
        .map_err(|e| DeviceError::msg(format!("'{file_name}': cannot read config.xml: {e}")))?;
    parse_config_xml(file_name, &config)
}

/// Parse the identity out of a Tizen `config.xml` with targeted string
/// scanning — the file is small and the elements we need are fixed, so a
/// full XML parser is unnecessary here.
fn parse_config_xml(file_name: &str, xml: &str) -> Result<PackageInfo> {
    let application = find_tag(xml, "tizen:application")
        .or_else(|| find_tag(xml, "application"))
        .ok_or_else(|| {
            DeviceError::msg(format!(
                "'{file_name}': config.xml has no <tizen:application> element, \
                 so the app cannot be identified."
            ))
        })?;
    let app_id = tag_attr(application, "id").ok_or_else(|| {
        DeviceError::msg(format!(
            "'{file_name}': <tizen:application> in config.xml has no id attribute."
        ))
    })?;
    // The package attribute is authoritative; fall back to the app id's
    // prefix (Tizen app ids are "<package>.<app>").
    let package_id = tag_attr(application, "package").or_else(|| {
        app_id
            .split_once('.')
            .map(|(prefix, _)| prefix.to_string())
            .filter(|prefix| !prefix.is_empty())
    });
    let widget = find_tag(xml, "widget");
    let version = widget.and_then(|tag| tag_attr(tag, "version"));
    let title = element_text(xml, "name").or_else(|| element_text(xml, "tizen:name"));
    Ok(PackageInfo {
        platform: Platform::Tizen,
        app_id,
        package_id,
        title,
        version,
        file_name: file_name.to_string(),
    })
}

/// Return the inside of the first `<name …>` tag (attributes included).
fn find_tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let mut search_from = 0;
    while let Some(start) = xml[search_from..].find('<') {
        let start = search_from + start;
        let rest = &xml[start + 1..];
        if let Some(after_name) = rest.strip_prefix(name) {
            // The next character must end the tag name, not extend it
            // (so "application" does not match "applications").
            if after_name
                .chars()
                .next()
                .map(|c| c.is_whitespace() || c == '>' || c == '/')
                .unwrap_or(false)
            {
                let end = after_name.find('>')?;
                return Some(&after_name[..end]);
            }
        }
        search_from = start + 1;
    }
    None
}

/// Read one attribute from a tag's attribute text.
fn tag_attr(tag: &str, attr: &str) -> Option<String> {
    let mut search_from = 0;
    while let Some(found) = tag[search_from..].find(attr) {
        let start = search_from + found;
        // Attribute name must stand alone (not be the tail of a longer name
        // such as "required_version" when looking for "version").
        let before_ok = start == 0
            || !tag[..start]
                .chars()
                .next_back()
                .map(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':')
                .unwrap_or(false);
        let rest = tag[start + attr.len()..].trim_start();
        if before_ok {
            if let Some(rest) = rest.strip_prefix('=') {
                let rest = rest.trim_start();
                let mut chars = rest.chars();
                if let Some(quote @ ('"' | '\'')) = chars.next() {
                    if let Some(end) = rest[1..].find(quote) {
                        let value = xml_unescape(&rest[1..1 + end]);
                        if !value.trim().is_empty() {
                            return Some(value.trim().to_string());
                        }
                        return None;
                    }
                }
            }
        }
        search_from = start + attr.len();
    }
    None
}

/// Text content of the first `<name>…</name>` element, tags stripped.
fn element_text(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    // Skip attributes up to the closing '>' of the opening tag; a
    // self-closing tag has no text.
    let gt = rest.find('>')?;
    if rest[..gt].trim_end().ends_with('/') {
        return None;
    }
    let body = &rest[gt + 1..];
    let end = body.find(&format!("</{name}>"))?;
    let raw = &body[..end];
    // Strip any nested markup (rare in <name>, cheap to handle).
    let mut text = String::new();
    let mut in_tag = false;
    for c in raw.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => text.push(c),
            _ => {}
        }
    }
    let text = xml_unescape(text.trim());
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn xml_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn ar_entry(name: &str, data: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
            0,
            0,
            0,
            0o100644,
            data.len()
        )
        .into_bytes();
        assert_eq!(out.len(), 60);
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
        out
    }

    fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for (path, data) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, path, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&tar_bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn synthetic_ipk() -> Vec<u8> {
        let appinfo = br#"{"id":"com.example.myapp","title":"My App","version":"1.2.3","type":"web","main":"index.html"}"#;
        let data = tar_gz(&[
            (
                "usr/palm/applications/com.example.myapp/appinfo.json",
                appinfo,
            ),
            (
                "usr/palm/applications/com.example.myapp/index.html",
                b"<html/>",
            ),
        ]);
        let mut ipk = b"!<arch>\n".to_vec();
        ipk.extend(ar_entry("debian-binary", b"2.0\n"));
        ipk.extend(ar_entry(
            "control.tar.gz",
            &tar_gz(&[("./control", b"Package: com.example.myapp\n")]),
        ));
        ipk.extend(ar_entry("data.tar.gz", &data));
        ipk
    }

    fn synthetic_wgt() -> Vec<u8> {
        let config = r#"<?xml version="1.0" encoding="UTF-8"?>
<widget xmlns="http://www.w3.org/ns/widgets" xmlns:tizen="http://tizen.org/ns/widgets" id="http://example.com/myapp" version="2.0.1" viewmodes="maximized">
  <tizen:application id="AbC123xYz.MyApp" package="AbC123xYz" required_version="2.3"/>
  <name>My &amp; App</name>
  <content src="index.html"/>
</widget>"#;
        let mut zip_bytes = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(Cursor::new(&mut zip_bytes));
            let options: zip::write::FileOptions<'_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            writer.start_file("config.xml", options).unwrap();
            writer.write_all(config.as_bytes()).unwrap();
            writer.start_file("index.html", options).unwrap();
            writer.write_all(b"<html/>").unwrap();
            writer.finish().unwrap();
        }
        zip_bytes
    }

    #[test]
    fn ipk_id_extraction() {
        let info = inspect_package_bytes("myapp_1.2.3_all.ipk", &synthetic_ipk()).unwrap();
        assert_eq!(info.platform, Platform::WebOs);
        assert_eq!(info.app_id, "com.example.myapp");
        assert_eq!(info.package_id.as_deref(), Some("com.example.myapp"));
        assert_eq!(info.title.as_deref(), Some("My App"));
        assert_eq!(info.version.as_deref(), Some("1.2.3"));
        assert_eq!(info.file_name, "myapp_1.2.3_all.ipk");
    }

    #[test]
    fn ipk_plain_tar_and_root_appinfo() {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let appinfo = br#"{"id":"com.example.root","version":"0.1"}"#;
            let mut header = tar::Header::new_gnu();
            header.set_size(appinfo.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "appinfo.json", &appinfo[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut ipk = b"!<arch>\n".to_vec();
        ipk.extend(ar_entry("data.tar", &tar_bytes));
        let info = inspect_package_bytes("root.ipk", &ipk).unwrap();
        assert_eq!(info.app_id, "com.example.root");
        assert_eq!(info.title, None);
    }

    #[test]
    fn ipk_sniffed_by_magic_and_errors_are_clear() {
        let info = inspect_package_bytes("upload.bin", &synthetic_ipk()).unwrap();
        assert_eq!(info.platform, Platform::WebOs);
        let err = inspect_package_bytes("broken.ipk", b"not an archive").unwrap_err();
        assert!(err.to_string().contains("not a valid .ipk"), "{err}");
        let err = inspect_package_bytes("notes.txt", b"hello").unwrap_err();
        assert!(err.to_string().contains(".ipk or a Tizen .wgt"), "{err}");
    }

    #[test]
    fn wgt_id_extraction() {
        let info = inspect_package_bytes("MyApp.wgt", &synthetic_wgt()).unwrap();
        assert_eq!(info.platform, Platform::Tizen);
        assert_eq!(info.app_id, "AbC123xYz.MyApp");
        assert_eq!(info.package_id.as_deref(), Some("AbC123xYz"));
        assert_eq!(info.title.as_deref(), Some("My & App"));
        assert_eq!(info.version.as_deref(), Some("2.0.1"));
    }

    #[test]
    fn wgt_package_falls_back_to_app_id_prefix() {
        let xml =
            r#"<widget version="1.0"><tizen:application id="Pkg9.App"/><name>X</name></widget>"#;
        let info = parse_config_xml("x.wgt", xml).unwrap();
        assert_eq!(info.package_id.as_deref(), Some("Pkg9"));
        assert_eq!(info.version.as_deref(), Some("1.0"));
    }

    #[test]
    fn platform_serde_is_lowercase() {
        assert_eq!(
            serde_json::to_string(&Platform::WebOs).unwrap(),
            "\"webos\""
        );
        assert_eq!(
            serde_json::to_string(&Platform::Tizen).unwrap(),
            "\"tizen\""
        );
        assert_eq!(
            serde_json::from_str::<Platform>("\"webos\"").unwrap(),
            Platform::WebOs
        );
    }
}
