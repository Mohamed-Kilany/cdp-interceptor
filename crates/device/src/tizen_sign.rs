//! Samsung Tizen `.wgt` signing and signing-profile storage.
//!
//! Adapted from impresario's proven `tizen_sign.rs` (read-only reference,
//! copying allowed). Pure Rust: no Tizen Studio, no `openssl`, no keychain
//! process. The signature layout follows the Tizen signing tool: an author
//! signature (`author-signature.xml`) over every original entry plus `#prop`,
//! then a distributor signature (`signature1.xml`) over `author-signature.xml`,
//! every original entry and its own `#prop`. Digests are SHA-512; `SignedInfo`
//! is signed with RSA PKCS#1 v1.5 / SHA-512.
//!
//! RSA certificates are supported. EC (P-256/P-384) Samsung profiles are
//! rejected with a plain-language error for now: the `p256`/`p384` crates are
//! not in this crate's dependency set yet (impresario supports them).
//!
//! Profiles live under [`profiles_dir`]: `author.p12`, `distributor.p12`,
//! `passwords.json` and `profile.json` per profile, in a `0700` directory
//! with `0600` files on Unix. Passwords are stored in that restricted file
//! (no OS-keychain dependency in this crate); the `.p12` files themselves
//! stay encrypted with those passwords.

use std::collections::BTreeSet;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use p12_keystore::{Certificate, KeyStore, Pkcs12ImportPolicy};
use rsa::pkcs1v15::{Signature as RsaSignature, SigningKey, VerifyingKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};
use rsa::sha2::{Digest as _, Sha256, Sha512};
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

use crate::{DeviceError, Result};

const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const DSIG_PROP_NS: &str = "http://www.w3.org/2009/xmldsig-properties";
const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const SHA512_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const C14N11: &str = "http://www.w3.org/2006/12/xml-c14n11";
const AUTHOR_SIGNATURE: &str = "author-signature.xml";
const DISTRIBUTOR_SIGNATURE: &str = "signature1.xml";
/// Fixed `#prop` digests from the Tizen signing tool (the canonical prop
/// object is a constant per role; a unit test pins these values).
const AUTHOR_PROP_DIGEST: &str =
    "aXbSAVgmAz0GsBUeZ1UmNDRrxkWhDUVGb45dZcNRq429wX3X+x6kaXT3NdNDTSNVTU+ypkysPMGvQY10fG1EWQ==";
const DISTRIBUTOR_PROP_DIGEST: &str =
    "/r5npk2VVA46QFJnejgONBEh4BWtjrtu9x/IFeLksjWyGmB/cMWKSJWQl7aU3YRQRZ3AesG8gF7qGyvKX9Snig==";
/// Samsung issues certificates with `notBefore` equal to the issuance
/// instant, so allow a small clock difference either way.
const CERTIFICATE_CLOCK_SKEW_SECONDS: i64 = 300;

fn err(message: impl Into<String>) -> DeviceError {
    DeviceError::msg(message)
}

/// Directory holding imported Samsung signing profiles:
/// `<working_dir>/tizen/profiles`.
pub fn profiles_dir() -> PathBuf {
    crate::store::working_dir().join("tizen").join("profiles")
}

fn signed_cache_dir() -> PathBuf {
    crate::store::working_dir().join("tizen").join("signed")
}

fn profile_dir_in(root: &Path, name: &str) -> PathBuf {
    root.join(name)
}

/// Profile names become directory names, so keep them to a safe alphabet.
fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('.')
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(err(
            "Profile names use 1-64 ASCII letters, digits, '.', '-' or '_'.",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_permissions(path: &Path, directory: bool) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = if directory { 0o700 } else { 0o600 };
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_private_permissions(_path: &Path, _directory: bool) {}

/// One loaded PKCS#12 side (author or distributor): RSA key + cert chain
/// (leaf first, roots dropped, as the Tizen tool emits in `KeyInfo`).
struct SigningCertificate {
    key: rsa::PrivateKey,
    chain: Vec<Certificate>,
}

impl SigningCertificate {
    fn load(p12: &[u8], password: &str, label: &str) -> Result<Self> {
        let store = KeyStore::from_pkcs12(p12, password, Pkcs12ImportPolicy::Strict)
            .map_err(|e| err(format!("Could not open the {label} certificate (.p12): {e}. Check the file and its password.")))?;
        let (_, chain) = store.private_key_chain().ok_or_else(|| {
            err(format!(
                "The {label} certificate (.p12) contains no private key."
            ))
        })?;
        let key = rsa::PrivateKey::from_pkcs8_der(chain.key().as_der()).map_err(|_| {
            err(format!(
                "The {label} certificate uses a non-RSA key, which this build cannot sign with yet. \
                 Re-issue the Samsung profile with an RSA key, or report your profile type so EC support can be added."
            ))
        })?;
        let certs = chain.certs();
        let leaf = certs.first().ok_or_else(|| {
            err(format!(
                "The {label} certificate (.p12) contains no certificate."
            ))
        })?;
        let (_, leaf_parsed) = parse_x509_certificate(leaf.as_der())
            .map_err(|e| err(format!("Could not parse the {label} certificate: {e}")))?;
        let public_der = key
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| err(format!("{label} key: {e}")))?;
        if leaf_parsed.public_key().raw != public_der.as_bytes() {
            return Err(err(format!(
                "The {label} private key does not match its certificate."
            )));
        }
        let mut output = vec![leaf.clone()];
        for cert in certs.iter().skip(1) {
            if cert.as_der() == leaf.as_der() {
                continue;
            }
            let (_, parsed) = parse_x509_certificate(cert.as_der())
                .map_err(|e| err(format!("Could not parse a {label} chain certificate: {e}")))?;
            if parsed.subject() == parsed.issuer() {
                continue; // roots are not included in KeyInfo
            }
            output.push(cert.clone());
        }
        Ok(Self { key, chain: output })
    }

    fn leaf(&self) -> Result<&Certificate> {
        self.chain
            .first()
            .ok_or_else(|| err("Empty certificate chain."))
    }

    /// (subject, not_after display, not_after unix, DUIDs in SAN/subject).
    fn leaf_info(&self) -> Result<(String, String, i64, Vec<String>)> {
        let leaf = self.leaf()?;
        let (_, cert) = parse_x509_certificate(leaf.as_der())
            .map_err(|e| err(format!("Could not parse certificate: {e}")))?;
        let subject = cert.subject().to_string();
        let not_after = cert.validity().not_after.to_string();
        let not_after_unix = cert.validity().not_after.timestamp();
        Ok((subject, not_after, not_after_unix, extract_duids(&cert)))
    }

    fn ensure_valid(&self, label: &str) -> Result<()> {
        let leaf = self.leaf()?;
        let (_, cert) = parse_x509_certificate(leaf.as_der())
            .map_err(|e| err(format!("Could not parse the {label}: {e}")))?;
        let validity = cert.validity();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if !validity_allows(
            validity.not_before.timestamp(),
            validity.not_after.timestamp(),
            now,
        ) {
            return Err(err(format!(
                "The {label} is expired or not yet valid (valid {} .. {}). \
                 Re-issue the Samsung profile and import it again in Settings.",
                validity.not_before, validity.not_after
            )));
        }
        Ok(())
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        SigningKey::<Sha512>::new(self.key.clone())
            .sign(data)
            .to_vec()
    }
}

fn validity_allows(not_before: i64, not_after: i64, now: i64) -> bool {
    now.saturating_add(CERTIFICATE_CLOCK_SKEW_SECONDS) >= not_before
        && now.saturating_sub(CERTIFICATE_CLOCK_SKEW_SECONDS) <= not_after
}

/// DUIDs a distributor certificate covers: Samsung puts them in the SAN as
/// `URI:URN:tizen:deviceid=<DUID>`; also accept a DUID appearing in another
/// SAN entry or in the subject, for older/other issuers.
fn extract_duids(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut duids = Vec::new();
    if let Ok(Some(names)) = cert.subject_alternative_name() {
        for name in &names.value.general_names {
            if let GeneralName::URI(uri) = name {
                if let Some(duid) = uri.strip_prefix("URN:tizen:deviceid=") {
                    if !duid.is_empty() && !duids.iter().any(|d: &String| d == duid) {
                        duids.push(duid.to_string());
                    }
                }
            }
        }
    }
    duids
}

fn certificate_covers_duid(cert: &SigningCertificate, duid: &str) -> Result<bool> {
    let leaf = cert.leaf()?;
    let (_, parsed) = parse_x509_certificate(leaf.as_der())
        .map_err(|e| err(format!("Could not parse the distributor certificate: {e}")))?;
    if extract_duids(&parsed).iter().any(|d| d == duid) {
        return Ok(true);
    }
    // Fallbacks: any other SAN entry (e.g. otherName) or the subject
    // naming the DUID verbatim.
    if let Ok(Some(names)) = parsed.subject_alternative_name() {
        if names
            .value
            .general_names
            .iter()
            .any(|name| format!("{name:?}").contains(duid))
        {
            return Ok(true);
        }
    }
    Ok(parsed.subject().to_string().contains(duid))
}

/// Import a Samsung signing profile: validate both `.p12` files open with
/// their passwords and are in date, then store them under
/// `profiles_dir()/<name>/` with restricted permissions.
pub fn import_profile(
    name: &str,
    author_p12: &[u8],
    author_password: &str,
    distributor_p12: &[u8],
    distributor_password: &str,
) -> Result<()> {
    import_profile_in(
        &profiles_dir(),
        name,
        author_p12,
        author_password,
        distributor_p12,
        distributor_password,
    )
}

fn import_profile_in(
    root: &Path,
    name: &str,
    author_p12: &[u8],
    author_password: &str,
    distributor_p12: &[u8],
    distributor_password: &str,
) -> Result<()> {
    validate_profile_name(name)?;
    let author = SigningCertificate::load(author_p12, author_password, "author")?;
    let distributor =
        SigningCertificate::load(distributor_p12, distributor_password, "distributor")?;
    author.ensure_valid("author certificate")?;
    distributor.ensure_valid("distributor certificate")?;
    let (author_subject, author_not_after, _, _) = author.leaf_info()?;
    let (distributor_subject, distributor_not_after, _, duids) = distributor.leaf_info()?;
    let record = serde_json::json!({
        "name": name,
        "author_subject": author_subject,
        "distributor_subject": distributor_subject,
        "author_not_after": author_not_after,
        "distributor_not_after": distributor_not_after,
        "duids": duids,
        "created_unix_ms": SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
    });
    std::fs::create_dir_all(root)?;
    set_private_permissions(root, true);
    // Stage, then swap, so a failed import never leaves a half profile and
    // a re-import only replaces the old one once fully written.
    let staging = root.join(format!(".{name}.{}.import", std::process::id()));
    if staging.is_dir() {
        std::fs::remove_dir_all(&staging)?;
    }
    std::fs::create_dir_all(&staging)?;
    set_private_permissions(&staging, true);
    let staged = (|| -> Result<()> {
        for (file, bytes) in [
            ("author.p12", author_p12),
            ("distributor.p12", distributor_p12),
        ] {
            std::fs::write(staging.join(file), bytes)?;
            set_private_permissions(&staging.join(file), false);
        }
        let passwords = serde_json::json!({
            "author": author_password,
            "distributor": distributor_password,
        });
        std::fs::write(
            staging.join("passwords.json"),
            serde_json::to_vec(&passwords).map_err(|e| err(e.to_string()))?,
        )?;
        set_private_permissions(&staging.join("passwords.json"), false);
        std::fs::write(
            staging.join("profile.json"),
            serde_json::to_vec_pretty(&record).map_err(|e| err(e.to_string()))?,
        )?;
        set_private_permissions(&staging.join("profile.json"), false);
        Ok(())
    })();
    if let Err(error) = staged {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(error);
    }
    let directory = profile_dir_in(root, name);
    let backup = root.join(format!(".{name}.{}.backup", std::process::id()));
    if backup.is_dir() {
        std::fs::remove_dir_all(&backup)?;
    }
    let had_old = directory.is_dir();
    if had_old {
        std::fs::rename(&directory, &backup)?;
    }
    if let Err(error) = std::fs::rename(&staging, &directory) {
        if had_old {
            let _ = std::fs::rename(&backup, &directory);
        }
        let _ = std::fs::remove_dir_all(&staging);
        return Err(error.into());
    }
    if had_old {
        let _ = std::fs::remove_dir_all(&backup);
    }
    Ok(())
}

/// Names of imported profiles, sorted.
pub fn list_profiles() -> Vec<String> {
    list_profiles_in(&profiles_dir())
}

fn list_profiles_in(root: &Path) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && path.join("author.p12").is_file() {
                if let Some(name) = entry.file_name().to_str() {
                    if !name.starts_with('.') {
                        names.push(name.to_string());
                    }
                }
            }
        }
    }
    names.sort();
    names
}

pub fn profile_exists(name: &str) -> bool {
    validate_profile_name(name).is_ok()
        && profile_dir_in(&profiles_dir(), name)
            .join("author.p12")
            .is_file()
}

/// Remove a profile and its stored certificates/passwords.
pub fn delete_profile(name: &str) -> Result<()> {
    delete_profile_in(&profiles_dir(), name)
}

fn delete_profile_in(root: &Path, name: &str) -> Result<()> {
    validate_profile_name(name)?;
    let directory = profile_dir_in(root, name);
    if !directory.is_dir() {
        return Err(err(format!("Signing profile '{name}' was not found.")));
    }
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

struct LoadedProfile {
    author: SigningCertificate,
    distributor: SigningCertificate,
}

fn load_profile_in(root: &Path, name: &str) -> Result<LoadedProfile> {
    validate_profile_name(name)?;
    let directory = profile_dir_in(root, name);
    if !directory.is_dir() {
        return Err(err(format!(
            "Signing profile '{name}' has not been imported yet. Import your Samsung \
             author + distributor certificates (.p12 files and their passwords) once \
             in Settings, then try again."
        )));
    }
    let author_p12 = std::fs::read(directory.join("author.p12"))?;
    let distributor_p12 = std::fs::read(directory.join("distributor.p12"))?;
    let passwords_raw = std::fs::read(directory.join("passwords.json")).map_err(|_| {
        err(format!(
            "Signing profile '{name}' is incomplete (missing passwords). Import it again in Settings."
        ))
    })?;
    let passwords: serde_json::Value = serde_json::from_slice(&passwords_raw)
        .map_err(|e| err(format!("Signing profile '{name}' is damaged: {e}")))?;
    let password = |side: &str| -> Result<String> {
        passwords
            .get(side)
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .ok_or_else(|| {
                err(format!(
                    "Signing profile '{name}' is missing its {side} password. Import it again in Settings."
                ))
            })
    };
    Ok(LoadedProfile {
        author: SigningCertificate::load(&author_p12, &password("author")?, "author")?,
        distributor: SigningCertificate::load(
            &distributor_p12,
            &password("distributor")?,
            "distributor",
        )?,
    })
}

/// Sign a `.wgt` for one TV: check the profile's distributor certificate
/// covers `duid`, strip any old signatures, re-sign author + distributor,
/// verify the result, and cache it under
/// `<working_dir>/tizen/signed/<hash>.wgt` (keyed by package, certificates
/// and DUID, so re-importing a profile never reuses a stale signature).
pub fn sign_wgt_for_device(profile_name: &str, wgt: &[u8], duid: &str) -> Result<Vec<u8>> {
    sign_wgt_for_device_in(
        &profiles_dir(),
        &signed_cache_dir(),
        profile_name,
        wgt,
        duid,
    )
}

fn sign_wgt_for_device_in(
    root: &Path,
    cache_dir: &Path,
    profile_name: &str,
    wgt: &[u8],
    duid: &str,
) -> Result<Vec<u8>> {
    let profile = load_profile_in(root, profile_name)?;
    profile.author.ensure_valid("author certificate")?;
    profile
        .distributor
        .ensure_valid("distributor certificate")?;
    if !certificate_covers_duid(&profile.distributor, duid)? {
        let (_, _, _, covered) = profile.distributor.leaf_info()?;
        return Err(err(format!(
            "Signing profile '{profile_name}' was not issued for this TV. \
             This TV's DUID is {duid}{}. Samsung distributor certificates only install \
             on the TVs listed when the profile was created: create/import a profile \
             that includes DUID {duid} in Settings, then try again.",
            if covered.is_empty() {
                String::new()
            } else {
                format!("; the profile covers {}", covered.join(", "))
            }
        )));
    }
    let mut hasher = Sha256::new();
    hasher.update(wgt);
    hasher.update(profile.author.leaf()?.as_der());
    hasher.update(profile.distributor.leaf()?.as_der());
    hasher.update(duid.as_bytes());
    let cache_path = cache_dir.join(format!("{}.wgt", hex(&hasher.finalize())));
    if let Ok(cached) = std::fs::read(&cache_path) {
        if validate_signed_wgt(&cached).is_ok() {
            return Ok(cached);
        }
    }
    let signed = sign_wgt_with_certificates(wgt, &profile.author, &profile.distributor)?;
    validate_signed_wgt(&signed)?;
    // Cache best-effort: a cache write failure must not fail the install.
    if std::fs::create_dir_all(cache_dir).is_ok() {
        let temporary = cache_dir.join(format!(".{}.tmp", std::process::id()));
        if std::fs::write(&temporary, &signed).is_ok() {
            let _ = std::fs::rename(&temporary, &cache_path);
        }
    }
    Ok(signed)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sign_wgt_with_certificates(
    wgt: &[u8],
    author: &SigningCertificate,
    distributor: &SigningCertificate,
) -> Result<Vec<u8>> {
    let originals = original_entries(wgt)?;
    let author_signature = build_signature("AuthorSignature", &originals, author);
    let mut distributor_inputs = Vec::with_capacity(originals.len() + 1);
    distributor_inputs.push((AUTHOR_SIGNATURE.to_string(), author_signature.clone()));
    distributor_inputs.extend(originals.iter().cloned());
    let distributor_signature =
        build_signature("DistributorSignature", &distributor_inputs, distributor);
    let mut output = Vec::with_capacity(originals.len() + 2);
    output.push((AUTHOR_SIGNATURE.to_string(), author_signature));
    output.push((DISTRIBUTOR_SIGNATURE.to_string(), distributor_signature));
    output.extend(originals);
    zip_entries(&output)
}

/// Original package entries with any existing signatures stripped, sorted
/// so signing is a pure function of the entry set.
fn original_entries(wgt: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut archive = ZipArchive::new(Cursor::new(wgt))
        .map_err(|e| err(format!("This .wgt is not a readable zip archive: {e}")))?;
    let mut entries = Vec::with_capacity(archive.len());
    let mut seen = BTreeSet::new();
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|e| err(format!("This .wgt is not a readable zip archive: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        if is_signature_entry(&name) {
            continue;
        }
        if !seen.insert(name.clone()) {
            return Err(err(format!("This .wgt contains duplicate entry '{name}'.")));
        }
        let mut data = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut data)?;
        entries.push((name, data));
    }
    if !seen.contains("config.xml") {
        return Err(err(
            "This .wgt has no config.xml, so it is not a Tizen widget package.",
        ));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

fn is_signature_entry(name: &str) -> bool {
    if name == AUTHOR_SIGNATURE {
        return true;
    }
    // signature1.xml, signature2.xml, ... at the package root.
    if let Some(rest) = name.strip_prefix("signature") {
        if let Some(digits) = rest.strip_suffix(".xml") {
            return !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit());
        }
    }
    false
}

fn zip_entries(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let timestamp = DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0)
        .map_err(|e| err(format!("zip timestamp: {e}")))?;
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(timestamp)
        .unix_permissions(0o644);
    for (name, data) in entries {
        writer
            .start_file(name, options)
            .map_err(|e| err(format!("Could not rebuild the .wgt: {e}")))?;
        writer.write_all(data)?;
    }
    let cursor = writer
        .finish()
        .map_err(|e| err(format!("Could not rebuild the .wgt: {e}")))?;
    Ok(cursor.into_inner())
}

struct Reference {
    uri: String,
    digest: String,
}

fn build_signature(
    id: &str,
    inputs: &[(String, Vec<u8>)],
    certificate: &SigningCertificate,
) -> Vec<u8> {
    let role = if id == "AuthorSignature" {
        "author"
    } else {
        "distributor"
    };
    let prop_digest = if role == "author" {
        AUTHOR_PROP_DIGEST
    } else {
        DISTRIBUTOR_PROP_DIGEST
    };
    let mut references = Vec::with_capacity(inputs.len() + 1);
    for (name, data) in inputs {
        references.push(Reference {
            uri: name.clone(),
            digest: base64_encode(&Sha512::digest(data)),
        });
    }
    references.push(Reference {
        uri: "#prop".to_string(),
        digest: prop_digest.to_string(),
    });
    // The SignedInfo we embed is already in canonical form (that is what
    // the Tizen tool produces), so sign exactly these bytes.
    let signed_info = canonical_signed_info(&references);
    let signature64 = base64_encode(&certificate.sign(signed_info.as_bytes()));
    let mut xml = String::new();
    xml.push_str(&format!("<Signature xmlns=\"{DSIG_NS}\" Id=\"{id}\">"));
    xml.push_str(&signed_info);
    xml.push_str(&format!(
        "<SignatureValue>{signature64}</SignatureValue><KeyInfo><X509Data>"
    ));
    for cert in &certificate.chain {
        xml.push_str(&format!(
            "<X509Certificate>{}</X509Certificate>",
            certificate_text(cert.as_der())
        ));
    }
    xml.push_str("</X509Data></KeyInfo>");
    xml.push_str(&canonical_prop_object(id, role));
    xml.push_str("</Signature>");
    xml.into_bytes()
}

fn canonical_signed_info(references: &[Reference]) -> String {
    let mut output = String::new();
    output.push_str(&format!("<SignedInfo xmlns=\"{DSIG_NS}\">"));
    output.push_str(&format!(
        "<CanonicalizationMethod Algorithm=\"{EXC_C14N}\"></CanonicalizationMethod>"
    ));
    output.push_str(&format!(
        "<SignatureMethod Algorithm=\"{RSA_SHA512}\"></SignatureMethod>"
    ));
    for reference in references {
        let uri = if reference.uri == "#prop" {
            // A same-document fragment is XML-DSig syntax, not a file name;
            // percent-encoding '#' would change the URI (%23prop).
            reference.uri.clone()
        } else {
            percent_encode_uri(&reference.uri)
        };
        output.push_str(&format!("<Reference URI=\"{}\">", xml_escape(&uri)));
        if reference.uri == "#prop" {
            output.push_str(&format!(
                "<Transforms><Transform Algorithm=\"{C14N11}\"></Transform></Transforms>"
            ));
        }
        output.push_str(&format!(
            "<DigestMethod Algorithm=\"{SHA512_URI}\"></DigestMethod>\
             <DigestValue>{}</DigestValue></Reference>",
            reference.digest
        ));
    }
    output.push_str("</SignedInfo>");
    output
}

fn canonical_prop_object(id: &str, role: &str) -> String {
    format!(
        "<Object xmlns=\"{DSIG_NS}\" Id=\"prop\"><SignatureProperties \
         xmlns:dsp=\"{DSIG_PROP_NS}\"><SignatureProperty Id=\"profile\" \
         Target=\"#{id}\"><dsp:Profile \
         URI=\"http://www.w3.org/ns/widgets-digsig#profile\"></dsp:Profile>\
         </SignatureProperty><SignatureProperty Id=\"role\" Target=\"#{id}\">\
         <dsp:Role URI=\"http://www.w3.org/ns/widgets-digsig#role-{role}\">\
         </dsp:Role></SignatureProperty><SignatureProperty Id=\"identifier\" \
         Target=\"#{id}\"><dsp:Identifier></dsp:Identifier></SignatureProperty>\
         </SignatureProperties></Object>"
    )
}

fn certificate_text(der: &[u8]) -> String {
    let encoded = base64_encode(der);
    let mut wrapped = String::with_capacity(encoded.len() + encoded.len() / 76 + 4);
    wrapped.push('\n');
    for chunk in encoded.as_bytes().chunks(76) {
        wrapped.push_str(&String::from_utf8_lossy(chunk));
        wrapped.push('\n');
    }
    wrapped
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// RFC 3986 path encoding for a Reference URI. Unreserved characters and
/// `/` stay literal; everything else becomes `%HH`.
fn percent_encode_uri(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            output.push(char::from(byte));
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

fn percent_decode_uri(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = char::from(*bytes.get(index + 1)?).to_digit(16)?;
            let low = char::from(*bytes.get(index + 2)?).to_digit(16)?;
            output.push(u8::try_from(high * 16 + low).ok()?);
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(output).ok()
}

fn base64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn base64_decode(text: &str) -> Result<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .map_err(|e| err(format!("Invalid base64 in signature: {e}")))
}

/// Verify a signed `.wgt` we produced: both signatures reference every
/// original entry plus `#prop` with matching SHA-512 digests, and both
/// `SignatureValue`s verify against the embedded leaf certificate. (Our
/// `SignedInfo` is emitted already canonical, so no XML canonicalisation
/// step is needed to check our own output.)
pub fn validate_signed_wgt(bytes: &[u8]) -> Result<()> {
    let entries = original_entries(bytes)?;
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| err(format!("Signed .wgt is not a readable zip: {e}")))?;
    let mut author = None;
    let mut distributor = None;
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|e| err(format!("Signed .wgt is not a readable zip: {e}")))?;
        let name = entry.name().to_string();
        if name == AUTHOR_SIGNATURE || name == DISTRIBUTOR_SIGNATURE {
            let mut text = String::new();
            entry.read_to_string(&mut text)?;
            if name == AUTHOR_SIGNATURE {
                author = Some(text);
            } else {
                distributor = Some(text);
            }
        }
    }
    let author = author.ok_or_else(|| err("author-signature.xml is missing."))?;
    let distributor = distributor.ok_or_else(|| err("signature1.xml is missing."))?;
    let mut distributor_entries = vec![(AUTHOR_SIGNATURE.to_string(), author.as_bytes().to_vec())];
    distributor_entries.extend(entries.iter().cloned());
    verify_signature(&author, "AuthorSignature", &entries, AUTHOR_PROP_DIGEST)?;
    verify_signature(
        &distributor,
        "DistributorSignature",
        &distributor_entries,
        DISTRIBUTOR_PROP_DIGEST,
    )?;
    Ok(())
}

fn verify_signature(
    signature_xml: &str,
    expected_id: &str,
    entries: &[(String, Vec<u8>)],
    prop_digest: &str,
) -> Result<()> {
    if !signature_xml.contains(&format!("Id=\"{expected_id}\"")) {
        return Err(err(format!("Signature Id is not {expected_id}.")));
    }
    // Reference digests.
    let mut expected: Vec<(String, String)> = entries
        .iter()
        .map(|(name, data)| (name.clone(), base64_encode(&Sha512::digest(data))))
        .collect();
    expected.push(("#prop".to_string(), prop_digest.to_string()));
    let mut found: Vec<(String, String)> = Vec::new();
    let mut rest = signature_xml;
    while let Some(start) = rest.find("<Reference URI=\"") {
        rest = &rest[start + "<Reference URI=\"".len()..];
        let Some(end) = rest.find('"') else { break };
        let uri = &rest[..end];
        let Some(digest_start) = rest.find("<DigestValue>") else {
            break;
        };
        let after = &rest[digest_start + "<DigestValue>".len()..];
        let Some(digest_end) = after.find("</DigestValue>") else {
            break;
        };
        let decoded_uri = if uri == "#prop" {
            uri.to_string()
        } else {
            percent_decode_uri(uri).ok_or_else(|| err(format!("Bad Reference URI '{uri}'.")))?
        };
        found.push((decoded_uri, after[..digest_end].to_string()));
        rest = &after[digest_end..];
    }
    if found != expected {
        return Err(err(format!(
            "{expected_id} references do not match the package entries."
        )));
    }
    // SignatureValue over the embedded canonical SignedInfo.
    let signed_info_start = signature_xml
        .find("<SignedInfo")
        .ok_or_else(|| err("SignedInfo is missing."))?;
    let signed_info_end = signature_xml
        .find("</SignedInfo>")
        .ok_or_else(|| err("SignedInfo is not closed."))?
        + "</SignedInfo>".len();
    let signed_info = &signature_xml[signed_info_start..signed_info_end];
    let value = extract_element(signature_xml, "SignatureValue")?;
    let signature_bytes = base64_decode(&value)?;
    let cert_text = extract_element(signature_xml, "X509Certificate")?;
    let cert_der = base64_decode(&cert_text)?;
    let (_, cert) = parse_x509_certificate(&cert_der)
        .map_err(|e| err(format!("Embedded certificate does not parse: {e}")))?;
    let public_key = rsa::PublicKey::from_public_key_der(cert.public_key().raw)
        .map_err(|e| err(format!("Embedded certificate key is not RSA: {e}")))?;
    let signature = RsaSignature::try_from(signature_bytes.as_slice())
        .map_err(|e| err(format!("SignatureValue is malformed: {e}")))?;
    VerifyingKey::<Sha512>::new(public_key)
        .verify(signed_info.as_bytes(), &signature)
        .map_err(|_| err(format!("{expected_id} SignatureValue does not verify.")))?;
    Ok(())
}

fn extract_element(xml: &str, tag: &str) -> Result<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml
        .find(&open)
        .ok_or_else(|| err(format!("{tag} is missing.")))?
        + open.len();
    let end = xml[start..]
        .find(&close)
        .ok_or_else(|| err(format!("{tag} is not closed.")))?
        + start;
    Ok(xml[start..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test-only self-signed RSA profiles (SAN URI:URN:tizen:deviceid=
    // TESTDUID1234, password "test-password"), generated with openssl:
    //   openssl req -x509 -newkey rsa:2048 -days 36500 -nodes \
    //     -subj "/CN=CDPInterceptor Test <side>" \
    //     -addext "subjectAltName=URI:URN:tizen:deviceid=TESTDUID1234"
    //   openssl pkcs12 -export -passout pass:test-password
    const AUTHOR_P12_B64: &str = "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";
    const DISTRIBUTOR_P12_B64: &str = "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";

    fn fixture(b64: &str) -> Vec<u8> {
        base64_decode(b64).expect("fixture base64")
    }

    fn unsigned_wgt() -> Vec<u8> {
        zip_entries(&[
            (
                "config.xml".to_string(),
                b"<widget xmlns=\"http://www.w3.org/ns/widgets\" \
                  xmlns:tizen=\"http://tizen.org/ns/widgets\" \
                  id=\"AbCdEfGhIj.MyApp\" version=\"1.0.0\">\
                  <tizen:application id=\"AbCdEfGhIj.MyApp\" package=\"AbCdEfGhIj\"/>\
                  <name>My App</name></widget>"
                    .to_vec(),
            ),
            ("index.html".to_string(), b"<!doctype html>".to_vec()),
            ("js/app.js".to_string(), b"console.log('ok');".to_vec()),
        ])
        .expect("zip")
    }

    fn temp_root(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("cdp-tizen-sign-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("temp root");
        root
    }

    #[test]
    fn prop_canonical_digest_matches_tizen_constants() {
        let author = canonical_prop_object("AuthorSignature", "author");
        assert_eq!(
            base64_encode(&Sha512::digest(author.as_bytes())),
            AUTHOR_PROP_DIGEST
        );
        let distributor = canonical_prop_object("DistributorSignature", "distributor");
        assert_eq!(
            base64_encode(&Sha512::digest(distributor.as_bytes())),
            DISTRIBUTOR_PROP_DIGEST
        );
    }

    #[test]
    fn reference_uris_are_percent_encoded_except_prop() {
        let signed_info = canonical_signed_info(&[
            Reference {
                uri: "index page.html".to_string(),
                digest: "AA==".to_string(),
            },
            Reference {
                uri: "#prop".to_string(),
                digest: "BB==".to_string(),
            },
        ]);
        assert!(signed_info.contains("URI=\"index%20page.html\""));
        assert!(signed_info.contains("URI=\"#prop\""));
        assert!(!signed_info.contains("%23prop"));
        assert_eq!(percent_decode_uri("a%20b/c").as_deref(), Some("a b/c"));
    }

    #[test]
    fn profile_name_validation() {
        assert!(validate_profile_name("samsung").is_ok());
        assert!(validate_profile_name("my-profile_1.2").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../escape").is_err());
        assert!(validate_profile_name("a/b").is_err());
        assert!(validate_profile_name(".hidden").is_err());
    }

    #[test]
    fn import_rejects_garbage_and_wrong_password() {
        let root = temp_root("import-bad");
        let author = fixture(AUTHOR_P12_B64);
        let distributor = fixture(DISTRIBUTOR_P12_B64);
        assert!(
            import_profile_in(&root, "p", b"not a p12", "x", &distributor, "test-password")
                .is_err()
        );
        assert!(
            import_profile_in(&root, "p", &author, "wrong", &distributor, "test-password").is_err()
        );
        assert!(list_profiles_in(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn import_sign_verify_and_duid_gate() {
        let root = temp_root("roundtrip");
        let profiles = root.join("profiles");
        let cache = root.join("signed");
        import_profile_in(
            &profiles,
            "test",
            &fixture(AUTHOR_P12_B64),
            "test-password",
            &fixture(DISTRIBUTOR_P12_B64),
            "test-password",
        )
        .expect("import");
        assert_eq!(list_profiles_in(&profiles), vec!["test".to_string()]);

        let wgt = unsigned_wgt();
        let signed =
            sign_wgt_for_device_in(&profiles, &cache, "test", &wgt, "TESTDUID1234").expect("sign");
        validate_signed_wgt(&signed).expect("validate");
        // Signatures come first, then the sorted originals.
        let mut archive = ZipArchive::new(Cursor::new(&signed)).expect("zip");
        let names: Vec<String> = (0..archive.len())
            .map(|i| archive.by_index(i).expect("entry").name().to_string())
            .collect();
        assert_eq!(
            names,
            vec![
                AUTHOR_SIGNATURE,
                DISTRIBUTOR_SIGNATURE,
                "config.xml",
                "index.html",
                "js/app.js"
            ]
        );
        // Second call hits the cache and returns identical bytes.
        let again = sign_wgt_for_device_in(&profiles, &cache, "test", &wgt, "TESTDUID1234")
            .expect("sign cached");
        assert_eq!(signed, again);
        // Re-signing a signed package strips and regenerates signatures.
        let resigned = sign_wgt_for_device_in(&profiles, &cache, "test", &signed, "TESTDUID1234")
            .expect("re-sign");
        validate_signed_wgt(&resigned).expect("validate re-signed");

        // A DUID the distributor cert does not cover is a plain error
        // naming this TV's DUID.
        let error = sign_wgt_for_device_in(&profiles, &cache, "test", &wgt, "OTHERDUID999")
            .expect_err("duid gate");
        assert!(error.to_string().contains("OTHERDUID999"), "{error}");
        assert!(error.to_string().contains("TESTDUID1234"), "{error}");

        delete_profile_in(&profiles, "test").expect("delete");
        assert!(list_profiles_in(&profiles).is_empty());
        assert!(delete_profile_in(&profiles, "test").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tampering_with_an_entry_fails_validation() {
        let root = temp_root("tamper");
        let profiles = root.join("profiles");
        let cache = root.join("signed");
        import_profile_in(
            &profiles,
            "test",
            &fixture(AUTHOR_P12_B64),
            "test-password",
            &fixture(DISTRIBUTOR_P12_B64),
            "test-password",
        )
        .expect("import");
        let signed =
            sign_wgt_for_device_in(&profiles, &cache, "test", &unsigned_wgt(), "TESTDUID1234")
                .expect("sign");
        let mut entries = original_entries(&signed).expect("entries");
        entries[1].1.extend_from_slice(b"tampered");
        let mut with_sigs = Vec::new();
        let mut archive = ZipArchive::new(Cursor::new(&signed)).expect("zip");
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).expect("entry");
            let name = entry.name().to_string();
            if is_signature_entry(&name) {
                let mut data = Vec::new();
                entry.read_to_end(&mut data).expect("read");
                with_sigs.push((name, data));
            }
        }
        with_sigs.extend(entries);
        let tampered = zip_entries(&with_sigs).expect("zip");
        assert!(validate_signed_wgt(&tampered).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
