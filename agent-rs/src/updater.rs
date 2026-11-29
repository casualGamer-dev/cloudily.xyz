//! Signed self-update. A release is a JSON manifest (version, channel, per-architecture sha256 and size) signed with the release key (ed25519);
//! the public half is compiled into the agent. Nothing is installed unless the signature, the hash, the architecture and the version all check out,
//! and a release that is not NEWER than the running one is refused (a replayed old signed manifest cannot downgrade a node).
//!
//! Under systemd the unprivileged agent only DOWNLOADS and STAGES; a root `ExecStartPre` step installs the staged file after the already-installed,
//! root-owned binary has verified it (`cloudily-agent verify-update`), so a compromised agent process cannot make root run unsigned code.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::stellar::{hex, unhex};

/// The release public key (32 bytes, hex), compiled in from `packaging/release-pubkey.hex`.
pub const RELEASE_PUBKEY_HEX: &str = include_str!("../../packaging/release-pubkey.hex");

/// The running version. `CLOUDILY_RELEASE_VERSION` at build time overrides Cargo's (how test releases are made).
pub const VERSION: &str = match option_env!("CLOUDILY_RELEASE_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

/// Test-only: a binary built with `CLOUDILY_TEST_CRASH` set exits at start, to prove the rollback. Never set in a real release build.
pub const TEST_CRASH: bool = option_env!("CLOUDILY_TEST_CRASH").is_some();

const MAX_BINARY: u64 = 64 << 20;

pub fn arch() -> &'static str {
    if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" }
}

#[derive(Clone, Debug)]
pub struct Binary {
    pub sha256: String,
    pub size: u64,
    pub file: String,
}

#[derive(Clone, Debug)]
pub struct Manifest {
    pub version: String,
    pub channel: String,
    pub binaries: HashMap<String, Binary>,
}

/// `1.2.3` (an optional `-suffix` is ignored) as numbers; None if it is not that shape.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    let r = (it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(r)
}

/// True only if `candidate` is strictly newer than `current`; anything unparsable is not newer.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    matches!((parse_version(candidate), parse_version(current)), (Some(a), Some(b)) if a > b)
}

/// The signature is over the exact manifest TEXT. Returns the parsed manifest only if it verifies against `pubkey_hex`.
pub fn verify_manifest(manifest: &str, sig_hex: &str, pubkey_hex: &str) -> Option<Manifest> {
    let pk: [u8; 32] = unhex(pubkey_hex.trim()).ok()?.try_into().ok()?;
    let sig: [u8; 64] = unhex(sig_hex.trim()).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&pk).ok()?.verify(manifest.as_bytes(), &Signature::from_bytes(&sig)).ok()?;
    let v: Value = serde_json::from_str(manifest).ok()?;
    let mut binaries = HashMap::new();
    for (arch, b) in v["binaries"].as_object()? {
        binaries.insert(arch.clone(), Binary { sha256: b["sha256"].as_str()?.to_string(), size: b["size"].as_u64()?, file: b["file"].as_str()?.to_string() });
    }
    let version = v["version"].as_str()?.to_string();
    parse_version(&version)?;
    Some(Manifest { version, channel: v["channel"].as_str()?.to_string(), binaries })
}

/// Everything that must hold before a staged file may replace the running binary.
pub fn check_staged(file: &[u8], m: &Manifest, current: &str) -> Result<(), String> {
    let b = m.binaries.get(arch()).ok_or_else(|| format!("release {} has no {} build", m.version, arch()))?;
    if !is_newer(&m.version, current) {
        return Err(format!("release {} is not newer than {current} (downgrades are refused)", m.version));
    }
    if file.len() as u64 != b.size || b.size > MAX_BINARY {
        return Err(format!("size {} does not match the manifest ({})", file.len(), b.size));
    }
    let got = hex(&Sha256::digest(file));
    if !got.eq_ignore_ascii_case(&b.sha256) {
        return Err("sha256 does not match the signed manifest".into());
    }
    if !file.starts_with(b"\x7fELF") {
        return Err("not an ELF executable".into());
    }
    Ok(())
}

/// `cloudily-agent verify-update <staged> <manifest> <signature>`: the root-side gate. Ok(version) only if the staged file is a validly signed, newer build.
pub fn verify_update_files(staged: &Path, manifest: &Path, sig: &Path, current: &str) -> Result<String, String> {
    let text = fs::read_to_string(manifest).map_err(|e| format!("manifest: {e}"))?;
    let sig = fs::read_to_string(sig).map_err(|e| format!("signature: {e}"))?;
    let m = verify_manifest(&text, &sig, RELEASE_PUBKEY_HEX).ok_or("the manifest signature is not valid for the release key built into this agent")?;
    let file = fs::read(staged).map_err(|e| format!("staged file: {e}"))?;
    check_staged(&file, &m, current)?;
    Ok(m.version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn golden() -> Value {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/golden/rust/release.json");
        serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
    }

    #[test]
    fn versions_compare_numerically_and_junk_is_never_newer() {
        assert!(is_newer("0.2.0", "0.1.9") && is_newer("0.10.0", "0.9.9") && is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("0.1.0", "0.1.0") && !is_newer("0.1.0", "0.2.0"));
        assert!(!is_newer("garbage", "0.1.0") && !is_newer("0.2.0", "garbage") && !is_newer("1.2", "0.1.0") && !is_newer("1.2.3.4", "0.1.0"));
        assert_eq!(parse_version("1.2.3-beta+5"), Some((1, 2, 3)));
    }

    #[test]
    fn the_compiled_in_release_key_is_a_valid_ed25519_key() {
        let pk: [u8; 32] = unhex(RELEASE_PUBKEY_HEX.trim()).unwrap().try_into().unwrap();
        assert!(VerifyingKey::from_bytes(&pk).is_ok());
    }

    #[test]
    fn python_signed_manifests_verify_and_tampering_does_not() {
        let g = golden();
        let (pk, m, sig) = (g["pubkey"].as_str().unwrap(), g["manifest"].as_str().unwrap(), g["signature"].as_str().unwrap());
        let parsed = verify_manifest(m, sig, pk).expect("a valid signature verifies");
        assert_eq!((parsed.version.as_str(), parsed.channel.as_str()), ("0.2.0", "stable"));
        assert_eq!(parsed.binaries["x86_64"].size, 14);
        assert!(verify_manifest(&m.replace("0.2.0", "9.9.9"), sig, pk).is_none(), "a changed manifest breaks the signature");
        assert!(verify_manifest(m, &sig.replace(&sig[..4], "0000"), pk).is_none(), "a changed signature fails");
        let other = "00".repeat(32);
        assert!(verify_manifest(m, sig, &other).is_none(), "the wrong key fails");
        assert!(verify_manifest(m, "zz", pk).is_none() && verify_manifest(m, sig, "short").is_none());
    }

    #[test]
    fn a_staged_file_must_match_size_hash_version_and_be_an_elf() {
        let g = golden();
        let m = verify_manifest(g["manifest"].as_str().unwrap(), g["signature"].as_str().unwrap(), g["pubkey"].as_str().unwrap()).unwrap();
        let good = g["binary_x86_64_hex"].as_str().map(|h| unhex(h).unwrap()).unwrap();
        if arch() == "x86_64" {
            assert_eq!(check_staged(&good, &m, "0.1.0"), Ok(()));
            assert!(check_staged(&good, &m, "0.2.0").unwrap_err().contains("not newer"), "same version refused");
            assert!(check_staged(&good, &m, "0.3.0").unwrap_err().contains("downgrades"), "a replayed older release refused");
            let mut bad = good.clone();
            bad[8] ^= 1;
            assert!(check_staged(&bad, &m, "0.1.0").unwrap_err().contains("sha256"));
            assert!(check_staged(&good[..10], &m, "0.1.0").unwrap_err().contains("size"));
        }
        let mut m2 = m.clone();
        m2.binaries.clear();
        assert!(check_staged(&good, &m2, "0.1.0").unwrap_err().contains("no "), "no build for this architecture");
    }
}
