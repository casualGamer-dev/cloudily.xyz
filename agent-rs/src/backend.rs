//! Outbound calls to the cloudily platform backend (port of the `api` / `enroll` / `_fetch` / `upload` parts of cloudboot/agent.py).
//! The agent is a CLIENT only: it never listens. It enrolls once, then polls for config and signed commands, pushes counts-only telemetry,
//! asks the backend to sign its Soroban transactions (the backend holds the node's wallet) and stores / fetches content-addressed artifacts.

use std::{
    fs,
    io::Read,
    path::Path,
    sync::Once,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use reqwest::{blocking::Client, redirect::Policy, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::stellar::{hex, unhex, verify, Res, Signer};

/// What `POST /v1/enroll` returns; saved as agent.json (same file as the Python agent, so either agent can run from one home).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Enrollment {
    pub node_id: String,
    pub api_key: String,
    pub address: String,
    pub backend_url: String,
    pub contract_id: String,
    pub rpc_url: String,
    #[serde(default)]
    pub testnet: bool,
    pub platform_pubkey: String,
    #[serde(default)]
    pub name: String,
}

static TLS: Once = Once::new();

/// TLS with the pure-Rust crypto provider and the bundled web PKI roots (no C code, no system certificate store needed).
fn install_tls() {
    TLS.call_once(|| {
        let _ = rustls::crypto::CryptoProvider::install_default(rustls_rustcrypto::provider());
    });
}

fn client() -> Res<Client> {
    install_tls();
    Ok(Client::builder().use_rustls_tls().redirect(Policy::none()).timeout(Duration::from_secs(30)).build()?)
}

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Enroll with a one-time token from the dashboard and write `<home>/agent.json` (owner-only on Unix).
pub fn enroll(backend: &str, token: &str, name: &str, home: &Path) -> Res<Enrollment> {
    let r = client()?.post(format!("{}/v1/enroll", backend.trim_end_matches('/'))).timeout(Duration::from_secs(120)).json(&json!({"token": token, "name": name})).send()?;
    if !r.status().is_success() {
        return Err(format!("enroll failed: {} {}", r.status(), r.text().unwrap_or_default()).into());
    }
    let mut rec: Enrollment = r.json()?;
    rec.name = name.into();
    fs::create_dir_all(home)?;
    let f = home.join("agent.json");
    fs::write(&f, serde_json::to_vec(&rec)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&f, fs::Permissions::from_mode(0o600));
    }
    println!("enrolled as {name}; wallet {}; saved {}", rec.address, f.display());
    Ok(rec)
}

pub fn load_enrollment(home: &Path) -> Res<Enrollment> {
    let f = home.join("agent.json");
    let b = fs::read(&f).map_err(|_| format!("not enrolled: run `cloudily-agent enroll --token <token from the dashboard>` first ({} missing)", f.display()))?;
    Ok(serde_json::from_slice(&b)?)
}

pub struct Backend {
    pub rec: Enrollment,
    http: Client,
}

impl Backend {
    pub fn new(rec: Enrollment) -> Res<Backend> {
        Ok(Backend { rec, http: client()? })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.rec.backend_url, path)
    }

    fn call(&self, method: reqwest::Method, path: &str, timeout: u64) -> reqwest::blocking::RequestBuilder {
        self.http.request(method, self.url(path)).timeout(Duration::from_secs(timeout)).bearer_auth(&self.rec.api_key)
    }

    fn ok(r: reqwest::blocking::Response) -> Res<reqwest::blocking::Response> {
        if r.status().is_success() {
            Ok(r)
        } else {
            Err(format!("backend returned {}", r.status()).into())
        }
    }

    /// `{"config": {...}, "commands": [...]}`: settings pushed from the dashboard plus signed commands waiting for this node.
    pub fn config(&self) -> Res<Value> {
        Ok(Self::ok(self.call(reqwest::Method::GET, "/v1/config", 30).send()?)?.json()?)
    }

    pub fn ack(&self, command_id: &str) -> Res<()> {
        Self::ok(self.call(reqwest::Method::POST, &format!("/v1/commands/{command_id}/ack"), 30).send()?)?;
        Ok(())
    }

    /// Counts only; the backend drops any key it does not know.
    pub fn telemetry(&self, status: &Value, events: &[Value]) -> Res<()> {
        Self::ok(self.call(reqwest::Method::POST, "/v1/telemetry", 30).json(&json!({"status": status, "events": events})).send()?)?;
        Ok(())
    }

    /// Tell the dashboard a rule is proposed (or, in auto mode, already enforced). Returns `{"id", "state"}`; state is pending, active or ignored.
    pub fn propose_rule(&self, target: &str, source: &str, reason: &str, ttl_sec: u64) -> Res<Value> {
        let body = json!({"kind": "block", "target": target, "source": source, "reason": reason, "ttl_sec": ttl_sec.clamp(60, 604_800)});
        Ok(Self::ok(self.call(reqwest::Method::POST, "/v1/rules", 30).json(&body).send()?)?.json()?)
    }

    /// A rule ended on this side: its own timer ran out (`expired`) or the firewall refused it (`failed`).
    pub fn report_rule(&self, id: &str, state: &str) -> Res<()> {
        Self::ok(self.call(reqwest::Method::POST, &format!("/v1/rules/{id}/report"), 30).json(&json!({"state": state})).send()?)?;
        Ok(())
    }

    /// The newest release this node is offered (`{"none":true}` or `{version, manifest, signature, url, eligible}`).
    pub fn release_latest(&self, arch: &str) -> Res<Value> {
        Ok(Self::ok(self.call(reqwest::Method::GET, &format!("/v1/releases/latest?arch={arch}"), 30).send()?)?.json()?)
    }

    /// One specific release (an administrator's "update now").
    pub fn release_one(&self, version: &str, arch: &str) -> Res<Value> {
        Ok(Self::ok(self.call(reqwest::Method::GET, &format!("/v1/releases/{version}?arch={arch}"), 30).send()?)?.json()?)
    }

    /// Download a release binary: only from this platform's own release path, never more than `limit` bytes.
    pub fn download_release(&self, url: &str, limit: usize) -> Res<Vec<u8>> {
        if !url.starts_with(&format!("{}/dl/releases/", self.rec.backend_url)) {
            return Err("release URL is not on the platform".into());
        }
        let r = Self::ok(self.http.get(url).timeout(Duration::from_secs(300)).send()?)?;
        let mut body = Vec::new();
        r.take(limit as u64 + 1).read_to_end(&mut body)?;
        if body.len() > limit {
            return Err("release file larger than the signed size".into());
        }
        Ok(body)
    }

    fn signature(r: reqwest::blocking::Response) -> Res<[u8; 64]> {
        let v: Value = Self::ok(r)?.json()?;
        unhex(v["signature"].as_str().ok_or("no signature in the reply")?)?.try_into().map_err(|_| "signature is not 64 bytes".into())
    }

    pub fn sign_tx(&self, envelope_b64: &str) -> Res<[u8; 64]> {
        Self::signature(self.call(reqwest::Method::POST, "/v1/sign", 30).json(&json!({"tx_xdr": envelope_b64})).send()?)
    }

    pub fn sign_message(&self, message: &[u8]) -> Res<[u8; 64]> {
        Self::signature(self.call(reqwest::Method::POST, "/v1/sign-message", 30).json(&json!({"message": String::from_utf8_lossy(message)})).send()?)
    }

    /// Store content-addressed bytes on the platform; returns the URL that goes on the chain next to the sha256.
    pub fn upload(&self, data: &[u8]) -> Res<String> {
        let v: Value = Self::ok(self.call(reqwest::Method::PUT, &format!("/v1/artifacts/{}", sha256_hex(data)), 60).body(data.to_vec()).send()?)?.json()?;
        Ok(v["url"].as_str().ok_or("no url in the reply")?.to_string())
    }

    /// Peer data is untrusted. It may only come from OUR backend's artifact store (scheme, host and port pinned), with no redirects,
    /// a size cap, and a sha256 that must match the digest on the chain.
    pub fn fetch(&self, uri: &str, want_hex: &str, limit: usize) -> Res<Vec<u8>> {
        let (u, b) = (Url::parse(uri)?, Url::parse(&self.rec.backend_url)?);
        if u.scheme() != b.scheme() || u.host_str() != b.host_str() || u.port_or_known_default() != b.port_or_known_default() || !u.path().starts_with("/v1/artifacts/") {
            return Err("uri is not on the platform artifact store".into());
        }
        let r = Self::ok(self.http.get(u).timeout(Duration::from_secs(10)).bearer_auth(&self.rec.api_key).send()?)?;
        let mut body = Vec::new();
        r.take(limit as u64 + 1).read_to_end(&mut body)?;
        if body.len() > limit {
            return Err("payload too large".into());
        }
        if sha256_hex(&body) != want_hex {
            return Err("hash mismatch".into());
        }
        Ok(body)
    }
}

/// Signs through the platform backend, which holds the node's wallet: the node never sees a key.
pub struct RemoteSigner {
    pub address: String,
    pub backend: std::sync::Arc<Backend>,
}

impl Signer for RemoteSigner {
    fn address(&self) -> &str {
        &self.address
    }

    fn sign_tx(&self, envelope_b64: &str) -> Res<[u8; 64]> {
        self.backend.sign_tx(envelope_b64)
    }

    fn sign_message(&self, message: &[u8]) -> Res<[u8; 64]> {
        self.backend.sign_message(message)
    }
}

// ---------------------------------------------------------------- signed commands

/// Python's `json.dumps(v, sort_keys=True, separators=(',', ':'))` (ensure_ascii on): the platform signs this exact text.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => out.push_str(&i.to_string()),
            (_, Some(u)) => out.push_str(&u.to_string()),
            _ => out.push_str(&py_float(n.as_f64().unwrap_or(0.0))),
        },
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort(); // Python sorts by code point; for UTF-8 strings byte order is the same order
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_canonical(&m[k], out);
            }
            out.push('}');
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Python's repr(float): shortest round-trip digits, fixed notation for exponents in [-4, 16), otherwise `1.5e-07` / `1e+16`.
pub fn py_float(f: f64) -> String {
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    let sci = format!("{:e}", f.abs());
    let (mant, exp) = sci.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let sign = if f < 0.0 { "-" } else { "" };
    if (-4..16).contains(&exp) {
        if exp >= 0 {
            let int_len = exp as usize + 1;
            let padded = format!("{digits:0<int_len$}");
            let (i, frac) = padded.split_at(int_len);
            format!("{sign}{i}.{}", if frac.is_empty() { "0" } else { frac })
        } else {
            format!("{sign}0.{}{digits}", "0".repeat((-exp - 1) as usize))
        }
    } else {
        let m = if digits.len() > 1 { format!("{}.{}", &digits[..1], &digits[1..]) } else { digits };
        format!("{sign}{m}e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs())
    }
}

/// A command from the dashboard is acted on only if the platform key pinned at enrollment signed exactly this text and it has not expired.
pub fn verify_command(c: &Value, node_id: &str, platform_pubkey: &str, now_secs: f64) -> bool {
    let (Some(id), Some(kind), Some(expires), Some(sig)) = (c["id"].as_str(), c["kind"].as_str(), c["expires"].as_i64(), c["signature"].as_str()) else { return false };
    let msg = format!("{id}:{node_id}:{kind}:{}:{expires}", canonical_json(&c["params"]));
    unhex(sig).map_or(false, |s| verify(platform_pubkey, msg.as_bytes(), &s)) && expires as f64 > now_secs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn golden() -> Value {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/golden/rust/commands.json");
        serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
    }

    #[test]
    fn canonical_json_matches_python_byte_for_byte() {
        let g = golden();
        for c in g["commands"].as_array().unwrap() {
            let msg = format!("{}:{}:{}:{}:{}", c["id"].as_str().unwrap(), g["node_id"].as_str().unwrap(), c["kind"].as_str().unwrap(), canonical_json(&c["params"]), c["expires"]);
            assert_eq!(msg, c["message"].as_str().unwrap());
        }
    }

    #[test]
    fn python_float_formatting() {
        for (f, want) in [(5.0, "5.0"), (0.1, "0.1"), (1.5e-7, "1.5e-07"), (123456789.125, "123456789.125"), (1e16, "1e+16"), (1.5e16, "1.5e+16"), (1e15, "1000000000000000.0"),
                          (0.0001, "0.0001"), (0.00001, "1e-05"), (-2.5, "-2.5"), (100.0, "100.0"), (1e22, "1e+22"), (123456789012345680.0, "1.2345678901234568e+17")] {
            assert_eq!(py_float(f), want, "{f}");
        }
    }

    #[test]
    fn signed_commands_verify_and_tampering_or_expiry_do_not() {
        let g = golden();
        let (pk, node) = (g["platform_pubkey"].as_str().unwrap(), g["node_id"].as_str().unwrap());
        for c in g["commands"].as_array().unwrap() {
            assert!(verify_command(c, node, pk, 1_800_000_000.0), "{}", c["id"]);
            assert!(!verify_command(c, node, pk, 2_000_000_000.0), "expired commands are refused");
            assert!(!verify_command(c, "other-node", pk, 1_800_000_000.0), "a command for another node is refused");
        }
        assert!(!verify_command(&g["tampered"], node, pk, 1_800_000_000.0), "changed params break the signature");
        let other = crate::stellar::LocalSigner::new([9; 32], crate::stellar::TESTNET_PASSPHRASE);
        assert!(!verify_command(&g["commands"][0], node, crate::stellar::Signer::address(&other), 1_800_000_000.0), "wrong platform key");
        assert!(!verify_command(&json!({"id": "x"}), node, pk, 0.0));
    }
}
