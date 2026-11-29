//! The signed rule set the dashboard controls (backend/rules.py `build_ruleset`): mode, kill switch, allowlist and the ACTIVE rules.
//!
//! The platform key pinned at enrollment signs `ruleset:<node_id>:<seq>:<canonical body>`. A document is acted on only if the signature
//! verifies for THIS node and its sequence number is not older than the last one applied (a replayed old document is refused).
//! Everything not in the document is removed from the kernel: pending, disabled and finished rules are simply absent.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};

use crate::backend::canonical_json;
use crate::defense::{RateKind, RateSpec};
use crate::stellar::{unhex, verify};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Detect and log only.
    Off,
    /// The agent proposes; a person approves in the dashboard.
    Approve,
    /// Enforce at once; every rule stays visible and revocable.
    Auto,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "off" => Some(Mode::Off),
            "approve" => Some(Mode::Approve),
            "auto" => Some(Mode::Auto),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Approve => "approve",
            Mode::Auto => "auto",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRule {
    pub id: String,
    pub target: String,
    /// Epoch seconds; 0 = no expiry.
    pub expires: i64,
}

#[derive(Clone, Debug)]
pub struct RuleSet {
    pub seq: i64,
    pub mode: Mode,
    pub kill: bool,
    pub allow: Vec<String>,
    pub blocks: Vec<BlockRule>,
    pub ratelimits: Vec<RateSpec>,
}

fn rate_spec(id: &str, params: &Value) -> Option<RateSpec> {
    let int = |k: &str| params[k].as_u64();
    let kind = match params["match"].as_str()? {
        "syn" => RateKind::Syn,
        "new" => RateKind::New,
        "udp" => RateKind::Udp,
        "icmp" => RateKind::Icmp,
        "conn" => RateKind::Conn,
        _ => return None,
    };
    let port = match params.get("port") {
        Some(p) => Some(u16::try_from(p.as_u64()?).ok().filter(|p| *p > 0)?),
        None => None,
    };
    let (rate, max) = (int("rate").unwrap_or(0), int("max").unwrap_or(0));
    if (kind == RateKind::Conn && max == 0) || (kind != RateKind::Conn && rate == 0) {
        return None;
    }
    Some(RateSpec { id: id.to_string(), kind, port, rate, burst: int("burst").unwrap_or(rate * 2).max(1), max })
}

/// Verify and parse. None if the signature is wrong, the document is for another node, or it is malformed.
pub fn verify_ruleset(v: &Value, node_id: &str, platform_pubkey: &str) -> Option<RuleSet> {
    let seq = v["seq"].as_i64()?;
    let body = json!({"mode": v["mode"], "kill": v["kill"], "allow": v["allow"], "rules": v["rules"]});
    let msg = format!("ruleset:{node_id}:{seq}:{}", canonical_json(&body));
    let sig = unhex(v["signature"].as_str()?).ok()?;
    if !verify(platform_pubkey, msg.as_bytes(), &sig) {
        return None;
    }
    let allow = v["allow"].as_array()?.iter().filter_map(|a| a.as_str().map(String::from)).collect();
    let (mut blocks, mut ratelimits) = (Vec::new(), Vec::new());
    for r in v["rules"].as_array()? {
        let (id, target) = (r["id"].as_str()?, r["target"].as_str()?);
        match r["kind"].as_str()? {
            "block" => blocks.push(BlockRule { id: id.to_string(), target: target.to_string(), expires: r["expires"].as_i64().unwrap_or(0) }),
            "ratelimit" => ratelimits.extend(rate_spec(id, &r["params"])), // a rule we cannot understand is skipped, never half-applied
            _ => {}
        }
    }
    Some(RuleSet { seq, mode: Mode::parse(v["mode"].as_str()?)?, kill: v["kill"].as_bool()?, allow, blocks, ratelimits })
}

/// What to change in the kernel so it matches the signed set. `active` = targets blocked right now; `managed` = target -> rule id for blocks the
/// backend knows about. Only managed blocks are ever removed because a rule left the set: a block whose proposal has not reached the backend yet
/// (or one adopted after a crash) is the agent's own and ends by its own timer.
pub fn plan_blocks<'a>(desired: &'a [BlockRule], active: &HashSet<String>, managed: &HashMap<String, String>) -> (Vec<&'a BlockRule>, Vec<String>) {
    let want: HashSet<&str> = desired.iter().map(|b| b.target.as_str()).collect();
    let add = desired.iter().filter(|b| !active.contains(&b.target)).collect();
    let mut remove: Vec<String> = managed.keys().filter(|t| !want.contains(t.as_str())).cloned().collect();
    remove.sort();
    (add, remove)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    fn golden() -> Value {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/golden/rust/ruleset.json");
        serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
    }

    #[test]
    fn python_signed_documents_verify_and_parse() {
        let g = golden();
        let (pk, node) = (g["platform_pubkey"].as_str().unwrap(), g["node_id"].as_str().unwrap());
        for (name, d) in g["docs"].as_object().unwrap() {
            // the canonical text we rebuild must be the exact text Python signed
            let body = json!({"mode": d["mode"], "kill": d["kill"], "allow": d["allow"], "rules": d["rules"]});
            assert_eq!(format!("ruleset:{node}:{}:{}", d["seq"], canonical_json(&body)), d["message"].as_str().unwrap(), "{name}");
            assert!(verify_ruleset(d, node, pk).is_some(), "{name}");
        }
        let n = verify_ruleset(&g["docs"]["normal"], node, pk).unwrap();
        assert_eq!((n.mode, n.kill, n.seq), (Mode::Auto, false, 1_795_000_000_123));
        assert_eq!(n.blocks.iter().map(|b| b.target.as_str()).collect::<Vec<_>>(), ["203.0.113.5", "198.51.100.0/24"]);
        assert_eq!(n.allow, ["192.0.2.0/24", "203.0.113.200/32"]);
        assert_eq!(n.ratelimits.len(), 2);
        assert_eq!((n.ratelimits[0].kind, n.ratelimits[0].port, n.ratelimits[0].rate, n.ratelimits[0].burst), (RateKind::Syn, Some(22), 10, 20));
        assert_eq!((n.ratelimits[1].kind, n.ratelimits[1].max), (RateKind::Conn, 200));
        let k = verify_ruleset(&g["docs"]["kill"], node, pk).unwrap();
        assert!(k.kill && k.mode == Mode::Off && k.blocks.is_empty());
    }

    #[test]
    fn tampering_another_node_or_another_key_is_refused() {
        let g = golden();
        let (pk, node) = (g["platform_pubkey"].as_str().unwrap(), g["node_id"].as_str().unwrap());
        assert!(verify_ruleset(&g["tampered"], node, pk).is_none(), "a removed rule breaks the signature");
        assert!(verify_ruleset(&g["docs"]["normal"], "other-node", pk).is_none(), "a document for another node");
        let mut d = g["docs"]["kill"].clone();
        d["kill"] = json!(false);
        assert!(verify_ruleset(&d, node, pk).is_none(), "flipping the kill switch breaks the signature");
        d = g["docs"]["normal"].clone();
        d["seq"] = json!(1);
        assert!(verify_ruleset(&d, node, pk).is_none(), "a changed sequence number breaks the signature");
        let other = crate::stellar::LocalSigner::new([9; 32], crate::stellar::TESTNET_PASSPHRASE);
        assert!(verify_ruleset(&g["docs"]["normal"], node, crate::stellar::Signer::address(&other)).is_none(), "wrong platform key");
        assert!(verify_ruleset(&json!({"seq": 1}), node, pk).is_none());
    }

    #[test]
    fn rate_params_are_validated() {
        assert!(rate_spec("a", &json!({"match": "syn", "rate": 10})).is_some());
        assert_eq!(rate_spec("a", &json!({"match": "syn", "rate": 10})).unwrap().burst, 20, "burst defaults to twice the rate");
        for bad in [json!({"match": "syn"}), json!({"match": "bogus", "rate": 1}), json!({"match": "conn", "rate": 5}), json!({"match": "syn", "rate": 5, "port": 70000}), json!({"match": "syn", "rate": 5, "port": 0})] {
            assert!(rate_spec("a", &bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_plan_adds_what_is_missing_and_removes_only_managed_blocks() {
        let b = |id: &str, t: &str| BlockRule { id: id.into(), target: t.into(), expires: 0 };
        let desired = vec![b("r1", "203.0.113.5"), b("r2", "198.51.100.0/24")];
        let active: HashSet<String> = ["203.0.113.5", "203.0.113.99", "192.0.2.1"].iter().map(|s| s.to_string()).collect();
        let managed: HashMap<String, String> = [("203.0.113.5", "r1"), ("203.0.113.99", "r9")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        let (add, remove) = plan_blocks(&desired, &active, &managed);
        assert_eq!(add.iter().map(|b| b.id.as_str()).collect::<Vec<_>>(), ["r2"], "only the missing one is added");
        assert_eq!(remove, ["203.0.113.99"], "a managed block that left the set is removed; the unmanaged 192.0.2.1 is left alone");
        let (add, remove) = plan_blocks(&[], &active, &managed);
        assert!(add.is_empty() && remove == ["203.0.113.5", "203.0.113.99"], "an empty set removes every managed block");
    }
}
