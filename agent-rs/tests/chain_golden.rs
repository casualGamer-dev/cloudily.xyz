//! The Rust chain client must reproduce the Python SDK byte for byte: unsigned transaction, assembled transaction (Soroban data, auth, resource
//! fee), signature, hash, and the decoded results of every read. Fixtures: tests/golden/rust/chain.json (ai/make_golden_chain.py, real testnet simulations).

use std::{fs, path::PathBuf};

use cloudily_agent::stellar::{self as st, Arg, LocalSigner, Signer, Sim};
use serde_json::{json, Value};
use stellar_xdr::{Limits, ReadXdr, ScVal};

fn golden() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/golden/rust/chain.json");
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}

fn args(v: &Value) -> Vec<Arg> {
    v.as_array().unwrap().iter().map(|a| {
        let (kind, val) = (a[0].as_str().unwrap(), &a[1]);
        match kind {
            "address" => Arg::Address(val.as_str().unwrap().into()),
            "string" => Arg::Str(val.as_str().unwrap().into()),
            "u32" => Arg::U32(val.as_u64().unwrap() as u32),
            "bytes" => Arg::Bytes(st::unhex(val.as_str().unwrap()).unwrap()),
            k => panic!("unknown arg kind {k}"),
        }
    }).collect()
}

fn build(g: &Value, c: &Value) -> stellar_xdr::Transaction {
    st::build_invoke(g["source"].as_str().unwrap(), g["sequence"].as_i64().unwrap(), g["contract"].as_str().unwrap(), c["fn"].as_str().unwrap(), &args(&c["args"]), g["time_max"].as_u64().unwrap()).unwrap()
}

#[test]
fn unsigned_transactions_match_the_python_sdk() {
    let g = golden();
    for c in g["cases"].as_array().unwrap() {
        let tx = build(&g, c);
        assert_eq!(st::envelope_b64(&tx, vec![]).unwrap(), c["built_xdr"].as_str().unwrap(), "{}", c["fn"]);
    }
}

#[test]
fn assembled_and_signed_writes_match_the_python_sdk() {
    let g = golden();
    let passphrase = g["passphrase"].as_str().unwrap();
    let seed: [u8; 32] = st::unhex(g["test_key_seed_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let signer = LocalSigner::new(seed, passphrase);
    assert_eq!(signer.address(), g["test_key_public"].as_str().unwrap());
    let mut writes = 0;
    for c in g["cases"].as_array().unwrap().iter().filter(|c| c["write"] == true) {
        writes += 1;
        let sim = Sim::from_json(&c["sim"]);
        assert!(sim.error.is_none() && sim.min_resource_fee > 0 && !sim.auth.is_empty());
        let tx = st::assemble(build(&g, c), &sim).unwrap();
        let unsigned = st::envelope_b64(&tx, vec![]).unwrap();
        // what Python sends the backend to sign: the assembled envelope with no signatures; the SDK's signed_xdr adds one
        let sig = signer.sign_tx(&unsigned).unwrap();
        let signed = st::envelope_b64(&tx, vec![st::decorated(signer.address(), sig).unwrap()]).unwrap();
        assert_eq!(signed, c["signed_xdr"].as_str().unwrap(), "{}: assembled + signed envelope differs from the Python SDK", c["fn"]);
        assert_eq!(st::hex(&st::tx_hash(&tx, passphrase).unwrap()), c["tx_hash"].as_str().unwrap());
    }
    assert!(writes >= 1);
}

fn decode(c: &Value) -> Option<ScVal> {
    c["result_xdr"].as_str().map(|r| ScVal::from_xdr_base64(r, Limits::none()).unwrap())
}

#[test]
fn read_results_decode_like_python() {
    let g = golden();
    for c in g["cases"].as_array().unwrap().iter().filter(|c| c["write"] == false) {
        let (name, v, native) = (c["fn"].as_str().unwrap(), decode(c), &c["native"]);
        match name {
            "count" | "get_round" => assert_eq!(v.as_ref().and_then(st::sc_to_u64), native.as_u64(), "{name}"),
            "get_admin" => assert_eq!(v.as_ref().and_then(st::sc_to_address).map(Value::from).unwrap_or(Value::Null), *native, "{name}"),
            "list" => {
                let got = st::parse_threats(v.as_ref().unwrap());
                let want = native.as_array().unwrap();
                assert_eq!(got.len(), want.len());
                assert!(!got.is_empty(), "the testnet contract should hold reports");
                for (t, w) in got.iter().zip(want) {
                    let t = serde_json::to_value(t).unwrap();
                    for k in t.as_object().unwrap().keys() {
                        assert_eq!(t[k], w[k], "list field {k}");
                    }
                }
            }
            "get_submissions" | "get_current_model" => {
                let got = v.as_ref().map(st::parse_updates).unwrap_or_default();
                let want = native.as_array().cloned().unwrap_or_default();
                assert_eq!(got.len(), want.len(), "{name}");
                for (u, w) in got.iter().zip(&want) {
                    let u = serde_json::to_value(u).unwrap();
                    for k in u.as_object().unwrap().keys() {
                        assert_eq!(u[k], w[k], "{name} field {k}");
                    }
                }
            }
            other => panic!("unexpected case {other}"),
        }
    }
}

#[test]
fn model_update_verification_accepts_only_the_admins_valid_signature() {
    let pass = st::TESTNET_PASSPHRASE;
    let a = LocalSigner::new([1; 32], pass);
    let other = LocalSigner::new([2; 32], pass);
    let (round, hash, uri) = (7u32, "ab".repeat(32), format!("http://x/v1/artifacts/{}", "ab".repeat(32)));
    let sig = a.sign_message(format!("{round}:{hash}:{uri}").as_bytes()).unwrap();
    let m = st::ModelUpdate { contributor: a.address().into(), round, model_hash: hash.clone(), model_uri: uri.clone(), signature: st::hex(&sig), sample_count: 1, submitted_at: 0 };
    assert!(st::verify_model_update(&m, Some(a.address())) && st::verify_model_update(&m, None));
    assert!(!st::verify_model_update(&m, Some(other.address())), "a valid signature from a non-admin proves nothing");
    let mut tampered = m.clone();
    tampered.model_uri = "http://evil/x".into();
    assert!(!st::verify_model_update(&tampered, Some(a.address())));
    let _ = json!(null);
}
