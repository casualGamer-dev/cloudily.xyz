//! Stellar / Soroban client for the ThreatShare contract (port of cloudboot/chain.py).
//!
//! Reads are free simulations; writes are simulated first (that adds the footprint, resource fee and auth entries a Soroban transaction needs),
//! assembled, signed by a `Signer` (the platform backend holds the node's wallet, so the agent never sees a key) and submitted.
//! Transactions and ScVals are built with the official `stellar-xdr` crate; tests/golden/rust/chain.json (from the Python SDK) pins every byte.

use std::{
    error::Error,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use stellar_xdr as x;
use x::{Limits, ReadXdr, WriteXdr};

pub type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;

pub const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
pub const PUBLIC_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

/// One contract-call argument.
#[derive(Clone, Debug, PartialEq)]
pub enum Arg {
    Address(String),
    Str(String),
    U32(u32),
    Bytes(Vec<u8>),
}

fn account_id(g: &str) -> Res<x::AccountId> {
    let pk = stellar_strkey::ed25519::PublicKey::from_string(g).map_err(|e| format!("bad account address {g}: {e}"))?;
    Ok(x::AccountId(x::PublicKey::PublicKeyTypeEd25519(x::Uint256(pk.0))))
}

fn sc_address(s: &str) -> Res<x::ScAddress> {
    if s.starts_with('C') {
        let c = stellar_strkey::Contract::from_string(s).map_err(|e| format!("bad contract address {s}: {e}"))?;
        Ok(x::ScAddress::Contract(x::ContractId(x::Hash(c.0))))
    } else {
        Ok(x::ScAddress::Account(account_id(s)?))
    }
}

fn sc_string(s: &str) -> Res<x::ScVal> {
    Ok(x::ScVal::String(x::ScString(s.as_bytes().to_vec().try_into().map_err(|_| "string too long")?)))
}

fn sc_val(a: &Arg) -> Res<x::ScVal> {
    Ok(match a {
        Arg::Address(s) => x::ScVal::Address(sc_address(s)?),
        Arg::Str(s) => sc_string(s)?,
        Arg::U32(v) => x::ScVal::U32(*v),
        Arg::Bytes(b) => x::ScVal::Bytes(x::ScBytes(b.clone().try_into().map_err(|_| "bytes too long")?)),
    })
}

/// The unsigned transaction for one contract call: source account `source` (its current ledger sequence number is `sequence`; the transaction
/// uses sequence + 1), a single InvokeContract operation, time bounds (0, `time_max`), base fee 100.
pub fn build_invoke(source: &str, sequence: i64, contract: &str, func: &str, args: &[Arg], time_max: u64) -> Res<x::Transaction> {
    let pk = stellar_strkey::ed25519::PublicKey::from_string(source).map_err(|e| format!("bad source address: {e}"))?;
    let op = x::Operation {
        source_account: None,
        body: x::OperationBody::InvokeHostFunction(x::InvokeHostFunctionOp {
            host_function: x::HostFunction::InvokeContract(x::InvokeContractArgs {
                contract_address: sc_address(contract)?,
                function_name: x::ScSymbol(func.as_bytes().to_vec().try_into().map_err(|_| "function name too long")?),
                args: args.iter().map(sc_val).collect::<Res<Vec<_>>>()?.try_into().map_err(|_| "too many arguments")?,
            }),
            auth: Default::default(),
        }),
    };
    Ok(x::Transaction {
        source_account: x::MuxedAccount::Ed25519(x::Uint256(pk.0)),
        fee: 100,
        seq_num: x::SequenceNumber(sequence + 1),
        cond: x::Preconditions::Time(x::TimeBounds { min_time: x::TimePoint(0), max_time: x::TimePoint(time_max) }),
        memo: x::Memo::None,
        operations: vec![op].try_into().map_err(|_| "operations")?,
        ext: x::TransactionExt::V0,
    })
}

pub fn envelope(tx: &x::Transaction, signatures: Vec<x::DecoratedSignature>) -> Res<x::TransactionEnvelope> {
    Ok(x::TransactionEnvelope::Tx(x::TransactionV1Envelope { tx: tx.clone(), signatures: signatures.try_into().map_err(|_| "too many signatures")? }))
}

pub fn envelope_b64(tx: &x::Transaction, signatures: Vec<x::DecoratedSignature>) -> Res<String> {
    Ok(envelope(tx, signatures)?.to_xdr_base64(Limits::none())?)
}

/// sha256(network id || envelope type TX || transaction): what a signature on a transaction covers.
pub fn tx_hash(tx: &x::Transaction, passphrase: &str) -> Res<[u8; 32]> {
    let payload = x::TransactionSignaturePayload {
        network_id: x::Hash(Sha256::digest(passphrase.as_bytes()).into()),
        tagged_transaction: x::TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone()),
    }
    .to_xdr(Limits::none())?;
    Ok(Sha256::digest(payload).into())
}

fn hint(address: &str) -> Res<[u8; 4]> {
    let pk = stellar_strkey::ed25519::PublicKey::from_string(address).map_err(|e| format!("bad address: {e}"))?;
    Ok(pk.0[28..32].try_into()?)
}

pub fn decorated(address: &str, sig: [u8; 64]) -> Res<x::DecoratedSignature> {
    Ok(x::DecoratedSignature { hint: x::SignatureHint(hint(address)?), signature: x::Signature(sig.to_vec().try_into().map_err(|_| "signature")?) })
}

/// The parts of a simulateTransaction result that assembling a transaction needs.
#[derive(Clone, Debug, Default)]
pub struct Sim {
    pub error: Option<String>,
    pub result_xdr: Option<String>,
    pub auth: Vec<String>,
    pub transaction_data: Option<String>,
    pub min_resource_fee: u64,
}

impl Sim {
    pub fn from_json(v: &Value) -> Sim {
        let first = v["results"].as_array().and_then(|r| r.first());
        Sim {
            error: v["error"].as_str().map(String::from),
            result_xdr: first.and_then(|r| r["xdr"].as_str()).map(String::from),
            auth: first.and_then(|r| r["auth"].as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default(),
            transaction_data: v["transactionData"].as_str().map(String::from),
            min_resource_fee: v["minResourceFee"].as_str().and_then(|s| s.parse().ok()).or_else(|| v["minResourceFee"].as_u64()).unwrap_or(0),
        }
    }
}

/// Apply a simulation to a transaction: Soroban data, authorization entries (when the call has none) and the resource fee on top of the base fee.
pub fn assemble(mut tx: x::Transaction, sim: &Sim) -> Res<x::Transaction> {
    if let Some(e) = &sim.error {
        return Err(format!("simulation failed: {e}").into());
    }
    let data = sim.transaction_data.as_ref().ok_or("simulation returned no transaction data")?;
    tx.ext = x::TransactionExt::V1(x::SorobanTransactionData::from_xdr_base64(data, Limits::none())?);
    tx.fee = tx.fee.saturating_add(u32::try_from(sim.min_resource_fee)?);
    let mut ops: Vec<x::Operation> = tx.operations.to_vec();
    if let Some(x::Operation { body: x::OperationBody::InvokeHostFunction(op), .. }) = ops.first_mut() {
        if op.auth.is_empty() {
            let entries = sim.auth.iter().map(|a| Ok(x::SorobanAuthorizationEntry::from_xdr_base64(a, Limits::none())?)).collect::<Res<Vec<_>>>()?;
            op.auth = entries.try_into().map_err(|_| "auth entries")?;
        }
    }
    tx.operations = ops.try_into().map_err(|_| "operations")?;
    Ok(tx)
}

// ---------------------------------------------------------------- reading results

pub fn sc_to_string(v: &x::ScVal) -> Option<String> {
    match v {
        x::ScVal::String(s) => String::from_utf8(s.0.to_vec()).ok(),
        x::ScVal::Symbol(s) => String::from_utf8(s.0.to_vec()).ok(),
        _ => None,
    }
}

pub fn sc_to_u64(v: &x::ScVal) -> Option<u64> {
    match v {
        x::ScVal::U32(n) => Some(*n as u64),
        x::ScVal::U64(n) => Some(*n),
        x::ScVal::I32(n) => Some(*n as u64),
        x::ScVal::I64(n) => Some(*n as u64),
        _ => None,
    }
}

pub fn sc_to_address(v: &x::ScVal) -> Option<String> {
    match v {
        x::ScVal::Address(x::ScAddress::Account(x::AccountId(x::PublicKey::PublicKeyTypeEd25519(x::Uint256(b))))) => Some(format!("{}", stellar_strkey::ed25519::PublicKey(*b))),
        x::ScVal::Address(x::ScAddress::Contract(x::ContractId(x::Hash(b)))) => Some(format!("{}", stellar_strkey::Contract(*b))),
        _ => None,
    }
}

fn sc_to_hex(v: &x::ScVal) -> Option<String> {
    match v {
        x::ScVal::Bytes(b) => Some(hex(&b.0)),
        _ => None,
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Res<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string().into())).collect()
}

fn map_get<'a>(m: &'a x::ScMap, key: &str) -> Option<&'a x::ScVal> {
    m.0.iter().find(|e| sc_to_string(&e.key).as_deref() == Some(key)).map(|e| &e.val)
}

/// A reported threat as stored in the contract.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Threat {
    pub indicator: String,
    pub attack_type: u32,
    pub severity: u32,
    pub defense: u32,
    pub payload_hash: String,
    pub payload_uri: String,
    pub first_reporter: String,
    pub first_seen: u64,
    pub reporters: Vec<String>,
}

/// A model update (a node's submission, or the committed global model).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ModelUpdate {
    pub contributor: String,
    pub round: u32,
    pub model_hash: String,
    pub model_uri: String,
    pub signature: String,
    pub sample_count: u32,
    pub submitted_at: u64,
}

fn vec_of(v: &x::ScVal) -> Vec<&x::ScVal> {
    match v {
        x::ScVal::Vec(Some(items)) => items.0.iter().collect(),
        _ => vec![],
    }
}

fn parse_threat(v: &x::ScVal) -> Option<Threat> {
    let x::ScVal::Map(Some(m)) = v else { return None };
    Some(Threat {
        indicator: sc_to_string(map_get(m, "indicator")?)?,
        attack_type: sc_to_u64(map_get(m, "attack_type")?)? as u32,
        severity: sc_to_u64(map_get(m, "severity")?)? as u32,
        defense: sc_to_u64(map_get(m, "defense")?)? as u32,
        payload_hash: sc_to_hex(map_get(m, "payload_hash")?)?,
        payload_uri: sc_to_string(map_get(m, "payload_uri")?)?,
        first_reporter: sc_to_address(map_get(m, "first_reporter")?)?,
        first_seen: sc_to_u64(map_get(m, "first_seen")?)?,
        reporters: vec_of(map_get(m, "reporters")?).into_iter().filter_map(sc_to_address).collect(),
    })
}

fn parse_update(v: &x::ScVal) -> Option<ModelUpdate> {
    let x::ScVal::Map(Some(m)) = v else { return None };
    Some(ModelUpdate {
        contributor: sc_to_address(map_get(m, "contributor")?)?,
        round: sc_to_u64(map_get(m, "round")?)? as u32,
        model_hash: sc_to_hex(map_get(m, "model_hash")?)?,
        model_uri: sc_to_string(map_get(m, "model_uri")?)?,
        signature: sc_to_hex(map_get(m, "signature")?)?,
        sample_count: sc_to_u64(map_get(m, "sample_count")?)? as u32,
        submitted_at: sc_to_u64(map_get(m, "submitted_at")?)?,
    })
}

pub fn parse_threats(v: &x::ScVal) -> Vec<Threat> {
    vec_of(v).into_iter().filter_map(parse_threat).collect()
}

pub fn parse_updates(v: &x::ScVal) -> Vec<ModelUpdate> {
    vec_of(v).into_iter().filter_map(parse_update).collect()
}

// ---------------------------------------------------------------- signing

/// Everything is signed over sha256(message): Privy's raw_sign takes a 32-byte hash, so every signer in the system does the same.
pub trait Signer: Send + Sync {
    fn address(&self) -> &str;
    /// A 64-byte signature over the transaction hash of this (unsigned) envelope.
    fn sign_tx(&self, envelope_b64: &str) -> Res<[u8; 64]>;
    fn sign_message(&self, message: &[u8]) -> Res<[u8; 64]>;
}

/// A key held in this process (tests, the aggregator).
pub struct LocalSigner {
    key: SigningKey,
    address: String,
    passphrase: String,
}

impl LocalSigner {
    pub fn new(seed: [u8; 32], passphrase: &str) -> LocalSigner {
        let key = SigningKey::from_bytes(&seed);
        let address = format!("{}", stellar_strkey::ed25519::PublicKey(key.verifying_key().to_bytes()));
        LocalSigner { key, address, passphrase: passphrase.into() }
    }
}

impl Signer for LocalSigner {
    fn address(&self) -> &str {
        &self.address
    }

    fn sign_tx(&self, envelope_b64: &str) -> Res<[u8; 64]> {
        let x::TransactionEnvelope::Tx(env) = x::TransactionEnvelope::from_xdr_base64(envelope_b64, Limits::none())? else { return Err("not a v1 envelope".into()) };
        Ok(self.key.sign(&tx_hash(&env.tx, &self.passphrase)?).to_bytes())
    }

    fn sign_message(&self, message: &[u8]) -> Res<[u8; 64]> {
        Ok(self.key.sign(&Sha256::digest(message)).to_bytes())
    }
}

/// Verify an Ed25519 signature by a Stellar account (G...) over `msg`.
pub fn verify(address: &str, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = stellar_strkey::ed25519::PublicKey::from_string(address) else { return false };
    let (Ok(key), Ok(sig)) = (VerifyingKey::from_bytes(&pk.0), Signature::from_slice(sig)) else { return false };
    key.verify(msg, &sig).is_ok()
}

// ---------------------------------------------------------------- the chain client

pub struct Rpc {
    url: String,
    http: reqwest::blocking::Client,
}

impl Rpc {
    pub fn new(url: &str) -> Res<Rpc> {
        Ok(Rpc { url: url.into(), http: reqwest::blocking::Client::builder().timeout(Duration::from_secs(60)).build()? })
    }

    pub fn call(&self, method: &str, params: Value) -> Res<Value> {
        let r: Value = self.http.post(&self.url).json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})).send()?.error_for_status()?.json()?;
        if let Some(e) = r.get("error") {
            return Err(format!("rpc {method}: {e}").into());
        }
        Ok(r["result"].clone())
    }
}

pub struct Chain {
    rpc: Rpc,
    pub contract: String,
    pub passphrase: String,
    pub address: String,
    signer: Option<Box<dyn Signer>>,
    /// Cumulative fee paid by this node (1 XLM = 10^7 stroops).
    pub fees_stroops: AtomicU64,
    pub tx_count: AtomicU64,
}

enum Failed {
    OnChain(String),
    Other(Box<dyn Error + Send + Sync>),
}

impl<E: Into<Box<dyn Error + Send + Sync>>> From<E> for Failed {
    fn from(e: E) -> Self {
        Failed::Other(e.into())
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Chain {
    pub fn new(rpc_url: &str, contract: &str, passphrase: &str, address: &str, signer: Option<Box<dyn Signer>>) -> Res<Chain> {
        Ok(Chain {
            rpc: Rpc::new(rpc_url)?,
            contract: contract.into(),
            passphrase: passphrase.into(),
            address: address.into(),
            signer,
            fees_stroops: AtomicU64::new(0),
            tx_count: AtomicU64::new(0),
        })
    }

    /// The account's current sequence number.
    pub fn sequence(&self) -> Res<i64> {
        let key = x::LedgerKey::Account(x::LedgerKeyAccount { account_id: account_id(&self.address)? });
        let r = self.rpc.call("getLedgerEntries", json!({"keys": [key.to_xdr_base64(Limits::none())?]}))?;
        let entry = r["entries"].as_array().and_then(|e| e.first()).ok_or("account not found on the network (not funded yet?)")?;
        match x::LedgerEntryData::from_xdr_base64(entry["xdr"].as_str().ok_or("ledger entry without xdr")?, Limits::none())? {
            x::LedgerEntryData::Account(a) => Ok(a.seq_num.0),
            _ => Err("unexpected ledger entry".into()),
        }
    }

    fn build(&self, func: &str, args: &[Arg]) -> Res<x::Transaction> {
        build_invoke(&self.address, self.sequence()?, &self.contract, func, args, now() + 120)
    }

    fn simulate(&self, tx: &x::Transaction) -> Res<Sim> {
        Ok(Sim::from_json(&self.rpc.call("simulateTransaction", json!({"transaction": envelope_b64(tx, vec![])?}))?))
    }

    /// A read-only call: simulate and decode the result.
    pub fn read(&self, func: &str, args: &[Arg]) -> Res<Option<x::ScVal>> {
        let sim = self.simulate(&self.build(func, args)?)?;
        if let Some(e) = sim.error {
            return Err(e.into());
        }
        sim.result_xdr.map(|r| Ok(x::ScVal::from_xdr_base64(&r, Limits::none())?)).transpose()
    }

    fn send_once(&self, func: &str, args: &[Arg]) -> Result<String, Failed> {
        let signer = self.signer.as_ref().ok_or("this chain client is read-only")?;
        let tx = self.build(func, args)?;
        let sim = self.simulate(&tx)?;
        let tx = assemble(tx, &sim)?;
        let unsigned = envelope_b64(&tx, vec![])?;
        let sig = decorated(&self.address, signer.sign_tx(&unsigned)?)?;
        let sent = self.rpc.call("sendTransaction", json!({"transaction": envelope_b64(&tx, vec![sig])?}))?;
        if sent["status"] == "ERROR" {
            return Err(format!("send failed: {}", sent["errorResultXdr"]).into());
        }
        let hash = sent["hash"].as_str().ok_or("no transaction hash")?.to_string();
        for _ in 0..60 {
            let r = self.rpc.call("getTransaction", json!({"hash": hash}))?;
            if r["status"] != "NOT_FOUND" {
                if let Some(res) = r["resultXdr"].as_str() {
                    if let Ok(t) = x::TransactionResult::from_xdr_base64(res, Limits::none()) {
                        self.fees_stroops.fetch_add(t.fee_charged.max(0) as u64, Relaxed);
                    }
                }
                if r["status"] != "SUCCESS" {
                    return Err(Failed::OnChain(format!("tx {hash} status={}", r["status"])));
                }
                self.tx_count.fetch_add(1, Relaxed);
                return Ok(hash);
            }
            thread::sleep(Duration::from_secs(1));
        }
        eprintln!("tx {hash} not confirmed within 60s; may still be pending");
        self.tx_count.fetch_add(1, Relaxed);
        Ok(hash)
    }

    /// A write: included but not applied (state moved after the simulation) is safe to re-simulate and retry, up to 3 attempts.
    pub fn write(&self, func: &str, args: &[Arg]) -> Res<String> {
        for attempt in 1..=3 {
            match self.send_once(func, args) {
                Ok(h) => return Ok(h),
                Err(Failed::OnChain(e)) if attempt < 3 => eprintln!("{func} failed on-chain ({e}), attempt {attempt}/3"),
                Err(Failed::OnChain(e)) => return Err(e.into()),
                Err(Failed::Other(e)) => return Err(e),
            }
        }
        unreachable!()
    }

    /// Publish a threat. The full payload stays off-chain at `uri`; only its sha256 `digest` goes on-chain.
    pub fn report(&self, indicator: &str, attack_type: u32, severity: u32, defense: u32, digest: &[u8], uri: &str) -> Res<String> {
        self.write("report", &[Arg::Address(self.address.clone()), Arg::Str(indicator.into()), Arg::U32(attack_type), Arg::U32(severity), Arg::U32(defense), Arg::Bytes(digest.to_vec()), Arg::Str(uri.into())])
    }

    pub fn count(&self) -> Res<u64> {
        Ok(self.read("count", &[])?.as_ref().and_then(sc_to_u64).unwrap_or(0))
    }

    pub fn list(&self, start: u32, limit: u32) -> Res<Vec<Threat>> {
        Ok(self.read("list", &[Arg::U32(start), Arg::U32(limit)])?.map(|v| parse_threats(&v)).unwrap_or_default())
    }

    pub fn get_admin(&self) -> Res<Option<String>> {
        Ok(self.read("get_admin", &[])?.as_ref().and_then(sc_to_address))
    }

    pub fn get_round(&self) -> Res<u32> {
        Ok(self.read("get_round", &[])?.as_ref().and_then(sc_to_u64).unwrap_or(0) as u32)
    }

    pub fn get_submissions(&self, round: u32) -> Res<Vec<ModelUpdate>> {
        Ok(self.read("get_submissions", &[Arg::U32(round)])?.map(|v| parse_updates(&v)).unwrap_or_default())
    }

    pub fn get_current_model(&self) -> Res<Option<ModelUpdate>> {
        Ok(self.read("get_current_model", &[])?.map(|v| parse_updates(&v)).and_then(|u| u.into_iter().next()))
    }

    fn signed(&self, func: &str, round: u32, model_hash: &[u8], model_uri: &str, extra: Vec<Arg>) -> Res<String> {
        let signer = self.signer.as_ref().ok_or("this chain client is read-only")?;
        let sig = signer.sign_message(format!("{round}:{}:{model_uri}", hex(model_hash)).as_bytes())?;
        let mut args = vec![Arg::Address(self.address.clone()), Arg::U32(round), Arg::Bytes(model_hash.to_vec()), Arg::Str(model_uri.into()), Arg::Bytes(sig.to_vec())];
        args.extend(extra);
        self.write(func, &args)
    }

    /// Sign and publish a model update for `round` (must be the contract's current round).
    pub fn submit_model_update(&self, round: u32, model_hash: &[u8], model_uri: &str, sample_count: u32) -> Res<String> {
        self.signed("submit_model_update", round, model_hash, model_uri, vec![Arg::U32(sample_count)])
    }

    /// Admin only: commit the aggregated global model.
    pub fn set_current_model(&self, round: u32, model_hash: &[u8], model_uri: &str) -> Res<String> {
        self.signed("set_current_model", round, model_hash, model_uri, vec![])
    }
}

/// Verify the aggregator's signature on a model update and (when `admin` is given) that the contract's admin made it:
/// a valid signature from some other key proves nothing. Signers sign sha256("round:hash:uri").
pub fn verify_model_update(m: &ModelUpdate, admin: Option<&str>) -> bool {
    if admin.map_or(false, |a| m.contributor != a) {
        return false;
    }
    let msg = format!("{}:{}:{}", m.round, m.model_hash, m.model_uri);
    unhex(&m.signature).map_or(false, |sig| verify(&m.contributor, &Sha256::digest(msg.as_bytes()), &sig))
}
