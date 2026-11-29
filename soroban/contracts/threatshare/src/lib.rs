#![no_std]
use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short, Address, BytesN, Env, String, Vec,
};

// ~30 days of ledgers (5s each). Records lapse after this unless refreshed (cheap rent).
const TTL_LEDGERS: u32 = 518_400;

#[contracttype]
#[derive(Clone)]
pub struct Threat {
    pub indicator: String,        // attacker IP / CIDR
    pub attack_type: u32,
    pub severity: u32,            // 0-100
    pub defense: u32,             // 0 none, 1 block, 2 rate-limit, 3 quarantine
    pub payload_hash: BytesN<32>, // hash of full off-chain report
    pub payload_uri: String,      // where peers fetch it; they must verify sha256 == payload_hash
    pub first_reporter: Address,
    pub first_seen: u64,
    pub reporters: Vec<Address>,  // distinct reporters == independent confirmations
}

#[contracttype]
#[derive(Clone)]
pub struct ModelUpdate {
    pub contributor: Address,
    pub round: u32,
    pub model_hash: BytesN<32>,
    pub model_uri: String,
    pub signature: BytesN<64>,
    pub sample_count: u32, // attack samples behind this update; FedAvg weight
    pub submitted_at: u64,
}

#[contracttype]
enum Key {
    Count,
    Idx(u32),       // idx -> indicator
    Threat(String), // indicator -> Threat
    ModelUpdate((u32, Address)),
    RoundSubmissions(u32),
    CurrentModel,
    Admin,
    Round,
}

#[contract]
pub struct ThreatShare;

#[contractimpl]
impl ThreatShare {
    /// Report an attacker. First report creates the record; a different reporter
    /// reporting the same indicator adds a confirmation. Same reporter twice is a no-op.
    /// Returns the number of distinct reporters.
    pub fn report(
        env: Env,
        reporter: Address,
        indicator: String,
        attack_type: u32,
        severity: u32,
        defense: u32,
        payload_hash: BytesN<32>,
        payload_uri: String,
    ) -> u32 {
        reporter.require_auth();
        let st = env.storage().persistent();
        let key = Key::Threat(indicator.clone());

        if let Some(mut t) = st.get::<Key, Threat>(&key) {
            if !t.reporters.contains(&reporter) {
                t.reporters.push_back(reporter.clone());
                env.events()
                    .publish((symbol_short!("confirm"), indicator.clone()), t.reporters.len());
            }
            let n = t.reporters.len();
            st.set(&key, &t);
            st.extend_ttl(&key, TTL_LEDGERS, TTL_LEDGERS);
            return n;
        }

        let mut reporters = Vec::new(&env);
        reporters.push_back(reporter.clone());
        let t = Threat {
            indicator: indicator.clone(),
            attack_type,
            severity,
            defense,
            payload_hash,
            payload_uri,
            first_reporter: reporter,
            first_seen: env.ledger().timestamp(),
            reporters,
        };
        let idx: u32 = st.get(&Key::Count).unwrap_or(0);
        st.set(&key, &t);
        st.extend_ttl(&key, TTL_LEDGERS, TTL_LEDGERS);
        st.set(&Key::Idx(idx), &indicator);
        st.extend_ttl(&Key::Idx(idx), TTL_LEDGERS, TTL_LEDGERS);
        st.set(&Key::Count, &(idx + 1));
        st.extend_ttl(&Key::Count, TTL_LEDGERS, TTL_LEDGERS);
        env.events().publish((symbol_short!("threat"), indicator), idx);
        1
    }

    pub fn count(env: Env) -> u32 {
        env.storage().persistent().get(&Key::Count).unwrap_or(0)
    }

    pub fn get(env: Env, indicator: String) -> Option<Threat> {
        env.storage().persistent().get(&Key::Threat(indicator))
    }

    /// Up to `limit` threats from index `from` (peers poll with their last seen index).
    pub fn list(env: Env, from: u32, limit: u32) -> Vec<Threat> {
        let st = env.storage().persistent();
        let total: u32 = st.get(&Key::Count).unwrap_or(0);
        let mut out = Vec::new(&env);
        let mut i = from;
        while i < total && out.len() < limit {
            if let Some(ind) = st.get::<Key, String>(&Key::Idx(i)) {
                if let Some(t) = st.get::<Key, Threat>(&Key::Threat(ind)) {
                    out.push_back(t);
                }
            }
            i += 1;
        }
        out
    }

    /// One-time setup: the only address allowed to commit global models and advance rounds.
    pub fn init(env: Env, admin: Address) {
        admin.require_auth();
        let st = env.storage().persistent();
        assert!(!st.has(&Key::Admin), "already initialised");
        st.set(&Key::Admin, &admin);
        st.extend_ttl(&Key::Admin, TTL_LEDGERS, TTL_LEDGERS);
    }

    pub fn get_admin(env: Env) -> Option<Address> {
        env.storage().persistent().get(&Key::Admin)
    }

    /// Round currently accepting submissions (starts at 0, advanced by the admin).
    pub fn get_round(env: Env) -> u32 {
        env.storage().persistent().get(&Key::Round).unwrap_or(0)
    }

    pub fn advance_round(env: Env, admin: Address) -> u32 {
        Self::check_admin(&env, &admin);
        let st = env.storage().persistent();
        let r: u32 = st.get(&Key::Round).unwrap_or(0) + 1;
        st.set(&Key::Round, &r);
        st.extend_ttl(&Key::Round, TTL_LEDGERS, TTL_LEDGERS);
        r
    }

    /// Client submits a fine-tuned model update for the CURRENT round. Resubmitting replaces the
    /// contributor's earlier update, so one account can never count twice.
    /// Returns number of distinct submissions for that round so far.
    pub fn submit_model_update(
        env: Env,
        contributor: Address,
        round: u32,
        model_hash: BytesN<32>,
        model_uri: String,
        signature: BytesN<64>,
        sample_count: u32,
    ) -> u32 {
        contributor.require_auth();
        assert!(round == Self::get_round(env.clone()), "not the current round");
        let st = env.storage().persistent();

        let update = ModelUpdate {
            contributor: contributor.clone(),
            round,
            model_hash,
            model_uri,
            signature,
            sample_count,
            submitted_at: env.ledger().timestamp(),
        };

        let round_key = Key::RoundSubmissions(round);
        let old: Vec<ModelUpdate> = st.get(&round_key).unwrap_or(Vec::new(&env));
        let mut submissions = Vec::new(&env);
        for u in old.iter() {
            if u.contributor != contributor {
                submissions.push_back(u);
            }
        }
        submissions.push_back(update);
        st.set(&round_key, &submissions);
        st.extend_ttl(&round_key, TTL_LEDGERS, TTL_LEDGERS);

        submissions.len()
    }

    /// List all model updates submitted for a round (off-chain aggregator reads this).
    pub fn get_submissions(env: Env, round: u32) -> Vec<ModelUpdate> {
        let st = env.storage().persistent();
        st.get(&Key::RoundSubmissions(round)).unwrap_or(Vec::new(&env))
    }

    /// Current global model (set by the admin). Empty vec if none set yet.
    pub fn get_current_model(env: Env) -> Vec<ModelUpdate> {
        let st = env.storage().persistent();
        match st.get(&Key::CurrentModel) {
            Some(u) => {
                let mut v = Vec::new(&env);
                v.push_back(u);
                v
            }
            None => Vec::new(&env),
        }
    }

    /// Admin commits the aggregated global model. Non-admins are rejected.
    pub fn set_current_model(
        env: Env,
        admin: Address,
        round: u32,
        model_hash: BytesN<32>,
        model_uri: String,
        signature: BytesN<64>,
    ) {
        Self::check_admin(&env, &admin);
        let st = env.storage().persistent();
        let update = ModelUpdate {
            contributor: admin,
            round,
            model_hash,
            model_uri,
            signature,
            sample_count: 0,
            submitted_at: env.ledger().timestamp(),
        };
        st.set(&Key::CurrentModel, &update);
        st.extend_ttl(&Key::CurrentModel, TTL_LEDGERS, TTL_LEDGERS);
    }

    fn check_admin(env: &Env, admin: &Address) {
        admin.require_auth();
        let stored: Option<Address> = env.storage().persistent().get(&Key::Admin);
        assert!(stored.as_ref() == Some(admin), "not admin");
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::Address as _;

    #[test]
    fn report_and_confirm() {
        let env = Env::default();
        env.mock_all_auths();
        let id = env.register(ThreatShare, ());
        let c = ThreatShareClient::new(&env, &id);
        let (a, b) = (Address::generate(&env), Address::generate(&env));
        let ind = String::from_str(&env, "10.0.0.99");
        let h = BytesN::from_array(&env, &[7u8; 32]);
        let uri = String::from_str(&env, "http://node-a/reports/x");
        assert_eq!(c.report(&a, &ind, &1, &90, &1, &h, &uri), 1);
        assert_eq!(c.report(&a, &ind, &1, &90, &1, &h, &uri), 1); // same reporter: no-op
        assert_eq!(c.report(&b, &ind, &1, &90, &1, &h, &uri), 2); // confirmation
        assert_eq!(c.count(), 1);
        assert_eq!(c.list(&0, &10).len(), 1);
        let t = c.get(&ind).unwrap();
        assert_eq!(t.reporters.len(), 2);
        assert_eq!(t.payload_uri, uri); // first reporter's payload location is kept
    }

    fn setup() -> (Env, ThreatShareClient<'static>, Address) {
        let env = Env::default();
        env.mock_all_auths();
        let id = env.register(ThreatShare, ());
        let c = ThreatShareClient::new(&env, &id);
        let admin = Address::generate(&env);
        c.init(&admin);
        (env, c, admin)
    }

    #[test]
    fn model_rounds_dedupe_and_admin_only() {
        let (env, c, admin) = setup();
        let (a, b) = (Address::generate(&env), Address::generate(&env));
        let h = BytesN::from_array(&env, &[1u8; 32]);
        let sig = BytesN::from_array(&env, &[2u8; 64]);
        let uri = String::from_str(&env, "http://x/updates/1");
        assert_eq!(c.get_round(), 0);
        assert_eq!(c.submit_model_update(&a, &0, &h, &uri, &sig, &5), 1);
        assert_eq!(c.submit_model_update(&a, &0, &h, &uri, &sig, &9), 1); // replaced, not doubled
        assert_eq!(c.submit_model_update(&b, &0, &h, &uri, &sig, &3), 2);
        let subs = c.get_submissions(&0);
        assert_eq!(subs.len(), 2);
        assert_eq!(subs.iter().find(|u| u.contributor == a).unwrap().sample_count, 9);
        assert!(c.try_submit_model_update(&a, &1, &h, &uri, &sig, &1).is_err()); // wrong round
        assert!(c.try_advance_round(&a).is_err()); // not admin
        assert!(c.try_set_current_model(&a, &1, &h, &uri, &sig).is_err()); // not admin
        c.set_current_model(&admin, &1, &h, &uri, &sig);
        assert_eq!(c.get_current_model().len(), 1);
        assert_eq!(c.advance_round(&admin), 1);
        assert_eq!(c.submit_model_update(&a, &1, &h, &uri, &sig, &1), 1);
    }

    #[test]
    fn init_only_once() {
        let (env, c, _) = setup();
        assert!(c.try_init(&Address::generate(&env)).is_err());
    }
}
