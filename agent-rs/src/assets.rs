//! The reference model, its metadata and the replay flows, compiled into the binary so the agent is ONE file that can be copied anywhere.
//! Precedence at start-up (see agent.rs): a model the agent has learned or synced (`model.bin` in its home), then files in `CLOUDBOOT_MODELS`
//! (to ship a newer model without a new binary), then these embedded defaults.

pub static MODEL_BIN: &[u8] = include_bytes!("../../models/cloudboot.bin");
pub static MODEL_META: &[u8] = include_bytes!("../../models/cloudboot_meta.json");
pub static REPLAY: &[u8] = include_bytes!("../../models/replay_sample.cbr");
