//! The local detector: prepares raw flow features and runs the MLP (port of cloudboot/detector.py).

use std::{error::Error, fs, path::Path};

use crate::model::{Mlp, N_IN};

#[derive(Clone)]
pub struct Detector {
    pub features: Vec<String>,
    pub mean: Vec<f32>,
    pub std: Vec<f32>,
    pub threshold: f32,
    pub version: u64,
    /// Benign false-positive rate at the first accepted fine-tune; caps cumulative drift (see learn.rs).
    pub baseline_fpr: Option<f32>,
    pub net: Mlp,
}

/// signed log1p tames the heavy tails (bytes/s, IATs span many orders of magnitude), then standardize.
pub fn prep(raw: &[f32], mean: &[f32], std: &[f32]) -> Vec<f32> {
    let n_in = mean.len();
    raw.iter()
        .enumerate()
        .map(|(i, &x)| (x.signum() * x.abs().ln_1p() - mean[i % n_in]) / std[i % n_in])
        .collect()
}

impl Detector {
    pub fn load(weights: &Path, meta: &Path) -> Result<Detector, Box<dyn Error + Send + Sync>> {
        Self::from_bytes(&fs::read(weights)?, &fs::read(meta)?)
    }

    /// The reference model compiled into the binary.
    pub fn embedded() -> Result<Detector, Box<dyn Error + Send + Sync>> {
        Self::from_bytes(crate::assets::MODEL_BIN, crate::assets::MODEL_META)
    }

    pub fn from_bytes(weights: &[u8], meta: &[u8]) -> Result<Detector, Box<dyn Error + Send + Sync>> {
        let m: serde_json::Value = serde_json::from_slice(meta)?;
        let floats = |k: &str| -> Result<Vec<f32>, Box<dyn Error + Send + Sync>> {
            Ok(m[k].as_array().ok_or("missing model metadata")?.iter().map(|v| v.as_f64().unwrap_or(0.0) as f32).collect())
        };
        let features: Vec<String> = m["features"].as_array().ok_or("missing features")?.iter().filter_map(|v| v.as_str().map(String::from)).collect();
        let net = Mlp::from_bytes(weights, features.len())?;
        Ok(Detector {
            mean: floats("mean")?,
            std: floats("std")?,
            threshold: m["threshold"].as_f64().unwrap_or(0.5) as f32,
            version: m["version"].as_u64().unwrap_or(1),
            baseline_fpr: None,
            features,
            net,
        })
    }

    /// `raw`: n rows of raw feature values (n * n_features, in `features` order) -> malicious probability per row.
    pub fn score(&self, raw: &[f32]) -> Vec<f32> {
        let n = raw.len() / self.features.len();
        self.net.predict(&prep(raw, &self.mean, &self.std), n)
    }
}

const _: () = assert!(N_IN == 45);
