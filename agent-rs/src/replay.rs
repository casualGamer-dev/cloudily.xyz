//! Reference flows shipped with the agent (real CIC-DDoS2019 flows, models/replay_sample.cbr, made by ai/export_replay.py).
//! Used by the fine-tune guard (benign top-up and known attacks of every family), by `simulate_attack` and by SENSOR=replay demos.

use std::{collections::BTreeSet, error::Error, fs, path::Path};

use crate::engine::Features;
use crate::flowmeter::FEATURE_NAMES;
use crate::model::Rng;

pub struct Replay {
    x: Vec<Features>,
    malicious: Vec<bool>,
    family: Vec<String>,
}

fn u16_at(b: &[u8], o: usize) -> Result<usize, Box<dyn Error + Send + Sync>> {
    Ok(u16::from_le_bytes(b.get(o..o + 2).ok_or("replay file truncated")?.try_into()?) as usize)
}

impl Replay {
    pub fn load(path: &Path) -> Result<Replay, Box<dyn Error + Send + Sync>> {
        Self::from_bytes(&fs::read(path)?)
    }

    /// The reference flows compiled into the binary.
    pub fn embedded() -> Result<Replay, Box<dyn Error + Send + Sync>> {
        Self::from_bytes(crate::assets::REPLAY)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Replay, Box<dyn Error + Send + Sync>> {
        if b.len() < 12 || &b[..4] != b"CBR1" {
            return Err("not a CBR1 replay file".into());
        }
        let n = u32::from_le_bytes(b[4..8].try_into()?) as usize;
        let nf = u32::from_le_bytes(b[8..12].try_into()?) as usize;
        let mut o = 12;
        let mut names = Vec::with_capacity(nf);
        for _ in 0..nf {
            let l = u16_at(&b, o)?;
            names.push(String::from_utf8(b.get(o + 2..o + 2 + l).ok_or("replay file truncated")?.to_vec())?);
            o += 2 + l;
        }
        // column order in the file -> the model's feature order
        let col: Vec<usize> = FEATURE_NAMES.iter().map(|f| names.iter().position(|n| n == f).ok_or(format!("replay lacks feature {f}"))).collect::<Result<_, _>>()?;
        let raw = b.get(o..o + 4 * n * nf).ok_or("replay file truncated")?;
        let x: Vec<Features> = (0..n)
            .map(|i| {
                let mut f = [0f64; 45];
                for (j, &c) in col.iter().enumerate() {
                    let at = 4 * (i * nf + c);
                    f[j] = f32::from_le_bytes(raw[at..at + 4].try_into().unwrap()) as f64;
                }
                f
            })
            .collect();
        o += 4 * n * nf;
        let malicious: Vec<bool> = b.get(o..o + n).ok_or("replay file truncated")?.iter().map(|&v| v != 0).collect();
        o += n;
        let mut family = Vec::with_capacity(n);
        for _ in 0..n {
            let l = u16_at(&b, o)?;
            family.push(String::from_utf8(b.get(o + 2..o + 2 + l).ok_or("replay file truncated")?.to_vec())?);
            o += 2 + l;
        }
        Ok(Replay { x, malicious, family })
    }

    pub fn len(&self) -> usize {
        self.x.len()
    }

    pub fn is_empty(&self) -> bool {
        self.x.is_empty()
    }

    /// Attack families present (sorted).
    pub fn families(&self) -> Vec<String> {
        self.family.iter().zip(&self.malicious).filter(|(_, &m)| m).map(|(f, _)| f.clone()).collect::<BTreeSet<_>>().into_iter().collect()
    }

    /// `n` random flows (with replacement only if there are fewer than `n`), as (features, family label).
    pub fn flows(&self, malicious: bool, n: usize, family: Option<&str>, rng: &mut Rng) -> Vec<(Features, String)> {
        let idx: Vec<usize> = (0..self.len()).filter(|&i| self.malicious[i] == malicious && (family.is_none() || !malicious || Some(self.family[i].as_str()) == family)).collect();
        if idx.is_empty() {
            return vec![];
        }
        let mut pool = idx.clone();
        rng.shuffle(&mut pool);
        (0..n).map(|k| if n <= idx.len() { pool[k] } else { idx[rng.next_u64() as usize % idx.len()] }).map(|i| (self.x[i], self.family[i].clone())).collect()
    }

    /// The first `limit` flows of a kind, in file order (deterministic: tests and the anchor set use this).
    pub fn first(&self, malicious: bool, family: Option<&str>, limit: usize) -> Vec<Features> {
        (0..self.len()).filter(|&i| self.malicious[i] == malicious && (family.is_none() || Some(self.family[i].as_str()) == family)).take(limit).map(|i| self.x[i]).collect()
    }
}
