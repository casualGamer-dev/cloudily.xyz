//! The detector network: MLP N_IN -> 128 -> 64 -> 1 (ReLU, dropout while training), std only.
//!
//! Format and training step are specified in docs/MODEL_FORMAT.md. `tests/golden/rust` (made from the Python reference) pins
//! this implementation: scores, one Adam step, and FedAvg must match the Python agent.

use std::fmt;

pub const MAGIC: &[u8; 4] = b"CBM1";
pub const N_IN: usize = 45;
pub const H1: usize = 128;
pub const H2: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub enum ModelError {
    BadMagic,
    BadLength { got: usize, want: usize },
    NotFinite,
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ModelError::BadMagic => write!(f, "not a CBM1 model file (legacy torch weights are not accepted)"),
            ModelError::BadLength { got, want } => write!(f, "model file is {got} bytes, expected {want}"),
            ModelError::NotFinite => write!(f, "model contains NaN or infinite weights"),
        }
    }
}

impl std::error::Error for ModelError {}

/// Element counts of W1, b1, W2, b2, W3, b3 (torch nn.Linear layout: weights are (out, in), row-major).
pub fn sizes(n_in: usize) -> [usize; 6] {
    [H1 * n_in, H1, H2 * H1, H2, H2, 1]
}

pub type Params = [Vec<f32>; 6];

#[derive(Clone, Debug, PartialEq)]
pub struct Mlp {
    pub n_in: usize,
    pub p: Params,
}

struct Cache {
    z1: Vec<f32>,
    a1: Vec<f32>,
    z2: Vec<f32>,
    a2: Vec<f32>,
    z3: Vec<f32>,
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

pub fn sigmoid(x: f32) -> f32 {
    0.5 * (1.0 + (0.5 * x).tanh()) // stable for large |x|
}

impl Mlp {
    pub fn from_bytes(data: &[u8], n_in: usize) -> Result<Mlp, ModelError> {
        let sz = sizes(n_in);
        let want = MAGIC.len() + 4 * sz.iter().sum::<usize>();
        if data.len() < MAGIC.len() || &data[..MAGIC.len()] != MAGIC {
            return Err(ModelError::BadMagic);
        }
        if data.len() != want {
            return Err(ModelError::BadLength { got: data.len(), want });
        }
        let mut off = MAGIC.len();
        let mut p: Params = Default::default();
        for (i, &n) in sz.iter().enumerate() {
            let v: Vec<f32> = data[off..off + 4 * n]
                .chunks_exact(4)
                .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            if v.iter().any(|x| !x.is_finite()) {
                return Err(ModelError::NotFinite);
            }
            p[i] = v;
            off += 4 * n;
        }
        Ok(Mlp { n_in, p })
    }

    /// Build from the flat parameter vector (the order of the file, without the magic).
    pub fn from_flat(flat: &[f32], n_in: usize) -> Mlp {
        let mut p: Params = Default::default();
        let mut off = 0;
        for (i, &n) in sizes(n_in).iter().enumerate() {
            p[i] = flat[off..off + n].to_vec();
            off += n;
        }
        Mlp { n_in, p }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for v in &self.p {
            for x in v {
                out.extend_from_slice(&x.to_le_bytes());
            }
        }
        out
    }

    fn forward(&self, z: &[f32], n: usize, mask: Option<&[f32]>) -> Cache {
        let ni = self.n_in;
        let [w1, b1, w2, b2, w3, b3] = &self.p;
        let mut z1 = vec![0f32; n * H1];
        let mut a1 = vec![0f32; n * H1];
        for i in 0..n {
            let x = &z[i * ni..(i + 1) * ni];
            for j in 0..H1 {
                let v = dot(x, &w1[j * ni..(j + 1) * ni]) + b1[j];
                z1[i * H1 + j] = v;
                a1[i * H1 + j] = v.max(0.0) * mask.map_or(1.0, |m| m[i * H1 + j]);
            }
        }
        let mut z2 = vec![0f32; n * H2];
        let mut a2 = vec![0f32; n * H2];
        let mut z3 = vec![0f32; n];
        for i in 0..n {
            let a = &a1[i * H1..(i + 1) * H1];
            for k in 0..H2 {
                let v = dot(a, &w2[k * H1..(k + 1) * H1]) + b2[k];
                z2[i * H2 + k] = v;
                a2[i * H2 + k] = v.max(0.0);
            }
            z3[i] = dot(&a2[i * H2..(i + 1) * H2], w3) + b3[0];
        }
        Cache { z1, a1, z2, a2, z3 }
    }

    /// Malicious probability for each of the `n` prepared rows in `z` (n * n_in values).
    pub fn predict(&self, z: &[f32], n: usize) -> Vec<f32> {
        self.forward(z, n, None).z3.into_iter().map(sigmoid).collect()
    }

    /// Gradients of the mean binary cross-entropy with logits. `mask` is the already-scaled dropout mask on the first hidden layer (n * H1).
    pub fn grads(&self, z: &[f32], y: &[f32], n: usize, mask: Option<&[f32]>) -> Params {
        let ni = self.n_in;
        let c = self.forward(z, n, mask);
        let [_, _, w2, _, w3, _] = &self.p;
        let mut g: Params = [vec![0.0; H1 * ni], vec![0.0; H1], vec![0.0; H2 * H1], vec![0.0; H2], vec![0.0; H2], vec![0.0; 1]];
        let mut dz2 = vec![0f32; H2];
        let mut dz1 = vec![0f32; H1];
        for i in 0..n {
            let dz3 = (sigmoid(c.z3[i]) - y[i]) / n as f32;
            let a2 = &c.a2[i * H2..(i + 1) * H2];
            for k in 0..H2 {
                g[4][k] += dz3 * a2[k];
                dz2[k] = if c.z2[i * H2 + k] > 0.0 { dz3 * w3[k] } else { 0.0 };
            }
            g[5][0] += dz3;
            let a1 = &c.a1[i * H1..(i + 1) * H1];
            dz1.iter_mut().for_each(|v| *v = 0.0);
            for k in 0..H2 {
                let d = dz2[k];
                if d == 0.0 {
                    continue;
                }
                g[3][k] += d;
                for j in 0..H1 {
                    g[2][k * H1 + j] += d * a1[j];
                    dz1[j] += d * w2[k * H1 + j];
                }
            }
            let x = &z[i * ni..(i + 1) * ni];
            for j in 0..H1 {
                let d = dz1[j] * mask.map_or(1.0, |m| m[i * H1 + j]) * if c.z1[i * H1 + j] > 0.0 { 1.0 } else { 0.0 };
                if d == 0.0 {
                    continue;
                }
                g[1][j] += d;
                for (gw, xv) in g[0][j * ni..(j + 1) * ni].iter_mut().zip(x) {
                    *gw += d * xv;
                }
            }
        }
        g
    }

    /// Mini-batch Adam training (the on-device fine-tune). `z` is n * n_in prepared rows, `y` the 0/1 labels.
    pub fn fit(&mut self, z: &[f32], y: &[f32], epochs: usize, lr: f32, batch: usize, dropout: f32, seed: u64) {
        let (ni, n) = (self.n_in, y.len());
        let mut rng = Rng::new(seed);
        let mut adam = Adam::new(&self.p);
        let mut order: Vec<usize> = (0..n).collect();
        let (mut zb, mut yb) = (Vec::with_capacity(batch * ni), Vec::with_capacity(batch));
        for _ in 0..epochs {
            rng.shuffle(&mut order);
            for chunk in order.chunks(batch) {
                zb.clear();
                yb.clear();
                for &r in chunk {
                    zb.extend_from_slice(&z[r * ni..(r + 1) * ni]);
                    yb.push(y[r]);
                }
                let mask: Option<Vec<f32>> = (dropout > 0.0).then(|| {
                    (0..chunk.len() * H1).map(|_| if rng.f32() >= dropout { 1.0 / (1.0 - dropout) } else { 0.0 }).collect()
                });
                let g = self.grads(&zb, &yb, chunk.len(), mask.as_deref());
                adam.step(&mut self.p, &g, lr);
            }
        }
    }
}

/// Adam as torch.optim.Adam: bias-corrected, betas (0.9, 0.999), eps 1e-8, no weight decay.
pub struct Adam {
    m: Params,
    v: Params,
    t: i32,
}

impl Adam {
    pub fn new(like: &Params) -> Adam {
        let zeros = || -> Params { std::array::from_fn(|i| vec![0.0; like[i].len()]) };
        Adam { m: zeros(), v: zeros(), t: 0 }
    }

    pub fn step(&mut self, params: &mut Params, grads: &Params, lr: f32) {
        const B1: f64 = 0.9;
        const B2: f64 = 0.999;
        self.t += 1;
        let step_size = (lr as f64 / (1.0 - B1.powi(self.t))) as f32;
        let bc2 = (1.0 - B2.powi(self.t)).sqrt() as f32;
        for i in 0..6 {
            for ((p, g), (m, v)) in params[i].iter_mut().zip(&grads[i]).zip(self.m[i].iter_mut().zip(self.v[i].iter_mut())) {
                *m = *m * B1 as f32 + (1.0 - B1 as f32) * g;
                *v = *v * B2 as f32 + (1.0 - B2 as f32) * g * g;
                *p -= step_size * *m / (v.sqrt() / bc2 + 1e-8);
            }
        }
    }
}

/// Weight of one submission in the average: its self-declared sample count, limited to `max_weight` (a peer cannot buy influence).
pub fn sample_weight(count: u64, max_weight: u64) -> u64 {
    count.clamp(1, max_weight.max(1))
}

/// FedAvg: the weighted mean of each parameter array.
pub fn fedavg(models: &[Mlp], weights: &[u64]) -> Mlp {
    assert!(!models.is_empty() && models.len() == weights.len());
    let total = weights.iter().sum::<u64>() as f32;
    let p: Params = std::array::from_fn(|i| {
        let mut acc = vec![0f32; models[0].p[i].len()];
        for (m, &w) in models.iter().zip(weights) {
            for (a, x) in acc.iter_mut().zip(&m.p[i]) {
                *a += w as f32 * x;
            }
        }
        acc.iter_mut().for_each(|a| *a /= total);
        acc
    });
    Mlp { n_in: models[0].n_in, p }
}

/// Small deterministic PRNG (splitmix64): dropout masks and shuffles do not need more, and it keeps the binary dependency-free.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in [0, 1).
    pub fn f32(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }

    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            v.swap(i, (self.next_u64() % (i as u64 + 1)) as usize);
        }
    }
}
