//! The Rust agent must agree with the Python reference. Fixtures: tests/golden/rust (made by ai/make_golden_rust.py).

use std::{fs, net::Ipv4Addr, path::PathBuf};

use cloudily_agent::capture::parse_frame;
use cloudily_agent::detector::{prep, Detector};
use cloudily_agent::flowmeter::{Flow, FlowMeter, Key, FEATURE_NAMES};
use cloudily_agent::model::{fedavg, sample_weight, Adam, Mlp, ModelError, Rng, N_IN};
use serde_json::Value;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn gold(name: &str) -> PathBuf {
    root().join("tests/golden/rust").join(name)
}

fn f32s(name: &str) -> Vec<f32> {
    fs::read(gold(name)).unwrap().chunks_exact(4).map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect()
}

fn max_diff(a: &[f32], b: &[f32]) -> f32 {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).map(|(x, y)| (x - y).abs()).fold(0.0, f32::max)
}

fn json(name: &str) -> Value {
    serde_json::from_slice(&fs::read(gold(name)).unwrap()).unwrap()
}

fn detector() -> Detector {
    Detector::load(&root().join("models/cloudboot.bin"), &root().join("models/cloudboot_meta.json")).unwrap()
}

#[test]
fn scores_match_python() {
    let d = detector();
    let got = d.score(&f32s("mlp_X.f32"));
    assert!(max_diff(&got, &f32s("mlp_scores.f32")) < 1e-5);
}

#[test]
fn feature_names_match_the_trained_model() {
    let d = detector();
    assert_eq!(d.features, FEATURE_NAMES.to_vec());
    assert_eq!(d.features.len(), N_IN);
}

#[test]
fn one_adam_step_matches_torch() {
    let flat0 = f32s("mlp_p0.f32");
    let mut net = Mlp::from_flat(&flat0, N_IN);
    let (zb, yb) = (f32s("mlp_Zb.f32"), f32s("mlp_yb.f32"));
    let g = net.grads(&zb, &yb, yb.len(), None); // dropout off, like the torch reference run
    let flat_g: Vec<f32> = g.iter().flatten().copied().collect();
    assert!(max_diff(&flat_g, &f32s("mlp_g.f32")) < 1e-5, "gradient differs from torch");
    let mut p = net.p.clone();
    Adam::new(&p).step(&mut p, &g, 5e-4);
    net.p = p;
    let flat1: Vec<f32> = net.p.iter().flatten().copied().collect();
    // 1e-4, still far below the learning rate (5e-4): the model masks 9 inputs, so their weights see gradients near 1e-9, and Adam turns tiny float32
    // differences in such gradients into step differences of up to ~2e-5; a real error would show up as steps of about 5e-4
    assert!(max_diff(&flat1, &f32s("mlp_p1.f32")) < 1e-4, "weights after one Adam step differ from torch");
}

#[test]
fn model_file_round_trips_and_bad_files_are_rejected() {
    let raw = fs::read(root().join("models/cloudboot.bin")).unwrap();
    assert_eq!(Mlp::from_bytes(&raw, N_IN).unwrap().to_bytes(), raw);
    let mut pk = raw.clone();
    pk[..4].copy_from_slice(b"PK\x03\x04"); // e.g. an old torch zip
    assert_eq!(Mlp::from_bytes(&pk, N_IN), Err(ModelError::BadMagic));
    assert!(matches!(Mlp::from_bytes(&raw[..raw.len() - 4], N_IN), Err(ModelError::BadLength { .. })));
    let mut nan = raw.clone();
    nan[8..12].copy_from_slice(&f32::NAN.to_le_bytes());
    assert_eq!(Mlp::from_bytes(&nan, N_IN), Err(ModelError::NotFinite));
}

#[test]
fn fedavg_matches_python_and_caps_weights() {
    let m = json("manifest.json");
    let counts: Vec<u64> = m["fedavg"]["counts"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect();
    let max_w = m["fedavg"]["max_weight"].as_u64().unwrap();
    let weights: Vec<u64> = counts.iter().map(|&c| sample_weight(c, max_w)).collect();
    assert_eq!(weights, m["fedavg"]["weights"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect::<Vec<_>>());
    let load = |f: &str| Mlp::from_bytes(&fs::read(gold(f)).unwrap(), N_IN).unwrap();
    let (a, b, want) = (load("fedavg_a.cbm1"), load("fedavg_b.cbm1"), load("fedavg_out.cbm1"));
    let got = fedavg(&[a.clone(), b.clone()], &weights);
    let flat = |m: &Mlp| m.p.iter().flatten().copied().collect::<Vec<f32>>();
    assert!(max_diff(&flat(&got), &flat(&want)) < 1e-6);
    assert!(max_diff(&flat(&fedavg(&[a, b], &counts)), &flat(&want)) > 1e-4, "the cap must change the result");
}

#[test]
fn fit_separates_two_clusters() {
    let mut net = detector().net;
    let mut rng = Rng::new(7);
    let (mut z, mut y) = (Vec::new(), Vec::new());
    for i in 0..400 {
        let c = if i < 200 { -1.0 } else { 1.0 };
        z.extend((0..N_IN).map(|_| c + (rng.f32() - 0.5) * 0.6));
        y.push((i >= 200) as u8 as f32);
    }
    net.fit(&z, &y, 20, 1e-3, 128, 0.1, 1);
    let p = net.predict(&z, 400);
    assert!(p[..200].iter().filter(|&&v| v < 0.5).count() > 190 && p[200..].iter().filter(|&&v| v > 0.5).count() > 190);
}

#[test]
fn prep_handles_zero_and_negative() {
    let (mean, std) = (vec![0.0; 3], vec![1.0; 3]);
    let out = prep(&[0.0, -1.0, 1.0], &mean, &std);
    assert_eq!(out[0], 0.0);
    assert!((out[1] + 2f32.ln()).abs() < 1e-6 && (out[2] - 2f32.ln()).abs() < 1e-6);
}

#[test]
fn frame_parser_matches_python() {
    let cases = json("frames.json");
    let cases = cases.as_array().unwrap();
    assert!(cases.len() > 300);
    for (i, c) in cases.iter().enumerate() {
        let hex = c["hex"].as_str().unwrap();
        let frame: Vec<u8> = (0..hex.len() / 2).map(|k| u8::from_str_radix(&hex[2 * k..2 * k + 2], 16).unwrap()).collect();
        let got = parse_frame(&frame).map(|p| {
            let ip = |a: [u8; 4]| Ipv4Addr::from(a).to_string();
            (ip(p.key.src), ip(p.key.dst), p.key.sport as u64, p.key.dport as u64, p.key.proto as u64, p.payload as u64, p.flags as u64)
        });
        let want = c["expect"].as_array().map(|e| {
            (e[0].as_str().unwrap().to_string(), e[1].as_str().unwrap().to_string(), e[2].as_u64().unwrap(), e[3].as_u64().unwrap(),
             e[4].as_u64().unwrap(), e[5].as_u64().unwrap(), e[6].as_u64().unwrap())
        });
        assert_eq!(got, want, "frame {i}");
    }
}

fn key_of(s: &str, d: &str, sp: u64, dp: u64, pr: u64) -> Key {
    Key { src: s.parse::<Ipv4Addr>().unwrap().octets(), dst: d.parse::<Ipv4Addr>().unwrap().octets(), sport: sp as u16, dport: dp as u16, proto: pr as u8 }
}

#[test]
fn flow_meter_matches_python_features() {
    let g = json("flows.json");
    let mut fm = FlowMeter::default();
    for p in g["packets"].as_array().unwrap() {
        let key = key_of(p[0].as_str().unwrap(), p[1].as_str().unwrap(), p[2].as_u64().unwrap(), p[3].as_u64().unwrap(), p[4].as_u64().unwrap());
        fm.add(key, p[5].as_u64().unwrap() as u32, p[6].as_u64().unwrap() as u8, p[7].as_f64().unwrap());
    }
    let done: Vec<Flow> = fm.expire(g["expire_at"].as_f64().unwrap());
    let expect = g["expect"].as_object().unwrap();
    assert_eq!(done.len(), expect.len());
    assert_eq!(fm.active(), 0);
    for f in done {
        let k = f.key;
        let name = format!("{}|{}|{}|{}|{}", Ipv4Addr::from(k.src), Ipv4Addr::from(k.dst), k.sport, k.dport, k.proto);
        let want = expect.get(&name).unwrap_or_else(|| panic!("unexpected flow {name}"));
        for (feat, got) in FEATURE_NAMES.iter().zip(f.features()) {
            let w = want[*feat].as_f64().unwrap();
            assert!((got - w).abs() <= 1e-6 + 1e-9 * w.abs(), "{name} {feat}: rust {got} vs python {w}");
        }
    }
}

#[test]
fn flow_table_is_capped() {
    let mut fm = FlowMeter::with_max_flows(10);
    for i in 0..100u16 {
        fm.add(key_of("9.9.9.9", "1.1.1.1", 1000 + i as u64, 80, 6), 0, 0x02, 1.0);
    }
    assert_eq!((fm.active(), fm.rejected), (10, 90));
    fm.add(key_of("9.9.9.9", "1.1.1.1", 1000, 80, 6), 5, 0x10, 1.1); // an already-tracked flow still updates
    assert_eq!(fm.rejected, 90);
}

#[test]
fn embedded_model_is_the_shipped_model_and_scores_like_python() {
    let embedded = Detector::embedded().unwrap();
    assert_eq!(embedded.net.to_bytes(), fs::read(root().join("models/cloudboot.bin")).unwrap());
    assert!(max_diff(&embedded.score(&f32s("mlp_X.f32")), &f32s("mlp_scores.f32")) < 1e-5);
    let replay = cloudily_agent::replay::Replay::embedded().unwrap();
    assert_eq!(replay.len(), 3551);
}
