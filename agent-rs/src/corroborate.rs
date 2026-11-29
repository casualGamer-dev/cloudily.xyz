//! Two independent witnesses are stronger than one: remembers, per source, when the model last flagged it and when a rule (SSH, scan, web log) last fired,
//! so whichever comes second can say "the other one saw it too". Bounded; entries expire after `WINDOW` seconds.

use std::collections::HashMap;

use crate::flowmeter::Ip;

pub const WINDOW: f64 = 600.0;
const MAX: usize = 4096;

#[derive(Default)]
pub struct Corroboration {
    model: HashMap<Ip, (f64, f32)>,
    rule: HashMap<Ip, (f64, String)>,
}

fn trim<V>(m: &mut HashMap<Ip, (f64, V)>, t: f64) {
    if m.len() >= MAX {
        m.retain(|_, (at, _)| t - *at < WINDOW);
        if m.len() >= MAX {
            m.clear(); // a flood of distinct sources: forget everything rather than grow
        }
    }
}

impl Corroboration {
    /// The model flagged `ip`. Returns the text of a rule that fired for it within the window, if any.
    pub fn note_model(&mut self, ip: Ip, score: f32, t: f64) -> Option<String> {
        trim(&mut self.model, t);
        self.model.insert(ip, (t, score));
        self.rule.get(&ip).filter(|(at, _)| t - *at < WINDOW).map(|(_, text)| text.clone())
    }

    /// A rule fired for `ip` (`text` = "rule: reason"). Returns the model's score if it flagged it within the window.
    pub fn note_rule(&mut self, ip: Ip, text: String, t: f64) -> Option<f32> {
        trim(&mut self.rule, t);
        self.rule.insert(ip, (t, text));
        self.model.get(&ip).filter(|(at, _)| t - *at < WINDOW).map(|(_, s)| *s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: Ip = [198, 51, 100, 1];
    const B: Ip = [198, 51, 100, 2];

    #[test]
    fn whichever_comes_second_hears_about_the_first() {
        let mut c = Corroboration::default();
        assert_eq!(c.note_model(A, 0.9, 100.0), None, "alone, nothing to corroborate");
        assert_eq!(c.note_rule(A, "ssh-bruteforce: 5 failed".into(), 150.0), Some(0.9));
        assert_eq!(c.note_rule(B, "port-scan".into(), 100.0), None);
        assert_eq!(c.note_model(B, 0.8, 120.0), Some("port-scan".into()));
    }

    #[test]
    fn different_sources_never_corroborate_each_other_and_old_evidence_expires() {
        let mut c = Corroboration::default();
        c.note_model(A, 0.9, 0.0);
        assert_eq!(c.note_rule(B, "x".into(), 1.0), None);
        assert_eq!(c.note_rule(A, "x".into(), WINDOW + 1.0), None, "ten minutes later it is a different story");
    }

    #[test]
    fn memory_is_bounded() {
        let mut c = Corroboration::default();
        for i in 0..(3 * MAX as u32) {
            c.note_model(i.to_be_bytes(), 0.9, 0.0);
        }
        assert!(c.model.len() <= MAX);
    }
}
