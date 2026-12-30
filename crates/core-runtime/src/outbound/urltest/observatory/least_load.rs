use super::{Health, Span};
use anyhow::{Result, ensure};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::cmp::Reverse;
use std::time::Duration;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    costs: Vec<Cost>,
    baselines: Vec<Span>,
    expected: i32,
    #[serde(rename = "maxRTT")]
    max_rtt: Span,
    tolerance: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cost {
    #[serde(rename = "match")]
    pattern: String,
    #[serde(default)]
    regexp: bool,
    #[serde(default)]
    value: f64,
}

pub(in crate::outbound::urltest) struct LeastLoad {
    factors: Vec<f64>,
    baselines: Vec<Duration>,
    expected: usize,
    max_rtt: Duration,
    tolerance: f64,
}

impl LeastLoad {
    pub(super) fn build(settings: Option<&Value>, members: &[String]) -> Result<Self> {
        let options = settings
            .map(Settings::deserialize)
            .transpose()?
            .unwrap_or_default();
        let mut factors = vec![None; members.len()];
        if !options.costs.is_empty() {
            let number = Regex::new(r"[0-9]+(?:\.[0-9]+)?")?;
            for cost in options.costs {
                ensure!(!cost.pattern.is_empty(), "empty cost match");
                let pattern = cost.regexp.then(|| Regex::new(&cost.pattern)).transpose()?;
                for (tag, factor) in members.iter().zip(&mut factors) {
                    if factor.is_some() {
                        continue;
                    }
                    let matched = match &pattern {
                        Some(pattern) => pattern.find(tag).map(|m| m.as_str()),
                        None => tag.contains(&cost.pattern).then_some(cost.pattern.as_str()),
                    };
                    if let Some(text) = matched.filter(|s| !s.is_empty()) {
                        let value = if cost.value > 0.0 {
                            cost.value
                        } else {
                            number
                                .find(text)
                                .and_then(|m| m.as_str().parse().ok())
                                .unwrap_or(1.0)
                        };
                        ensure!(value.is_finite(), "invalid cost");
                        *factor = Some(value.sqrt());
                    }
                }
            }
        }
        Ok(Self {
            factors: factors.into_iter().map(|f| f.unwrap_or(1.0)).collect(),
            baselines: options
                .baselines
                .into_iter()
                .map(|b| b.0)
                .filter(|b| !b.is_zero())
                .collect(),
            expected: options.expected.max(0) as usize,
            max_rtt: options.max_rtt.0,
            tolerance: options.tolerance.clamp(0.0, 1.0),
        })
    }

    pub(in crate::outbound::urltest) fn single(&self) -> bool {
        self.baselines.is_empty() && self.expected <= 1
    }

    pub(super) fn select(
        &self,
        members: &[String],
        candidates: impl Iterator<Item = (usize, Option<Health>)>,
    ) -> Vec<usize> {
        let ranked = candidates.filter_map(|(pos, sample)| {
            let h = sample.filter(Health::alive)?;
            if (!self.max_rtt.is_zero() && h.average >= self.max_rtt)
                || (self.tolerance > 0.0 && h.failed as f64 / h.total as f64 > self.tolerance)
            {
                return None;
            }
            let cost =
                Duration::from_nanos((h.deviation.as_nanos() as f64 * self.factors[pos]) as u64);
            Some((
                cost,
                h.average,
                h.failed,
                Reverse(h.total),
                &members[pos],
                pos,
            ))
        });
        if self.single() {
            return ranked.min().map(|item| item.5).into_iter().collect();
        }
        let mut ranked: Vec<_> = ranked.collect();
        ranked.sort_unstable();
        let mut count = 0;
        for &baseline in &self.baselines {
            count = count.max(ranked.partition_point(|item| item.0 < baseline));
            if count >= self.expected.max(1) {
                break;
            }
        }
        // Without baselines the default is one best exit. With baselines,
        // expected=0 permits an empty result and therefore fallbackTag.
        count = count
            .max(self.expected)
            .max(usize::from(self.baselines.is_empty()));
        ranked.into_iter().take(count).map(|item| item.5).collect()
    }
}
