/// The confidence level used by the terminal interface.
pub const CONFIDENCE_LEVEL_95: f64 = 0.95;
const Z_95: f64 = 1.959_963_984_540_054;
/// Comparisons of exhaustively computed floating-point probabilities use this tolerance.
pub const PROBABILITY_EPSILON: f64 = 1e-12;

/// A two-sided interval for a population quantity.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ConfidenceInterval {
    /// Lower endpoint.
    pub low: f64,
    /// Upper endpoint.
    pub high: f64,
}

/// Sufficient statistics for an empirical bit-guessing experiment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunningStats {
    trials: u64,
    wins: u64,
}

impl RunningStats {
    /// Records one independent win/loss outcome.
    pub fn record(&mut self, won: bool) {
        self.trials += 1;
        self.wins += u64::from(won);
    }

    /// Number of completed trials.
    pub fn trials(self) -> u64 {
        self.trials
    }

    /// Number of successful trials.
    pub fn wins(self) -> u64 {
        self.wins
    }

    /// Empirical winning probability, or `None` before the first trial.
    pub fn winning_probability(self) -> Option<f64> {
        (self.trials > 0).then(|| self.wins as f64 / self.trials as f64)
    }

    /// `|Pr[win] - 1/2|`, as requested for bit-guessing advantage.
    pub fn advantage(self) -> Option<f64> {
        self.winning_probability()
            .map(|probability| (probability - 0.5).abs())
    }

    /// Wilson's 95% score interval for the winning probability.
    ///
    /// Unlike a normal approximation, this remains bounded and well behaved at
    /// zero or one and for small sample sizes.
    pub fn probability_confidence_interval(self) -> Option<ConfidenceInterval> {
        if self.trials == 0 {
            return None;
        }
        let n = self.trials as f64;
        let p = self.wins as f64 / n;
        let z2 = Z_95 * Z_95;
        let denominator = 1.0 + z2 / n;
        let center = (p + z2 / (2.0 * n)) / denominator;
        let radius = Z_95 * ((p * (1.0 - p) / n + z2 / (4.0 * n * n)).sqrt()) / denominator;
        Some(ConfidenceInterval {
            low: if self.wins == 0 {
                0.0
            } else {
                (center - radius).max(0.0)
            },
            high: if self.wins == self.trials {
                1.0
            } else {
                (center + radius).min(1.0)
            },
        })
    }

    /// The corresponding interval for `|p - 1/2|`.
    pub fn advantage_confidence_interval(self) -> Option<ConfidenceInterval> {
        self.probability_confidence_interval()
            .map(advantage_confidence_interval)
    }
}

/// Transforms a probability interval by `A(p) = |p - 1/2|`.
///
/// This computes the exact image of the interval, not a symmetric interval
/// around the point estimate. If the input contains 1/2, the lower bound is 0.
pub fn advantage_confidence_interval(interval: ConfidenceInterval) -> ConfidenceInterval {
    let low_distance = (interval.low - 0.5).abs();
    let high_distance = (interval.high - 0.5).abs();
    if interval.low <= 0.5 && interval.high >= 0.5 {
        ConfidenceInterval {
            low: 0.0,
            high: low_distance.max(high_distance),
        }
    } else {
        ConfidenceInterval {
            low: low_distance.min(high_distance),
            high: low_distance.max(high_distance),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ConfidenceInterval, RunningStats};

    fn close(actual: f64, expected: f64) {
        assert!((actual - expected).abs() < 1e-12, "{actual} != {expected}");
    }

    #[test]
    fn empty_and_degenerate_estimates_are_defined() {
        let empty = RunningStats::default();
        assert_eq!(empty.winning_probability(), None);
        assert_eq!(empty.probability_confidence_interval(), None);

        let mut all_wins = RunningStats::default();
        for _ in 0..10 {
            all_wins.record(true);
        }
        close(all_wins.winning_probability().unwrap(), 1.0);
        close(all_wins.advantage().unwrap(), 0.5);
        let interval = all_wins.probability_confidence_interval().unwrap();
        assert!(interval.low > 0.7 && interval.high == 1.0);
    }

    #[test]
    fn wilson_interval_matches_independent_fixture() {
        let mut stats = RunningStats::default();
        for _ in 0..60 {
            stats.record(true);
        }
        for _ in 0..40 {
            stats.record(false);
        }
        let interval = stats.probability_confidence_interval().unwrap();
        close(interval.low, 0.502_002_586_791_061_8);
        close(interval.high, 0.690_598_713_567_541_1);
    }

    #[test]
    fn advantage_interval_is_the_actual_absolute_value_image() {
        let transformed = super::advantage_confidence_interval(ConfidenceInterval {
            low: 0.2,
            high: 0.7,
        });
        close(transformed.low, 0.0);
        close(transformed.high, 0.3);

        let transformed = super::advantage_confidence_interval(ConfidenceInterval {
            low: 0.7,
            high: 0.9,
        });
        close(transformed.low, 0.2);
        close(transformed.high, 0.4);
    }
}
