use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use crate::analysis::RunningStats;
use crate::core::{Error, Result, SecurityGame, TrialOutcome};

/// Deterministic experiment parameters. The seed is always explicit internally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExperimentConfig {
    /// Number of independent trials.
    pub trials: u64,
    /// Root seed from which independent per-trial streams are derived.
    pub seed: u64,
}

impl ExperimentConfig {
    /// Validates trial counts before any worker is started.
    pub fn validate(self) -> Result<Self> {
        if self.trials == 0 {
            Err(Error::InvalidParameter(
                "the number of trials must be positive".to_owned(),
            ))
        } else {
            Ok(self)
        }
    }
}

/// One indexed trial and its public outcome.
#[derive(Clone, Debug)]
pub struct TrialRecord {
    /// Zero-based trial index.
    pub trial_index: u64,
    /// Public outcome and win/loss indicator.
    pub outcome: TrialOutcome,
}

/// A sequential deterministic experiment. It contains no terminal or thread code.
pub struct Experiment {
    game: Box<dyn SecurityGame>,
    config: ExperimentConfig,
    next_trial: u64,
    stats: RunningStats,
}

impl Experiment {
    /// Constructs an experiment over any security-game implementation.
    pub fn new(game: Box<dyn SecurityGame>, config: ExperimentConfig) -> Result<Self> {
        Ok(Self {
            game,
            config: config.validate()?,
            next_trial: 0,
            stats: RunningStats::default(),
        })
    }

    /// Immutable execution parameters.
    pub fn config(&self) -> ExperimentConfig {
        self.config
    }

    /// Current empirical sufficient statistics.
    pub fn stats(&self) -> RunningStats {
        self.stats
    }

    /// Executes the next trial, or returns `None` after the configured count.
    pub fn run_next(&mut self) -> Result<Option<TrialRecord>> {
        if self.next_trial == self.config.trials {
            return Ok(None);
        }
        let index = self.next_trial;
        let mut challenger_rng = ChaCha20Rng::from_seed(trial_seed(self.config.seed, index, 0));
        let mut adversary_rng = ChaCha20Rng::from_seed(trial_seed(self.config.seed, index, 1));
        let outcome = self
            .game
            .play_trial(&mut challenger_rng, &mut adversary_rng)?;
        self.stats.record(outcome.won);
        self.next_trial += 1;
        Ok(Some(TrialRecord {
            trial_index: index,
            outcome,
        }))
    }

    /// Runs to completion and retains every public record for inspection/testing.
    pub fn run_all(mut self) -> Result<ExperimentReport> {
        let mut records = Vec::new();
        while let Some(record) = self.run_next()? {
            records.push(record);
        }
        Ok(ExperimentReport {
            config: self.config,
            stats: self.stats,
            records,
        })
    }
}

/// Completed deterministic experiment output.
#[derive(Debug)]
pub struct ExperimentReport {
    /// Parameters needed to reproduce the run.
    pub config: ExperimentConfig,
    /// Final estimator state.
    pub stats: RunningStats,
    /// Public records in trial order.
    pub records: Vec<TrialRecord>,
}

const CHALLENGER_DOMAIN: u64 = 0x6a09_e667_f3bc_c909;
const ADVERSARY_DOMAIN: u64 = 0xbb67_ae85_84ca_a73b;

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut value = *state;
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn trial_seed(root: u64, trial: u64, stream: u64) -> [u8; 32] {
    let domain = if stream == 0 {
        CHALLENGER_DOMAIN
    } else {
        ADVERSARY_DOMAIN
    };
    // Incorporate the trial index explicitly before generating 256 seed bits.
    let mut index = trial;
    let mut state = root ^ domain ^ splitmix64(&mut index);
    let mut seed = [0u8; 32];
    for chunk in seed.chunks_exact_mut(8) {
        chunk.copy_from_slice(&splitmix64(&mut state).to_le_bytes());
    }
    seed
}

#[cfg(test)]
mod tests {
    use super::trial_seed;

    #[test]
    fn trial_streams_are_distinct_and_stable() {
        assert_eq!(trial_seed(7, 3, 0), trial_seed(7, 3, 0));
        assert_ne!(trial_seed(7, 3, 0), trial_seed(7, 3, 1));
        assert_ne!(trial_seed(7, 3, 0), trial_seed(7, 4, 0));
    }
}
