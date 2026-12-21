//! Exact finite-space calculations and empirical statistical estimators.

mod exact;
mod secrecy;
mod statistics;

pub use exact::{
    conditional_distribution, conditional_distribution_with_limit, total_variation,
    CiphertextDistribution, PairAnalysis, SecrecyCounterexample, DEFAULT_KEY_LIMIT,
};
pub use secrecy::{
    check_perfect_secrecy, check_perfect_secrecy_for_messages, PerfectSecrecyReport,
};
pub use statistics::{
    advantage_confidence_interval, ConfidenceInterval, RunningStats, CONFIDENCE_LEVEL_95,
    PROBABILITY_EPSILON,
};
