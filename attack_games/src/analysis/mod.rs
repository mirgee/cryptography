//! Exact finite-space calculations and empirical statistical estimators.

mod analytic;
mod exact;
mod map_recovery;
mod security;
mod statistics;

pub use analytic::{pair_report, security_certificate, AnalyticPairReport, SecurityCertificate};
pub use exact::{
    conditional_distribution, conditional_distribution_with_limit, total_variation,
    CiphertextDistribution, PairAnalysis, SecurityCounterexample, DEFAULT_KEY_LIMIT,
};
pub use map_recovery::{map_recovery, recovery_probability};
pub use security::{
    check_perfect_security, check_perfect_security_for_messages, PerfectSecurityReport,
};
pub use statistics::{
    advantage_confidence_interval, ConfidenceInterval, RunningStats, CONFIDENCE_LEVEL_95,
    PROBABILITY_EPSILON,
};
