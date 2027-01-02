use std::collections::BTreeMap;

use crate::core::{Ciphertext, EnumerableCipher, Error, Message, Result};

use super::statistics::PROBABILITY_EPSILON;

/// Default maximum number of keys enumerated for one conditional distribution.
///
/// `256^2 = 65_536` keys fit comfortably, so two-byte message spaces still use
/// the enumerated path with its full heatmap and side-by-side tables. Larger
/// spaces fall back to the ciphers' analytic models.
pub const DEFAULT_KEY_LIMIT: usize = 65_536;
const DISTRIBUTION_SUM_TOLERANCE: f64 = 1e-9;

/// The conditional distribution `P_m(c) = Pr[E(K,m) = c]`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CiphertextDistribution {
    probabilities: BTreeMap<Ciphertext, f64>,
}

impl CiphertextDistribution {
    /// All ciphertexts with nonzero enumerated probability.
    pub fn probabilities(&self) -> &BTreeMap<Ciphertext, f64> {
        &self.probabilities
    }

    /// Looks up a ciphertext, treating omitted support as probability zero.
    pub fn probability(&self, ciphertext: &Ciphertext) -> f64 {
        self.probabilities.get(ciphertext).copied().unwrap_or(0.0)
    }

    /// Sum of all masses; useful for checking enumeration correctness.
    pub fn total_probability(&self) -> f64 {
        self.probabilities.values().sum()
    }

    /// Builds a distribution from explicit ciphertext probabilities.
    ///
    /// This is the escape hatch for small synthetic distributions that no
    /// cipher enumerates, e.g. the decision-rule exhaustions in
    /// `tests/likelihood_ratio_optimality.rs`. Every weight must be a finite
    /// probability in `[0, 1]` and the entries must sum to one within the
    /// enumeration tolerance; zero-probability entries are allowed and are
    /// treated like omitted support elsewhere.
    pub fn from_probabilities(probabilities: BTreeMap<Ciphertext, f64>) -> Result<Self> {
        for probability in probabilities.values() {
            if !probability.is_finite() || !(0.0..=1.0).contains(probability) {
                return Err(Error::InvalidParameter(format!(
                    "ciphertext probability must be finite and in [0, 1], got {probability}"
                )));
            }
        }
        let sum = probabilities.values().sum::<f64>();
        if (sum - 1.0).abs() > DISTRIBUTION_SUM_TOLERANCE {
            return Err(Error::InvalidParameter(format!(
                "ciphertext probabilities sum to {sum}, not 1"
            )));
        }
        Ok(Self { probabilities })
    }
}

/// A concrete violation of equal ciphertext distributions.
#[derive(Clone, Debug, PartialEq)]
pub struct SecurityCounterexample {
    /// First message.
    pub m0: Message,
    /// Second message.
    pub m1: Message,
    /// Ciphertext whose conditional probabilities differ.
    pub ciphertext: Ciphertext,
    /// `Pr[E(K,m0) = ciphertext]`.
    pub p0: f64,
    /// `Pr[E(K,m1) = ciphertext]`.
    pub p1: f64,
}

impl SecurityCounterexample {
    /// Absolute probability difference at this ciphertext.
    pub fn difference(&self) -> f64 {
        (self.p0 - self.p1).abs()
    }
}

/// Exact comparison for the two messages selected in a bit-guessing game.
#[derive(Clone, Debug)]
pub struct PairAnalysis {
    /// Distribution conditioned on the first message.
    pub distribution0: CiphertextDistribution,
    /// Distribution conditioned on the second message.
    pub distribution1: CiphertextDistribution,
    /// Total variation distance between the two distributions.
    pub total_variation: f64,
    /// Optimal success probability `(1 + TV) / 2`.
    pub optimal_success: f64,
    /// Optimal bit-guessing advantage `TV / 2`.
    pub optimal_advantage: f64,
    /// A witness if the distributions differ, choosing the largest discrepancy.
    pub counterexample: Option<SecurityCounterexample>,
}

impl PairAnalysis {
    /// Compares two previously enumerated distributions.
    pub fn new(
        m0: Message,
        m1: Message,
        distribution0: CiphertextDistribution,
        distribution1: CiphertextDistribution,
    ) -> Self {
        let total_variation = total_variation(&distribution0, &distribution1);
        let counterexample = largest_counterexample(m0, m1, &distribution0, &distribution1);
        Self {
            distribution0,
            distribution1,
            total_variation,
            optimal_success: (1.0 + total_variation) / 2.0,
            optimal_advantage: total_variation / 2.0,
            counterexample,
        }
    }
}

/// Exhaustively computes a conditional ciphertext distribution with a bounded key space.
pub fn conditional_distribution(
    cipher: &dyn EnumerableCipher,
    message: &[u8],
) -> Result<CiphertextDistribution> {
    conditional_distribution_with_limit(cipher, message, DEFAULT_KEY_LIMIT)
}

/// Exhaustively computes `P_m`, accounting for every weighted key.
///
/// The arithmetic is `f64`, so "exact" means exact enumeration rather than
/// statistical sampling, with a small documented floating-point tolerance.
pub fn conditional_distribution_with_limit(
    cipher: &dyn EnumerableCipher,
    message: &[u8],
    key_limit: usize,
) -> Result<CiphertextDistribution> {
    let keys = cipher.key_distribution(message.len(), key_limit)?;
    let mut weight_sum = 0.0;
    let mut probabilities = BTreeMap::<Ciphertext, f64>::new();

    for weighted in keys {
        if !weighted.probability.is_finite() || !(0.0..=1.0).contains(&weighted.probability) {
            return Err(Error::InvalidParameter(format!(
                "key distribution contains invalid weight {}",
                weighted.probability
            )));
        }
        weight_sum += weighted.probability;
        if weighted.probability == 0.0 {
            continue;
        }
        let ciphertext = cipher.encrypt(&weighted.key, message)?;
        *probabilities.entry(ciphertext).or_insert(0.0) += weighted.probability;
    }

    if (weight_sum - 1.0).abs() > DISTRIBUTION_SUM_TOLERANCE {
        return Err(Error::InvalidParameter(format!(
            "key probabilities sum to {weight_sum}, not 1"
        )));
    }
    if (probabilities.values().sum::<f64>() - 1.0).abs() > DISTRIBUTION_SUM_TOLERANCE {
        return Err(Error::InvalidParameter(
            "conditional ciphertext probabilities do not sum to 1".to_owned(),
        ));
    }
    Ok(CiphertextDistribution { probabilities })
}

/// Computes `1/2 * sum_c |P0(c) - P1(c)|` over the union of both supports.
pub fn total_variation(
    distribution0: &CiphertextDistribution,
    distribution1: &CiphertextDistribution,
) -> f64 {
    if distribution0 == distribution1 {
        return 0.0;
    }
    let mut sum = distribution0
        .probabilities
        .iter()
        .map(|(ciphertext, p0)| (p0 - distribution1.probability(ciphertext)).abs())
        .sum::<f64>();
    sum += distribution1
        .probabilities
        .iter()
        .filter(|(ciphertext, _)| !distribution0.probabilities.contains_key(*ciphertext))
        .map(|(_, p1)| p1.abs())
        .sum::<f64>();
    (0.5 * sum).clamp(0.0, 1.0)
}

pub(crate) fn largest_counterexample(
    m0: Message,
    m1: Message,
    distribution0: &CiphertextDistribution,
    distribution1: &CiphertextDistribution,
) -> Option<SecurityCounterexample> {
    if distribution0 == distribution1 {
        return None;
    }
    let mut best: Option<SecurityCounterexample> = None;
    let mut consider = |ciphertext: &Ciphertext, p0: f64, p1: f64| {
        let difference = (p0 - p1).abs();
        if difference > PROBABILITY_EPSILON
            && best
                .as_ref()
                .is_none_or(|current| difference > current.difference())
        {
            best = Some(SecurityCounterexample {
                m0: m0.clone(),
                m1: m1.clone(),
                ciphertext: ciphertext.clone(),
                p0,
                p1,
            });
        }
    };

    for (ciphertext, p0) in &distribution0.probabilities {
        consider(ciphertext, *p0, distribution1.probability(ciphertext));
    }
    for (ciphertext, p1) in &distribution1.probabilities {
        if !distribution0.probabilities.contains_key(ciphertext) {
            consider(ciphertext, 0.0, *p1);
        }
    }
    best
}
