//! Exact analytic operations on compact conditional-distribution models.
//!
//! Enumeration is exponential in the message length, but the built-in ciphers
//! have enough structure that the pair total variation, its largest-discrepancy
//! witness, and a whole-space security verdict can all be derived in closed
//! form from a [`DistributionModel`]. Everything here is exact arithmetic —
//! no sampling and no support enumeration — and is cross-checked against the
//! enumerated path by tests for spaces where both are feasible.

use crate::core::{Ciphertext, DistributionModel, Message};

use super::SecurityCounterexample;

/// Exact pairwise comparison derived from a compact model, without enumeration.
#[derive(Clone, Debug, PartialEq)]
pub struct AnalyticPairReport {
    /// Total variation distance between the two conditional distributions.
    pub total_variation: f64,
    /// Optimal success probability `(1 + TV) / 2`.
    pub optimal_success: f64,
    /// Optimal bit-guessing advantage `TV / 2`.
    pub optimal_advantage: f64,
    /// A largest-discrepancy witness if the distributions differ.
    pub counterexample: Option<SecurityCounterexample>,
}

/// A whole-space perfect-security verdict together with its argument.
#[derive(Clone, Debug, PartialEq)]
pub enum SecurityCertificate {
    /// The conditional distribution is provably message-independent.
    Perfect {
        /// The argument for the entire `256^n` message space.
        reason: String,
    },
    /// An explicit message pair over the entire space disproves the claim.
    Insecure {
        /// Probability witness.
        counterexample: SecurityCounterexample,
        /// Why the construction cannot hide its messages.
        reason: String,
    },
}

/// Computes the exact pairwise comparison for two equal-length messages.
///
/// The messages must have the model's byte length; the challenge-pair
/// validation guarantees this at every call site.
pub fn pair_report(model: &DistributionModel, m0: &[u8], m1: &[u8]) -> AnalyticPairReport {
    let (total_variation, counterexample) = match model {
        DistributionModel::Uniform { .. } => (0.0, None),
        DistributionModel::PointMass { .. } => {
            if m0 == m1 {
                (0.0, None)
            } else {
                let ciphertext = Ciphertext::new(m0.to_vec());
                (1.0, Some(witness(model, m0, m1, ciphertext)))
            }
        }
        DistributionModel::ProductBits { byte_len, prob_one } => {
            if *prob_one == 0.5 {
                (0.0, None)
            } else {
                product_bits_pair(*byte_len, *prob_one, m0, m1, model)
            }
        }
        DistributionModel::RepeatedKey { key_len, .. } => {
            if difference_is_periodic(m0, m1, *key_len) {
                (0.0, None)
            } else {
                let ciphertext = Ciphertext::new(m0.to_vec());
                (1.0, Some(witness(model, m0, m1, ciphertext)))
            }
        }
        DistributionModel::LeakedBit { bit_index, .. } => {
            if bit_of(m0, *bit_index) == bit_of(m1, *bit_index) {
                (0.0, None)
            } else {
                let ciphertext =
                    Ciphertext::with_leaked_bit(vec![0; m0.len()], bit_of(m0, *bit_index));
                (1.0, Some(witness(model, m0, m1, ciphertext)))
            }
        }
    };
    AnalyticPairReport {
        total_variation,
        optimal_success: (1.0 + total_variation) / 2.0,
        optimal_advantage: total_variation / 2.0,
        counterexample,
    }
}

/// Computes a whole-space security verdict from the model alone.
pub fn security_certificate(model: &DistributionModel) -> SecurityCertificate {
    let byte_len = model.byte_len();
    match model {
        DistributionModel::Uniform { .. } => SecurityCertificate::Perfect {
            reason: "uniform key: identical 2^(-8n) distribution for every message".to_owned(),
        },
        DistributionModel::PointMass { .. } => {
            let (m0, m1) = zero_and_last_bit(byte_len);
            SecurityCertificate::Insecure {
                reason: "E(k,m) = m: disjoint supports for distinct messages".to_owned(),
                counterexample: witness(model, &m0, &m1, Ciphertext::new(m0.clone())),
            }
        }
        DistributionModel::ProductBits { prob_one, .. } => {
            if *prob_one == 0.5 {
                SecurityCertificate::Perfect {
                    reason: "p = 1/2: uniform key, identical 2^(-8n) distribution".to_owned(),
                }
            } else {
                let (m0, m1) = zero_and_last_bit(byte_len);
                SecurityCertificate::Insecure {
                    reason: "biased key bits: message-dependent distribution".to_owned(),
                    counterexample: pair_report(model, &m0, &m1)
                        .counterexample
                        .expect("a biased key distinguishes some message pair"),
                }
            }
        }
        DistributionModel::RepeatedKey { key_len, .. } => {
            if *key_len >= byte_len {
                SecurityCertificate::Perfect {
                    reason: "the key covers the message: an effective one-time pad".to_owned(),
                }
            } else {
                let (m0, m1) = zero_and_last_bit(byte_len);
                SecurityCertificate::Insecure {
                    reason: format!("only 256^{key_len} keys cannot hide 256^{byte_len} messages"),
                    counterexample: witness(model, &m0, &m1, Ciphertext::new(m0.clone())),
                }
            }
        }
        DistributionModel::LeakedBit { bit_index, .. } => {
            let m0 = vec![0u8; byte_len];
            let mut m1 = vec![0u8; byte_len];
            m1[bit_index / 8] = 1 << (bit_index % 8);
            SecurityCertificate::Insecure {
                reason: format!("plaintext bit {bit_index} is included in every ciphertext"),
                counterexample: witness(
                    model,
                    &m0,
                    &m1,
                    Ciphertext::with_leaked_bit(vec![0; byte_len], false),
                ),
            }
        }
    }
}

/// Exact total variation for the independent-bit model.
///
/// For coordinates where the messages agree the marginals coincide; for the
/// `a` coordinates `(m0,m1) = (0,1)` and the `b` coordinates `(1,0)` the
/// marginals are flipped. Both `P0(c)` and `P1(c)` then depend on `c` only
/// through `s = w_A - w_B` (the weight difference on the two classes), so the
/// overlap `sum_c min(P0, P1)` collapses to a sum over `a+b+1` values of `s`
/// with binomial multiplicities.
fn product_bits_pair(
    byte_len: usize,
    prob_one: f64,
    m0: &[u8],
    m1: &[u8],
    model: &DistributionModel,
) -> (f64, Option<SecurityCounterexample>) {
    let bits = byte_len * 8;
    let mut class_a = Vec::new();
    let mut class_b = Vec::new();
    for index in 0..bits {
        match (bit_of(m0, index), bit_of(m1, index)) {
            (false, true) => class_a.push(index),
            (true, false) => class_b.push(index),
            _ => {}
        }
    }
    let (a, b) = (class_a.len(), class_b.len());
    if a + b == 0 {
        return (0.0, None); // identical messages have identical distributions
    }

    let mut log_factorial = vec![0.0f64; bits + 1];
    for value in 1..=bits {
        log_factorial[value] = log_factorial[value - 1] + (value as f64).ln();
    }
    let log_choose =
        |n: usize, k: usize| log_factorial[n] - log_factorial[k] - log_factorial[n - k];

    let mut overlap = 0.0;
    let mut best: Option<(f64, i64)> = None;
    for s in -(b as i64)..=(a as i64) {
        let mut multiplicity = 0.0f64;
        for w_a in s.max(0)..=(a as i64).min(b as i64 + s) {
            let w_b = w_a - s;
            multiplicity += (log_choose(a, w_a as usize) + log_choose(b, w_b as usize)).exp();
        }
        let p0 = log_mass(prob_one, (b as i64 + s) as usize, (a as i64 - s) as usize).exp();
        let p1 = log_mass(prob_one, (a as i64 - s) as usize, (b as i64 + s) as usize).exp();
        overlap += multiplicity * p0.min(p1);
        let difference = (p0 - p1).abs();
        if best.is_none_or(|(current, _)| difference > current) {
            best = Some((difference, s));
        }
    }
    let total_variation = 1.0 - overlap;

    let (_, s_star) = best.expect("distinct messages under a biased key differ");
    let ciphertext = witness_ciphertext(prob_one, m0, &class_a, &class_b, s_star, bits, byte_len);
    (total_variation, Some(witness(model, m0, m1, ciphertext)))
}

/// Natural log of `p^ones * (1-p)^zeros` with the convention `0 * ln 0 = 0`.
fn log_mass(prob_one: f64, ones: usize, zeros: usize) -> f64 {
    let log_one = if prob_one == 0.0 {
        f64::NEG_INFINITY
    } else {
        prob_one.ln()
    };
    let log_zero = if prob_one == 1.0 {
        f64::NEG_INFINITY
    } else {
        (1.0 - prob_one).ln()
    };
    let term_one = if ones == 0 {
        0.0
    } else {
        ones as f64 * log_one
    };
    let term_zero = if zeros == 0 {
        0.0
    } else {
        zeros as f64 * log_zero
    };
    term_one + term_zero
}

/// Builds a largest-discrepancy ciphertext for the independent-bit model.
///
/// `s_star = w_A - w_B` maximizes the per-class probability difference; the
/// remaining (message-agreeing) coordinates take their mode so the overall
/// `|P0(c) - P1(c)|` is the maximum over the entire ciphertext space.
fn witness_ciphertext(
    prob_one: f64,
    m0: &[u8],
    class_a: &[usize],
    class_b: &[usize],
    s_star: i64,
    bits: usize,
    byte_len: usize,
) -> Ciphertext {
    let mut body = vec![0u8; byte_len];
    let mut set_bit = |index: usize| body[index / 8] |= 1 << (index % 8);
    let (w_a, w_b) = if s_star >= 0 {
        (s_star as usize, 0usize)
    } else {
        (0usize, (-s_star) as usize)
    };
    for &index in class_a.iter().take(w_a) {
        set_bit(index);
    }
    for &index in class_b.iter().take(w_b) {
        set_bit(index);
    }
    let mut in_class = vec![false; bits];
    for &index in class_a.iter().chain(class_b) {
        in_class[index] = true;
    }
    for (index, &is_class) in in_class.iter().enumerate() {
        if is_class {
            continue;
        }
        let marginal = if bit_of(m0, index) {
            1.0 - prob_one
        } else {
            prob_one
        };
        if marginal > 0.5 {
            set_bit(index);
        }
    }
    Ciphertext::new(body)
}

fn witness(
    model: &DistributionModel,
    m0: &[u8],
    m1: &[u8],
    ciphertext: Ciphertext,
) -> SecurityCounterexample {
    let p0 = model.probability(m0, &ciphertext);
    let p1 = model.probability(m1, &ciphertext);
    SecurityCounterexample {
        m0: m0.to_vec(),
        m1: m1.to_vec(),
        ciphertext,
        p0,
        p1,
    }
}

fn bit_of(bytes: &[u8], index: usize) -> bool {
    (bytes[index / 8] >> (index % 8)) & 1 == 1
}

/// Whether `a + b` has byte period `period`.
fn difference_is_periodic(a: &[u8], b: &[u8], period: usize) -> bool {
    (period..a.len()).all(|index| (a[index] ^ b[index]) == (a[index - period] ^ b[index - period]))
}

/// `(0^n, 0^(n-1) || 1)` — a canonical distinct message pair.
fn zero_and_last_bit(byte_len: usize) -> (Message, Message) {
    let mut m1 = vec![0u8; byte_len];
    m1[byte_len - 1] = 1;
    (vec![0u8; byte_len], m1)
}

#[cfg(test)]
mod tests {
    use super::{pair_report, security_certificate, SecurityCertificate};
    use crate::core::{Ciphertext, DistributionModel};

    fn close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-10,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn uniform_model_reports_zero_variation_and_perfect_security() {
        let model = DistributionModel::Uniform { byte_len: 16 };
        let report = pair_report(&model, &[0; 16], &[0xaa; 16]);
        close(report.total_variation, 0.0);
        close(report.optimal_success, 0.5);
        assert!(report.counterexample.is_none());
        assert!(matches!(
            security_certificate(&model),
            SecurityCertificate::Perfect { .. }
        ));
    }

    #[test]
    fn biased_single_bit_difference_has_closed_form_variation() {
        // A one-bit difference between two messages gives TV = |2p - 1|.
        for p in [0.1, 0.25, 0.75, 0.9] {
            let model = DistributionModel::ProductBits {
                byte_len: 2,
                prob_one: p,
            };
            let m0 = [0u8; 2];
            let mut m1 = [0u8; 2];
            m1[1] = 1;
            let report = pair_report(&model, &m0, &m1);
            close(report.total_variation, (2.0 * p - 1.0).abs());
            let counterexample = report.counterexample.expect("a witness exists");
            close(
                counterexample.p0,
                model.log_probability(&m0, &counterexample.ciphertext).exp(),
            );
            close(
                counterexample.p1,
                model.log_probability(&m1, &counterexample.ciphertext).exp(),
            );
            assert!(counterexample.difference() > 0.0);
        }
    }

    #[test]
    fn degenerate_biases_match_the_deterministic_key() {
        for p in [0.0, 1.0] {
            let model = DistributionModel::ProductBits {
                byte_len: 2,
                prob_one: p,
            };
            let report = pair_report(&model, &[0, 0], &[0, 1]);
            close(report.total_variation, 1.0);
            let counterexample = report.counterexample.expect("a witness exists");
            assert!(counterexample.difference() > 0.0, "witness must separate");
            close(counterexample.p0 + counterexample.p1, 1.0);
        }
    }

    #[test]
    fn sixteen_byte_biased_model_has_exact_advantage() {
        // Flipping the last byte bit: TV stays |2p - 1| regardless of n.
        let model = DistributionModel::ProductBits {
            byte_len: 16,
            prob_one: 0.9,
        };
        let m0 = [0u8; 16];
        let mut m1 = [0u8; 16];
        m1[15] = 1;
        let report = pair_report(&model, &m0, &m1);
        close(report.total_variation, 0.8);
        close(report.optimal_advantage, 0.4);
        let counterexample = report.counterexample.expect("a witness exists");
        close(
            counterexample.p0,
            model.log_probability(&m0, &counterexample.ciphertext).exp(),
        );
        close(
            counterexample.p1,
            model.log_probability(&m1, &counterexample.ciphertext).exp(),
        );
        // The witness must be a largest discrepancy: every point probability
        // difference is at most the witness difference.
        for byte in 0..=255u8 {
            for other in [0u8, 1u8] {
                let c =
                    Ciphertext::new(vec![byte, other, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                let p0 = model.log_probability(&m0, &c).exp();
                let p1 = model.log_probability(&m1, &c).exp();
                assert!(
                    (p0 - p1).abs() <= counterexample.difference() + 1e-10,
                    "witness is not a maximum"
                );
            }
        }
    }

    #[test]
    fn repeated_key_model_reports_cosets() {
        let model = DistributionModel::RepeatedKey {
            byte_len: 16,
            key_len: 3,
        };
        let mut m1 = [0u8; 16];
        m1[0] = 1;
        let report = pair_report(&model, &[0; 16], &m1);
        close(report.total_variation, 1.0);
        let counterexample = report.counterexample.expect("a witness exists");
        close(counterexample.p0, 1.0 / 16_777_216.0);
        close(counterexample.p1, 0.0);
        assert!(matches!(
            security_certificate(&model),
            SecurityCertificate::Insecure { .. }
        ));

        // An equal-length message differing periodically is indistinguishable.
        let mut periodic = [0u8; 16];
        for byte in periodic.iter_mut().step_by(3) {
            *byte = 0x55;
        }
        let report = pair_report(&model, &[0; 16], &periodic);
        close(report.total_variation, 0.0);
        assert!(report.counterexample.is_none());

        // A key as long as the message is an effective OTP: perfect.
        let covering = DistributionModel::RepeatedKey {
            byte_len: 3,
            key_len: 3,
        };
        assert!(matches!(
            security_certificate(&covering),
            SecurityCertificate::Perfect { .. }
        ));
    }

    #[test]
    fn leaked_bit_model_separates_through_the_leaked_bit() {
        let model = DistributionModel::LeakedBit {
            byte_len: 4,
            bit_index: 3,
        };
        let mut m1 = [0u8; 4];
        m1[0] = 1 << 3;
        let report = pair_report(&model, &[0; 4], &m1);
        close(report.total_variation, 1.0);
        close(report.optimal_success, 1.0);
        let counterexample = report.counterexample.expect("a witness exists");
        close(counterexample.p0, 1.0 / 4_294_967_296.0);
        close(counterexample.p1, 0.0);

        // Messages agreeing on the leaked bit are indistinguishable.
        let report = pair_report(&model, &[0; 4], &[1; 4]);
        close(report.total_variation, 0.0);
        assert!(report.counterexample.is_none());
        assert!(matches!(
            security_certificate(&model),
            SecurityCertificate::Insecure { .. }
        ));
    }

    #[test]
    fn certificate_witnesses_are_self_consistent() {
        let models = [
            DistributionModel::PointMass { byte_len: 3 },
            DistributionModel::ProductBits {
                byte_len: 3,
                prob_one: 0.2,
            },
            DistributionModel::ProductBits {
                byte_len: 3,
                prob_one: 1.0,
            },
            DistributionModel::RepeatedKey {
                byte_len: 3,
                key_len: 1,
            },
            DistributionModel::LeakedBit {
                byte_len: 3,
                bit_index: 5,
            },
        ];
        for model in models {
            let SecurityCertificate::Insecure { counterexample, .. } = security_certificate(&model)
            else {
                panic!("model {model:?} should be insecure");
            };
            close(
                counterexample.p0,
                model
                    .log_probability(&counterexample.m0, &counterexample.ciphertext)
                    .exp(),
            );
            close(
                counterexample.p1,
                model
                    .log_probability(&counterexample.m1, &counterexample.ciphertext)
                    .exp(),
            );
            assert!(counterexample.difference() > 0.0);
        }
    }
}
