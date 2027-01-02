//! Executable checks for the bit-guessing optimality theorem:
//!
//! `Pr[win] <= (1 + TV(P0, P1)) / 2`, with equality for the likelihood-ratio rule.
//!
//! # Draft proof
//!
//! **Setting.** The challenger samples a uniform bit `b` and a fresh key `K`
//! and sends `c = E(K, m_b)`. The adversary sees `(m0, m1, c)` and outputs a
//! guess; it wins iff the guess equals `b`. Write `P0` and `P1` for the
//! conditional ciphertext distributions of `m0` and `m1` and `C` for the
//! ciphertext space. A randomized adversary's guess coin is independent of
//! `b` and `K` by construction of the game.
//!
//! **Deterministic rules.** A deterministic rule is a function
//! `r: C -> {0, 1}` that guesses `r(c)` on ciphertext `c`. Since `b` is
//! uniform and the ciphertext is sampled from `P_b`,
//!
//! ```text
//! Pr[win] = 1/2 sum_c ( [r(c)=0] P0(c) + [r(c)=1] P1(c) )
//!         = 1/2 sum_c P0(c) + 1/2 sum_c r(c) (P1(c) - P0(c))
//!         = 1/2 + 1/2 sum_c r(c) (P1(c) - P0(c)),
//! ```
//!
//! using `sum_c P0(c) = 1`. Each summand is at most the positive part
//! `(P1(c) - P0(c))_+`, with equality exactly when `r(c) = 1` wherever
//! `P1(c) > P0(c)`, so
//!
//! ```text
//! Pr[win] <= 1/2 + 1/2 sum_c (P1(c) - P0(c))_+.
//! ```
//!
//! Because `sum_c (P1(c) - P0(c)) = 0`, the positive and negative parts carry
//! equal total mass, and each equals `1/2 sum_c |P0(c) - P1(c)| = TV(P0, P1)`.
//! Hence `Pr[win] <= (1 + TV)/2`, and the likelihood-ratio rule
//! `r*(c) = [P1(c) > P0(c)]` attains the bound exactly.
//!
//! **Ties.** Ciphertexts with `P0(c) = P1(c)` have coefficient zero, so the
//! guess there never matters: any deterministic tie choice — or a fair coin,
//! as the lab's adversary uses — leaves the win probability at `(1 + TV)/2`.
//! Ciphertexts with `P0(c) = P1(c) = 0` occur with probability zero, so the
//! rule is unconstrained there as well.
//!
//! **Randomized rules.** A randomized rule guesses 1 with probability
//! `q(c) in [0, 1]` per ciphertext. By linearity of expectation,
//!
//! ```text
//! Pr[win] = 1/2 + 1/2 sum_c q(c) (P1(c) - P0(c)),
//! ```
//!
//! a linear function on the cube `[0, 1]^|C|`. A linear function attains its
//! maximum at a vertex `q(c) in {0, 1}`, i.e. a deterministic rule, so
//! randomized adversaries cannot beat `(1 + TV)/2` either. Where
//! `P0(c) = P1(c)` the coefficient vanishes and `q(c)` is arbitrary. The same
//! argument applied to `1 - q` gives the lower bound `(1 - TV)/2`, attained by
//! the inverted likelihood rule.
//!
//! The tests below (a) exhaustively enumerate every decision rule on a tiny
//! ciphertext space and check that none beats the bound while the likelihood
//! rule attains it, (b) verify randomized rules stay between the two extremes,
//! and (c) check exact and empirical agreement for the lab's ciphers.

use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;

use rand::RngCore;

use attack_games::adversaries::OptimalLikelihoodAdversary;
use attack_games::analysis::{
    conditional_distribution, total_variation, CiphertextDistribution, ConfidenceInterval,
    PairAnalysis,
};
use attack_games::ciphers::{
    BiasedOneTimePad, IdentityCipher, LeakedBitOneTimePad, OneTimePad, RepeatingByteXor,
};
use attack_games::core::{
    Adversary, AdversaryTrial, ChallengePair, ChallengeView, CipherBundle, Ciphertext,
    EnumerableCipher, Result,
};
use attack_games::experiment::{Experiment, ExperimentConfig};
use attack_games::games::SemanticSecurityGame;

fn close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() < 1e-10,
        "expected {expected}, got {actual}"
    );
}

/// `1/2 sum_c ( [r(c)=0] P0(c) + [r(c)=1] P1(c) )` for a deterministic rule.
fn rule_win_probability(
    distribution0: &CiphertextDistribution,
    distribution1: &CiphertextDistribution,
    rule: &BTreeMap<Ciphertext, bool>,
) -> f64 {
    let total = rule
        .iter()
        .map(|(ciphertext, guess_one)| {
            if *guess_one {
                distribution1.probability(ciphertext)
            } else {
                distribution0.probability(ciphertext)
            }
        })
        .sum::<f64>();
    total / 2.0
}

/// `1/2 + 1/2 sum_c q(c) (P1(c) - P0(c))` for a randomized rule.
fn randomized_win_probability(
    distribution0: &CiphertextDistribution,
    distribution1: &CiphertextDistribution,
    q: &BTreeMap<Ciphertext, f64>,
) -> f64 {
    let sum = q
        .iter()
        .map(|(ciphertext, probability_one)| {
            probability_one
                * (distribution1.probability(ciphertext) - distribution0.probability(ciphertext))
        })
        .sum::<f64>();
    0.5 + 0.5 * sum
}

#[test]
fn every_decision_rule_respects_the_bound_on_a_tiny_ciphertext_space() {
    // Six ciphertexts: four informative points, one exact likelihood tie, and
    // one unreachable point. Both distributions sum to one, and
    // TV = 1/2 (0.20 + 0.10 + 0.00 + 0.25 + 0.35 + 0.00) = 0.45.
    let ciphertexts: Vec<Ciphertext> = (0u8..6).map(|byte| Ciphertext::new(vec![byte])).collect();
    let p0 = [0.30, 0.20, 0.10, 0.25, 0.15, 0.00];
    let p1 = [0.10, 0.30, 0.10, 0.00, 0.50, 0.00];
    let distribution0 =
        CiphertextDistribution::from_probabilities(ciphertexts.iter().cloned().zip(p0).collect())
            .unwrap();
    let distribution1 =
        CiphertextDistribution::from_probabilities(ciphertexts.iter().cloned().zip(p1).collect())
            .unwrap();

    let tv = total_variation(&distribution0, &distribution1);
    close(tv, 0.45);
    let bound = (1.0 + tv) / 2.0;
    let minimum = (1.0 - tv) / 2.0;
    let analysis = PairAnalysis::new(
        vec![0],
        vec![1],
        distribution0.clone(),
        distribution1.clone(),
    );
    close(analysis.optimal_success, bound);

    // Enumerate all 2^6 = 64 deterministic rules.
    let mut wins = Vec::with_capacity(64);
    for index in 0..64u32 {
        let rule = ciphertexts
            .iter()
            .enumerate()
            .map(|(position, ciphertext)| (ciphertext.clone(), index & (1 << position) != 0))
            .collect();
        let win = rule_win_probability(&distribution0, &distribution1, &rule);
        assert!(
            win <= bound + 1e-12,
            "rule {index:06b} wins with probability {win}, above the bound {bound}"
        );
        assert!(
            win >= minimum - 1e-12,
            "rule {index:06b} wins with probability {win}, below the minimum {minimum}"
        );
        wins.push((index, win, rule));
    }

    // The bound is attained exactly by the likelihood-ratio rule; the only
    // freedom is on tie and unreachable ciphertexts (indices 2 and 5), so
    // exactly 2^2 = 4 rules maximize.
    let best = wins
        .iter()
        .map(|(_, win, _)| *win)
        .fold(f64::NEG_INFINITY, f64::max);
    close(best, bound);
    let maximizers: Vec<_> = wins
        .iter()
        .filter(|(_, win, _)| (win - best).abs() < 1e-12)
        .collect();
    assert_eq!(
        maximizers.len(),
        4,
        "tie points give exactly 2^2 maximizers"
    );
    for (index, _, rule) in maximizers {
        for position in [0, 1, 3, 4] {
            let likelihood_guess = p1[position] > p0[position];
            assert_eq!(
                rule[&ciphertexts[position]], likelihood_guess,
                "maximizer {index:06b} must follow the likelihood on strict points"
            );
        }
    }

    // Rules that differ only on the tie or unreachable points have identical
    // win probabilities, so tie handling never changes the outcome.
    let tie_rule: BTreeMap<Ciphertext, bool> = ciphertexts
        .iter()
        .enumerate()
        .map(|(position, ciphertext)| (ciphertext.clone(), p1[position] > p0[position]))
        .collect();
    for tie_guess in [false, true] {
        let mut rule = tie_rule.clone();
        rule.insert(ciphertexts[2].clone(), tie_guess);
        let win = rule_win_probability(&distribution0, &distribution1, &rule);
        close(win, best);
    }
}

#[test]
fn randomized_rules_stay_between_the_two_extremes() {
    // The same tiny space as above: q(c) = Pr[guess = 1 | c].
    let ciphertexts: Vec<Ciphertext> = (0u8..6).map(|byte| Ciphertext::new(vec![byte])).collect();
    let p0 = [0.30, 0.20, 0.10, 0.25, 0.15, 0.00];
    let p1 = [0.10, 0.30, 0.10, 0.00, 0.50, 0.00];
    let distribution0 =
        CiphertextDistribution::from_probabilities(ciphertexts.iter().cloned().zip(p0).collect())
            .unwrap();
    let distribution1 =
        CiphertextDistribution::from_probabilities(ciphertexts.iter().cloned().zip(p1).collect())
            .unwrap();

    let tv = total_variation(&distribution0, &distribution1);
    let bound = (1.0 + tv) / 2.0;
    let minimum = (1.0 - tv) / 2.0;

    // A grid of 4^6 = 4096 randomized rules. Win probability is linear in q,
    // so the extremes are attained exactly where q agrees with the likelihood
    // (or its inverse) on the strict points, and is free on the tie and
    // unreachable points: 4^2 = 16 maximizers of each extreme.
    const GRID: [f64; 4] = [0.0, 1.0 / 3.0, 2.0 / 3.0, 1.0];
    let mut maximizers = 0usize;
    let mut minimizers = 0usize;
    for code in 0..4096u32 {
        let mut remaining = code;
        let mut q = BTreeMap::new();
        for ciphertext in &ciphertexts {
            q.insert(ciphertext.clone(), GRID[(remaining % 4) as usize]);
            remaining /= 4;
        }
        let win = randomized_win_probability(&distribution0, &distribution1, &q);
        assert!(
            win <= bound + 1e-12 && win >= minimum - 1e-12,
            "randomized rule {code:?} wins with probability {win}, outside [{minimum}, {bound}]"
        );
        let agrees_with_likelihood = [0usize, 1, 3, 4].iter().all(|position| {
            q[&ciphertexts[*position]] == (p1[*position] > p0[*position]) as u8 as f64
        });
        if agrees_with_likelihood && (win - bound).abs() < 1e-12 {
            maximizers += 1;
        }
        let agrees_with_inverse = [0usize, 1, 3, 4].iter().all(|position| {
            q[&ciphertexts[*position]] == (p0[*position] > p1[*position]) as u8 as f64
        });
        if agrees_with_inverse && (win - minimum).abs() < 1e-12 {
            minimizers += 1;
        }
    }
    assert_eq!(
        maximizers, 16,
        "only q vectors matching the likelihood rule maximize"
    );
    assert_eq!(
        minimizers, 16,
        "only q vectors matching the inverted rule minimize"
    );
}

/// One exact-attainment fixture: a cipher plus a challenge pair.
type LabCipherCase = (Box<dyn EnumerableCipher>, Vec<u8>, Vec<u8>);

#[test]
fn likelihood_and_inverted_rules_attain_both_extremes_on_lab_ciphers() {
    let cases: [LabCipherCase; 5] = [
        (Box::new(OneTimePad::new(1)), vec![0x00], vec![0x01]),
        (
            Box::new(BiasedOneTimePad::new(1, 0.25).unwrap()),
            vec![0x00],
            vec![0x01],
        ),
        (Box::new(IdentityCipher::new(1)), vec![0x00], vec![0x01]),
        (
            Box::new(LeakedBitOneTimePad::new(1, 0).unwrap()),
            vec![0x00],
            vec![0x01],
        ),
        (
            Box::new(RepeatingByteXor::new(1, 2).unwrap()),
            vec![0x00, 0x00],
            vec![0x00, 0x01],
        ),
    ];
    for (cipher, m0, m1) in cases {
        let distribution0 = conditional_distribution(cipher.as_ref(), &m0).unwrap();
        let distribution1 = conditional_distribution(cipher.as_ref(), &m1).unwrap();
        let analysis = PairAnalysis::new(m0, m1, distribution0.clone(), distribution1.clone());

        // The likelihood rule wins with 1/2 sum_c max(P0, P1); the inverted
        // rule with 1/2 sum_c min(P0, P1). Since sum_c (max + min) = 2, the
        // two are complementary: (1 + TV)/2 and (1 - TV)/2.
        let mut sum_max = 0.0;
        let mut sum_min = 0.0;
        for (ciphertext, p0) in distribution0.probabilities() {
            let p1 = distribution1.probability(ciphertext);
            sum_max += p0.max(p1);
            sum_min += p0.min(p1);
        }
        for (ciphertext, p1) in distribution1.probabilities() {
            if !distribution0.probabilities().contains_key(ciphertext) {
                sum_max += p1; // max(0, p1); min(0, p1) contributes nothing
            }
        }
        close(0.5 * sum_max, analysis.optimal_success);
        close(0.5 * sum_min, 1.0 - analysis.optimal_success);
    }
}

/// A test-only adversary applying a fixed deterministic decision rule.
struct FixedRuleAdversary {
    pair: ChallengePair,
    rule: Arc<dyn Fn(&Ciphertext) -> bool + Send + Sync>,
}

struct FixedRuleTrial {
    pair: ChallengePair,
    rule: Arc<dyn Fn(&Ciphertext) -> bool + Send + Sync>,
}

impl AdversaryTrial for FixedRuleTrial {
    fn choose_messages(&mut self, _rng: &mut dyn RngCore) -> Result<ChallengePair> {
        Ok(self.pair.clone())
    }

    fn guess(&mut self, view: &ChallengeView<'_>, _rng: &mut dyn RngCore) -> Result<bool> {
        Ok((self.rule)(view.ciphertext))
    }
}

impl Adversary for FixedRuleAdversary {
    fn name(&self) -> &str {
        "fixed decision rule"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn fresh_trial(&self) -> Box<dyn AdversaryTrial> {
        Box::new(FixedRuleTrial {
            pair: self.pair.clone(),
            rule: Arc::clone(&self.rule),
        })
    }

    fn validate(&self, _cipher: &CipherBundle) -> Result<()> {
        self.pair.validate()
    }
}

/// Builds the likelihood rule (`inverted = false`) or its inverse over two
/// enumerated distributions. Ties guess `false`; they never occur in the
/// fixtures below except the OTP, where every guess wins with probability 1/2.
fn fixed_rule_adversary(
    pair: ChallengePair,
    distribution0: &CiphertextDistribution,
    distribution1: &CiphertextDistribution,
    inverted: bool,
) -> Arc<dyn Adversary> {
    let distribution0 = distribution0.clone();
    let distribution1 = distribution1.clone();
    Arc::new(FixedRuleAdversary {
        pair,
        rule: Arc::new(move |ciphertext: &Ciphertext| {
            let (p0, p1) = (
                distribution0.probability(ciphertext),
                distribution1.probability(ciphertext),
            );
            if inverted {
                p0 > p1
            } else {
                p1 > p0
            }
        }),
    })
}

fn empirical_interval(
    cipher: CipherBundle,
    adversary: Arc<dyn Adversary>,
    trials: u64,
    seed: u64,
) -> ConfidenceInterval {
    let game = SemanticSecurityGame::new(cipher, adversary).unwrap();
    let report = Experiment::new(Box::new(game), ExperimentConfig { trials, seed })
        .unwrap()
        .run_all()
        .unwrap();
    report.stats.probability_confidence_interval().unwrap()
}

/// Runs the bit-guessing game and checks that the empirical win rate agrees
/// with the optimum `(1 + TV)/2` for the lab's likelihood adversary and with
/// the minimum `(1 - TV)/2` for its inverse. Fixed seeds keep the checks
/// deterministic.
fn empirical_case(
    cipher: CipherBundle,
    m0: Vec<u8>,
    m1: Vec<u8>,
    likelihood_seed: u64,
    inverted_seed: u64,
) {
    const TRIALS: u64 = 400;
    let pair = ChallengePair::new(m0.clone(), m1.clone()).unwrap();
    let enumerable = cipher.enumerable().unwrap().clone();
    let distribution0 = conditional_distribution(enumerable.as_ref(), &m0).unwrap();
    let distribution1 = conditional_distribution(enumerable.as_ref(), &m1).unwrap();
    let analysis = PairAnalysis::new(m0, m1, distribution0.clone(), distribution1.clone());

    let optimal = Arc::new(OptimalLikelihoodAdversary::new(&cipher, pair.clone()).unwrap());
    let interval = empirical_interval(cipher.clone(), optimal, TRIALS, likelihood_seed);
    assert!(
        interval.low <= analysis.optimal_success + 1e-9
            && analysis.optimal_success <= interval.high + 1e-9,
        "likelihood adversary: 95% CI {interval:?} should contain the optimum {}",
        analysis.optimal_success
    );

    let minimum = 1.0 - analysis.optimal_success;
    let inverted = fixed_rule_adversary(pair.clone(), &distribution0, &distribution1, true);
    let interval = empirical_interval(cipher.clone(), inverted, TRIALS, inverted_seed);
    assert!(
        interval.low <= minimum + 1e-9 && minimum <= interval.high + 1e-9,
        "inverted rule: 95% CI {interval:?} should contain the minimum {minimum}"
    );
}

#[test]
fn empirical_win_rates_agree_with_the_tv_bound_on_lab_ciphers() {
    empirical_case(
        CipherBundle::with_enumeration(OneTimePad::new(1)),
        vec![0x00],
        vec![0x01],
        101,
        102,
    );
    empirical_case(
        CipherBundle::with_enumeration(BiasedOneTimePad::new(1, 0.25).unwrap()),
        vec![0x00],
        vec![0x01],
        201,
        202,
    );
    empirical_case(
        CipherBundle::with_enumeration(IdentityCipher::new(1)),
        vec![0x00],
        vec![0x01],
        301,
        302,
    );
    empirical_case(
        CipherBundle::with_enumeration(LeakedBitOneTimePad::new(1, 0).unwrap()),
        vec![0x00],
        vec![0x01],
        401,
        402,
    );
    empirical_case(
        CipherBundle::with_enumeration(RepeatingByteXor::new(1, 2).unwrap()),
        vec![0x00, 0x00],
        vec![0x00, 0x01],
        501,
        502,
    );
}
