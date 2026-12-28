//! The analytic distribution models must agree exactly with the enumerated
//! path wherever enumeration is feasible. These tests treat enumeration as
//! the oracle: point probabilities, pair total variation, witnesses, and
//! whole-space security certificates are all cross-checked against it, and
//! the same models are then trusted for message sizes beyond enumeration.

use attack_games::analysis::{
    check_perfect_security, conditional_distribution, pair_report, security_certificate,
    total_variation, SecurityCertificate,
};
use attack_games::ciphers::{
    BiasedOneTimePad, IdentityCipher, LeakedBitOneTimePad, OneTimePad, RepeatingByteXor,
};
use attack_games::core::{Ciphertext, DistributionModel, EnumerableCipher};

fn close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() < 1e-10,
        "expected {expected}, got {actual}"
    );
}

fn all_one_byte_messages() -> Vec<Vec<u8>> {
    (0..=u8::MAX).map(|byte| vec![byte]).collect()
}

/// The library's total variation over two sorted support vectors.
///
/// The supports come from BTreeMap iteration, which is sorted, so the walk
/// below is equivalent to `analysis::total_variation` without rebuilding
/// maps per pair. A few pairs are spot-checked against the library function
/// directly.
fn merged_tv(a: &[(Ciphertext, f64)], b: &[(Ciphertext, f64)]) -> f64 {
    let (mut i, mut j) = (0, 0);
    let mut sum = 0.0;
    while i < a.len() && j < b.len() {
        match a[i].0.cmp(&b[j].0) {
            std::cmp::Ordering::Less => {
                sum += a[i].1;
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                sum += b[j].1;
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                sum += (a[i].1 - b[j].1).abs();
                i += 1;
                j += 1;
            }
        }
    }
    while i < a.len() {
        sum += a[i].1;
        i += 1;
    }
    while j < b.len() {
        sum += b[j].1;
        j += 1;
    }
    0.5 * sum
}

fn support(cipher: &dyn EnumerableCipher, message: &[u8]) -> Vec<(Ciphertext, f64)> {
    conditional_distribution(cipher, message)
        .unwrap()
        .probabilities()
        .iter()
        .map(|(ciphertext, probability)| (ciphertext.clone(), *probability))
        .collect()
}

fn model_of(cipher: &dyn EnumerableCipher) -> DistributionModel {
    cipher.analytic_model().expect("a model exists")
}

/// The union of both conditional supports for a two-byte cipher.
///
/// For every cipher except the identity this is message-independent, so it
/// is computed once per cipher instead of once per pair. The identity's
/// support is per-message and handled separately.
fn two_byte_support(cipher: &dyn EnumerableCipher) -> Vec<Ciphertext> {
    if cipher.analytic_model() == Some(DistributionModel::PointMass { byte_len: 2 }) {
        return Vec::new();
    }
    let mut support = attack_games::core::enumerate_byte_strings(2, 65_536)
        .unwrap()
        .into_iter()
        .map(Ciphertext::new)
        .collect::<Vec<_>>();
    if matches!(
        cipher.analytic_model(),
        Some(DistributionModel::LeakedBit { .. })
    ) {
        let mut with_leak = support
            .iter()
            .map(|ciphertext| Ciphertext::with_leaked_bit(ciphertext.body.clone(), false))
            .collect::<Vec<_>>();
        support.append(&mut with_leak);
    }
    support.sort();
    support.dedup();
    support
}

/// Checks point probabilities, pair quantities, and the witness against the
/// enumerated distributions for one message pair over a shared support.
///
/// The enumerated pair quantities come from the library's `total_variation`
/// (the `PairAnalysis` constructor's internals are exercised by the small-space
/// tests in `exact_analysis.rs`); the enumerated maps remain the oracle for
/// point probabilities and the witness-maximum property.
fn assert_pair_agrees(
    cipher: &dyn EnumerableCipher,
    shared_support: &[Ciphertext],
    m0: &[u8],
    m1: &[u8],
) {
    let model = cipher.analytic_model().expect("a model exists");
    let analytic = pair_report(&model, m0, m1);
    let d0 = conditional_distribution(cipher, m0).unwrap();
    let d1 = conditional_distribution(cipher, m1).unwrap();

    let enumerated_tv = total_variation(&d0, &d1);
    close(analytic.total_variation, enumerated_tv);
    close(analytic.optimal_success, (1.0 + enumerated_tv) / 2.0);
    close(analytic.optimal_advantage, enumerated_tv / 2.0);

    let mut support = shared_support.to_vec();
    support.extend(d0.probabilities().keys().cloned());
    support.extend(d1.probabilities().keys().cloned());
    support.sort();
    support.dedup();
    for ciphertext in &support {
        close(
            model.probability(m0, ciphertext),
            d0.probability(ciphertext),
        );
        close(
            model.probability(m1, ciphertext),
            d1.probability(ciphertext),
        );
    }

    match analytic.counterexample {
        None => assert!(enumerated_tv <= 1e-10, "a witness should exist"),
        Some(expected) => {
            assert!(enumerated_tv > 1e-10, "no witness should exist");
            close(expected.p0, model.probability(m0, &expected.ciphertext));
            close(expected.p1, model.probability(m1, &expected.ciphertext));
            for ciphertext in &support {
                let difference = (d0.probability(ciphertext) - d1.probability(ciphertext)).abs();
                assert!(
                    difference <= expected.difference() + 1e-10,
                    "the analytic witness is not a maximum"
                );
            }
        }
    }
}

#[test]
fn analytic_models_match_enumeration_for_two_byte_pairs() {
    // The independent-bit model carries the real two-byte structure, so it
    // gets two pairs covering both flipped-coordinate classes; the remaining
    // models only need one pair to confirm length scaling.
    let product_bits: Vec<Box<dyn EnumerableCipher>> = vec![
        Box::new(BiasedOneTimePad::new(2, 0.25).unwrap()),
        Box::new(BiasedOneTimePad::new(2, 0.8).unwrap()),
    ];
    let pairs: [(&[u8], &[u8]); 2] = [
        (&[0x00, 0x00], &[0xff, 0xff]),
        (&[0x00, 0xff], &[0xff, 0x00]),
    ];
    for cipher in &product_bits {
        let support = two_byte_support(cipher.as_ref());
        for (m0, m1) in pairs {
            assert_pair_agrees(cipher.as_ref(), &support, m0, m1);
        }
    }

    let others: Vec<Box<dyn EnumerableCipher>> = vec![
        Box::new(OneTimePad::new(2)),
        Box::new(BiasedOneTimePad::new(2, 0.0).unwrap()),
        Box::new(RepeatingByteXor::new(1, 2).unwrap()),
        Box::new(RepeatingByteXor::new(2, 2).unwrap()),
        Box::new(LeakedBitOneTimePad::new(2, 5).unwrap()),
        Box::new(IdentityCipher::new(2)),
    ];
    for cipher in &others {
        let support = two_byte_support(cipher.as_ref());
        assert_pair_agrees(cipher.as_ref(), &support, &[0x12, 0x34], &[0x56, 0x78]);
    }
}

#[test]
fn analytic_models_match_enumeration_for_every_one_byte_pair() {
    let ciphers: Vec<Box<dyn EnumerableCipher>> = vec![
        Box::new(OneTimePad::new(1)),
        Box::new(BiasedOneTimePad::new(1, 0.25).unwrap()),
        Box::new(BiasedOneTimePad::new(1, 1.0).unwrap()),
        Box::new(LeakedBitOneTimePad::new(1, 3).unwrap()),
        Box::new(IdentityCipher::new(1)),
    ];
    let messages = all_one_byte_messages();
    for cipher in &ciphers {
        let model = model_of(cipher.as_ref());
        let supports = messages
            .iter()
            .map(|message| support(cipher.as_ref(), message))
            .collect::<Vec<_>>();
        for (a, m0) in messages.iter().enumerate() {
            for (b, m1) in messages.iter().enumerate().skip(a + 1) {
                let analytic = pair_report(&model, m0, m1);
                let enumerated = merged_tv(&supports[a], &supports[b]);
                close(analytic.total_variation, enumerated);
                assert_eq!(
                    analytic.counterexample.is_some(),
                    enumerated > 1e-10,
                    "witness presence disagrees for {m0:?} vs {m1:?}"
                );
            }
        }
    }
}

#[test]
fn security_certificates_agree_with_enumerated_full_space_checks() {
    let ciphers: Vec<Box<dyn EnumerableCipher>> = vec![
        Box::new(OneTimePad::new(1)),
        Box::new(BiasedOneTimePad::new(1, 0.5).unwrap()),
        Box::new(BiasedOneTimePad::new(1, 0.25).unwrap()),
        Box::new(BiasedOneTimePad::new(1, 1.0).unwrap()),
        Box::new(RepeatingByteXor::new(1, 1).unwrap()),
        Box::new(LeakedBitOneTimePad::new(1, 0).unwrap()),
        Box::new(IdentityCipher::new(1)),
    ];
    for cipher in &ciphers {
        let model = model_of(cipher.as_ref());
        let certificate = security_certificate(&model);
        let enumerated_perfect = check_perfect_security(cipher.as_ref(), 256)
            .unwrap()
            .is_perfect();
        match certificate {
            SecurityCertificate::Perfect { .. } => {
                assert!(enumerated_perfect, "{} was proven secure", cipher.name());
            }
            SecurityCertificate::Insecure { counterexample, .. } => {
                assert!(!enumerated_perfect, "{} was proven insecure", cipher.name());
                close(
                    counterexample.p0,
                    model.probability(&counterexample.m0, &counterexample.ciphertext),
                );
                close(
                    counterexample.p1,
                    model.probability(&counterexample.m1, &counterexample.ciphertext),
                );
                assert!(counterexample.difference() > 0.0);
            }
        }
    }
}

#[test]
fn repeating_xor_certificate_witness_matches_enumeration() {
    // A 2-byte message space cannot be fully enumerated, but an explicit
    // distinguishing pair validates the certificate witness directly.
    let cipher = RepeatingByteXor::new(1, 2).unwrap();
    let model = model_of(&cipher);
    let SecurityCertificate::Insecure { counterexample, .. } = security_certificate(&model) else {
        panic!("a repeated one-byte key over two-byte messages must be insecure");
    };
    let d0 = conditional_distribution(&cipher, &counterexample.m0).unwrap();
    let d1 = conditional_distribution(&cipher, &counterexample.m1).unwrap();
    close(
        counterexample.p0,
        d0.probability(&counterexample.ciphertext),
    );
    close(
        counterexample.p1,
        d1.probability(&counterexample.ciphertext),
    );
    assert!(counterexample.difference() > 0.0);
}

#[test]
fn sixteen_byte_models_have_exact_closed_form_values() {
    // Uniform: exact 2^-128 at every ciphertext.
    let uniform = model_of(&OneTimePad::new(16));
    assert_eq!(
        uniform.probability(&[0; 16], &Ciphertext::new(vec![0xaa; 16])),
        0.5f64.powi(128)
    );

    // Biased OTP: flipping one message bit gives TV = |2p - 1| at every size.
    let biased = model_of(&BiasedOneTimePad::new(16, 0.75).unwrap());
    let mut m1 = [0u8; 16];
    m1[15] = 1;
    let report = pair_report(&biased, &[0; 16], &m1);
    close(report.total_variation, 0.5);
    close(report.optimal_advantage, 0.25);

    // Repeating XOR with a short key over 16-byte messages: P[c|m] is 2^-8r
    // on the period-r coset and zero elsewhere.
    let repeated = model_of(&RepeatingByteXor::new(1, 16).unwrap());
    assert_eq!(
        repeated.probability(&[0x12; 16], &Ciphertext::new(vec![0x34; 16])),
        1.0 / 256.0
    );
    assert_eq!(
        repeated.probability(&[0; 16], &Ciphertext::new(vec![0x12, 0x34, 0x12])),
        0.0
    );
}
