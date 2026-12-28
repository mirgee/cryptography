use attack_games::analysis::{
    check_perfect_security, check_perfect_security_for_messages, conditional_distribution,
    total_variation, PairAnalysis,
};
use attack_games::ciphers::{
    BiasedOneTimePad, IdentityCipher, LeakedBitOneTimePad, OneTimePad, RepeatingByteXor,
};
use attack_games::core::{Ciphertext, EnumerableCipher};

fn close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() < 1e-10,
        "expected {expected}, got {actual}"
    );
}

fn pair(cipher: &dyn EnumerableCipher, m0: &[u8], m1: &[u8]) -> PairAnalysis {
    let d0 = conditional_distribution(cipher, m0).unwrap();
    let d1 = conditional_distribution(cipher, m1).unwrap();
    close(d0.total_probability(), 1.0);
    close(d1.total_probability(), 1.0);
    PairAnalysis::new(m0.to_vec(), m1.to_vec(), d0, d1)
}

#[test]
fn identity_distribution_is_a_point_mass() {
    let cipher = IdentityCipher::new(1);
    let distribution = conditional_distribution(&cipher, &[0x42]).unwrap();
    assert_eq!(distribution.probabilities().len(), 1);
    close(distribution.probability(&Ciphertext::new(vec![0x42])), 1.0);
    close(distribution.total_probability(), 1.0);
    let analysis = pair(&cipher, &[0], &[1]);
    close(analysis.total_variation, 1.0);
    close(analysis.optimal_success, 1.0);
    close(analysis.optimal_advantage, 0.5);
}

#[test]
fn otp_distribution_is_uniform_and_perfectly_secure() {
    let cipher = OneTimePad::new(1);
    let distribution = conditional_distribution(&cipher, &[0x42]).unwrap();
    assert_eq!(distribution.probabilities().len(), 256);
    for byte in 0..=u8::MAX {
        close(
            distribution.probability(&Ciphertext::new(vec![byte])),
            1.0 / 256.0,
        );
    }
    close(total_variation(&distribution, &distribution), 0.0);
    let analysis = pair(&cipher, &[0], &[0x42]);
    close(analysis.total_variation, 0.0);
    close(analysis.optimal_success, 0.5);
    close(analysis.optimal_advantage, 0.0);
    assert!(analysis.counterexample.is_none());

    let security = check_perfect_security(&cipher, 256).unwrap();
    assert!(security.is_perfect());
    assert_eq!(security.messages_checked, 256);
}

#[test]
fn biased_distribution_uses_actual_nonuniform_key_weights() {
    let cipher = BiasedOneTimePad::new(1, 0.25).unwrap();
    let distribution = conditional_distribution(&cipher, &[0]).unwrap();
    assert_eq!(distribution.probabilities().len(), 256);
    for byte in 0..=u8::MAX {
        close(
            distribution.probability(&Ciphertext::new(vec![byte])),
            cipher.key_probability(&[byte]),
        );
    }
    close(distribution.total_probability(), 1.0);

    let analysis = pair(&cipher, &[0], &[1]);
    close(analysis.total_variation, 0.5);
    close(analysis.optimal_success, 0.75);
    close(analysis.optimal_advantage, 0.25);
    assert!(analysis.counterexample.is_some());
    assert!(!check_perfect_security(&cipher, 256).unwrap().is_perfect());

    let unbiased = BiasedOneTimePad::new(1, 0.5).unwrap();
    assert!(check_perfect_security(&unbiased, 256).unwrap().is_perfect());
}

#[test]
fn deterministic_biased_key_has_disjoint_message_distributions() {
    let cipher = BiasedOneTimePad::new(1, 1.0).unwrap();
    let distribution = conditional_distribution(&cipher, &[0]).unwrap();
    assert_eq!(distribution.probabilities().len(), 1);
    close(distribution.probability(&Ciphertext::new(vec![0xff])), 1.0);
    let analysis = pair(&cipher, &[0], &[1]);
    close(analysis.total_variation, 1.0);
    close(analysis.optimal_success, 1.0);
}

#[test]
fn repeating_xor_distribution_and_counterexample_are_exact() {
    let cipher = RepeatingByteXor::new(1, 2).unwrap();
    let d0 = conditional_distribution(&cipher, &[0, 0]).unwrap();
    assert_eq!(d0.probabilities().len(), 256);
    close(
        d0.probability(&Ciphertext::new(vec![0x12, 0x12])),
        1.0 / 256.0,
    );
    close(d0.probability(&Ciphertext::new(vec![0x12, 0x13])), 0.0);

    let analysis = PairAnalysis::new(vec![0, 0], vec![0, 1], d0, {
        conditional_distribution(&cipher, &[0, 1]).unwrap()
    });
    close(analysis.total_variation, 1.0);
    let witness = analysis.counterexample.unwrap();
    assert_eq!(witness.p0 + witness.p1, 1.0 / 256.0);
    assert!(witness.difference() > 0.0);

    // The full 2-byte space is large, but this explicit nondegenerate subset is
    // enough to disprove perfect security and validate the returned witness.
    let report = check_perfect_security_for_messages(&cipher, &[vec![0, 0], vec![0, 1]]).unwrap();
    assert!(!report.is_perfect());
    let witness = report.counterexample.unwrap();
    let p0 = conditional_distribution(&cipher, &witness.m0)
        .unwrap()
        .probability(&witness.ciphertext);
    let p1 = conditional_distribution(&cipher, &witness.m1)
        .unwrap()
        .probability(&witness.ciphertext);
    close(witness.p0, p0);
    close(witness.p1, p1);
}

#[test]
fn leaked_bit_makes_challenge_distributions_distinguishable() {
    let cipher = LeakedBitOneTimePad::new(1, 0).unwrap();
    let analysis = pair(&cipher, &[0], &[1]);
    close(analysis.total_variation, 1.0);
    close(analysis.optimal_success, 1.0);
    assert!(analysis
        .counterexample
        .as_ref()
        .unwrap()
        .ciphertext
        .leaked_bit
        .is_some());
    assert!(!check_perfect_security(&cipher, 256).unwrap().is_perfect());
}

#[test]
fn identity_counterexample_recomputes_correctly() {
    let cipher = IdentityCipher::new(1);
    let report = check_perfect_security(&cipher, 256).unwrap();
    let witness = report.counterexample.unwrap();
    let p0 = conditional_distribution(&cipher, &witness.m0)
        .unwrap()
        .probability(&witness.ciphertext);
    let p1 = conditional_distribution(&cipher, &witness.m1)
        .unwrap()
        .probability(&witness.ciphertext);
    close(p0, witness.p0);
    close(p1, witness.p1);
    assert!(witness.difference() > 0.0);
}

#[test]
fn enumeration_limits_are_reported() {
    // 256^2 = 65_536 fits the default key limit; 256^3 does not.
    let two = OneTimePad::new(2);
    assert!(conditional_distribution(&two, &[0, 0]).is_ok());

    let cipher = OneTimePad::new(3);
    assert!(conditional_distribution(&cipher, &[0, 0, 0]).is_err());
    assert!(check_perfect_security(&cipher, 256).is_err());
}
