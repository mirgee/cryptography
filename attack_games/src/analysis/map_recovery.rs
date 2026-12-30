use crate::{
    core::{validate_probability, Message},
    Result,
};

fn bitwise_complement(message: &[u8]) -> Vec<u8> {
    message.iter().map(|m| m ^ 0xFF).collect()
}

/// Maximum-a-posteriori (MAP) plaintext for a biased-OTP ciphertext: the
/// message maximizing the posterior `P[m | c]` under a uniform message prior.
///
/// The biased one-time pad encrypts `m xor k` with every key bit one with
/// probability `p`, independently. With a uniform prior, maximizing the
/// posterior is the same as maximizing the likelihood `P[c | m]`: the
/// ciphertext's marginal `P[c]` is uniform for every `p` and carries no
/// signal. Per bit, the observed `c_i` is most likely under `m_i = c_i`
/// when `p < 1/2` (the zero key bit is most likely) and under `m_i = !c_i`
/// when `p > 1/2` (the one key bit is most likely). At `p = 1/2` all `2^n`
/// plaintexts tie, so recovery is no better than guessing: `None` is
/// returned.
pub fn map_recovery(p: f64, ciphertext: &[u8]) -> Result<Option<Message>> {
    validate_probability(p, "key-bit bias")?;
    if p < 0.5 {
        // P[c_i | m_i = c_i] = P[k_i = 0] = 1-p beats P[c_i | m_i = !c_i] = p.
        Ok(Some(ciphertext.to_vec()))
    } else if p > 0.5 {
        // P[c_i | m_i = !c_i] = P[k_i = 1] = p beats 1-p, so the complement wins.
        Ok(Some(bitwise_complement(ciphertext)))
    } else {
        Ok(None)
    }
}

/// Probability that [`map_recovery`]'s output equals the true message: the
/// posterior mass of the recovered plaintext.
///
/// Each bit is recovered correctly with probability `max(p, 1-p)`, and the
/// bits are independent, so an entire `bit_len`-bit message is recovered
/// correctly with probability `max(p, 1-p)^bit_len`.
pub fn recovery_probability(p: f64, bit_len: usize) -> Result<f64> {
    validate_probability(p, "key-bit bias")?;
    Ok(f64::max(p, 1.0 - p).powi(bit_len as i32))
}

#[cfg(test)]
mod tests {
    use super::{map_recovery, recovery_probability};

    const CIPHERTEXT: &[u8] = &[0, 128, 255];

    #[test]
    fn test_map_recovery_bias_less_than_half() {
        let expected = CIPHERTEXT.to_vec();
        let result = map_recovery(0.25, CIPHERTEXT).unwrap().unwrap();
        assert_eq!(expected, result);
    }

    #[test]
    fn test_map_recovery_bias_more_than_half() {
        let expected = vec![255, 127, 0];
        let result = map_recovery(0.75, CIPHERTEXT).unwrap().unwrap();
        assert_eq!(expected, result);
    }

    #[test]
    fn test_map_recovery_bias_exactly_half() {
        let result = map_recovery(0.5, CIPHERTEXT).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_map_recovery_rejects_invalid_probabilities() {
        assert!(map_recovery(-0.1, CIPHERTEXT).is_err());
        assert!(map_recovery(1.5, CIPHERTEXT).is_err());
        assert!(map_recovery(f64::NAN, CIPHERTEXT).is_err());
        assert!(recovery_probability(f64::NAN, 4).is_err());
    }

    #[test]
    fn test_recovery_probability_matches_biased_otp_hand_derivation() {
        // p = 1/4 keys make the zero bit three times as likely, so an 8-bit
        // message is recovered with probability (3/4)^8.
        let expected = 0.75f64.powi(8);
        let actual = recovery_probability(0.25, 8).unwrap();
        assert!(
            (actual - expected).abs() < 1e-12,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn test_recovery_probability_for_empty_message_is_one() {
        assert_eq!(recovery_probability(0.25, 0).unwrap(), 1.0);
    }

    #[test]
    fn test_recovery_probability_degenerate_biases() {
        // A constant key is always recovered; a fair key makes every bit a
        // coin flip, so four bits succeed with probability 2^-4.
        assert_eq!(recovery_probability(0.0, 4).unwrap(), 1.0);
        assert_eq!(recovery_probability(1.0, 4).unwrap(), 1.0);
        assert_eq!(recovery_probability(0.5, 4).unwrap(), 0.0625);
        assert!(recovery_probability(5.0, 4).is_err());
    }
}
