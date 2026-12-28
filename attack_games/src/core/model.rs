use std::f64::consts::LN_2;

use super::Ciphertext;

/// A compact exact model of a cipher's conditional ciphertext distribution.
///
/// Enumerating a key space is exponential in the message length, so the
/// built-in ciphers additionally expose the structure of
/// `P_m(c) = Pr[E(K,m) = c]` directly. Each variant supports exact point
/// evaluation in time linear in the message length, and the analysis module
/// derives exact pairwise total variation and whole-space security
/// certificates from it without any enumeration.
#[derive(Clone, Debug, PartialEq)]
pub enum DistributionModel {
    /// Deterministic identity: `E((), m) = m`.
    PointMass {
        /// Length of every message in bytes.
        byte_len: usize,
    },
    /// Uniform over all `byte_len`-byte ciphertext bodies: `P[c|m] = 2^(-8n)`.
    Uniform {
        /// Length of every message in bytes.
        byte_len: usize,
    },
    /// Independent ciphertext bits whose marginals are flipped by the
    /// message: bit `i` is one with probability `prob_one` when `m[i]` is
    /// zero, and with probability `1 - prob_one` when `m[i]` is one.
    ProductBits {
        /// Length of every message in bytes.
        byte_len: usize,
        /// `Pr[ciphertext bit = 1 | message bit = 0]`.
        prob_one: f64,
    },
    /// A uniform `key_len`-byte key XORed periodically over the message:
    /// `P[c|m] = 2^(-8r)` when `c+m` has period `key_len` bytes, else 0.
    RepeatedKey {
        /// Length of every message in bytes.
        byte_len: usize,
        /// Independent key bytes repeated across the message.
        key_len: usize,
    },
    /// A uniform padded body plus one plaintext bit carried in the clear.
    LeakedBit {
        /// Length of every message in bytes.
        byte_len: usize,
        /// Index of the plaintext bit included in every ciphertext.
        bit_index: usize,
    },
}

impl DistributionModel {
    /// Length of every message this model describes.
    pub fn byte_len(&self) -> usize {
        match self {
            Self::PointMass { byte_len }
            | Self::Uniform { byte_len }
            | Self::ProductBits { byte_len, .. }
            | Self::RepeatedKey { byte_len, .. }
            | Self::LeakedBit { byte_len, .. } => *byte_len,
        }
    }

    /// A one-line structural description suitable for terminal panels.
    pub fn describe(&self) -> String {
        match self {
            Self::PointMass { .. } => "P[c|m] = 1 when c = m, otherwise 0".to_owned(),
            Self::Uniform { byte_len } => {
                format!("P[c|m] = 2^(-{}) for every ciphertext", byte_len * 8)
            }
            Self::ProductBits { prob_one, .. } => format!(
                "P[c|m] = product of independent bits; a bit is 1 with probability {prob_one} \
                 when the message bit is 0 and with probability {} when it is 1",
                1.0 - prob_one
            ),
            Self::RepeatedKey { key_len, .. } => format!(
                "P[c|m] = 2^(-{}) when c+m repeats with period {key_len} bytes, otherwise 0",
                key_len * 8
            ),
            Self::LeakedBit { bit_index, .. } => format!(
                "P[c|m] = 2^(-8n) when the leaked bit equals message bit {bit_index}, otherwise 0"
            ),
        }
    }

    /// `Pr[E(K,m) = c]` under this model.
    ///
    /// Uniform-family probabilities are exact powers of two; the independent
    /// bit products use the log-space evaluation above. The message must have
    /// the model's byte length; anything outside the support is zero.
    pub fn probability(&self, message: &[u8], ciphertext: &Ciphertext) -> f64 {
        match self {
            Self::Uniform { byte_len } => {
                if message.len() == *byte_len
                    && ciphertext.leaked_bit.is_none()
                    && ciphertext.body.len() == *byte_len
                {
                    0.5f64.powi((byte_len * 8) as i32)
                } else {
                    0.0
                }
            }
            Self::RepeatedKey { byte_len, key_len } => {
                if message.len() != *byte_len
                    || ciphertext.leaked_bit.is_some()
                    || ciphertext.body.len() != *byte_len
                {
                    return 0.0;
                }
                for index in *key_len..*byte_len {
                    if (ciphertext.body[index] ^ message[index])
                        != (ciphertext.body[index - key_len] ^ message[index - key_len])
                    {
                        return 0.0;
                    }
                }
                0.5f64.powi(((*key_len).min(*byte_len) * 8) as i32)
            }
            Self::LeakedBit {
                byte_len,
                bit_index,
            } => {
                if message.len() != *byte_len || ciphertext.body.len() != *byte_len {
                    return 0.0;
                }
                let message_bit = (message[bit_index / 8] >> (bit_index % 8)) & 1 == 1;
                match ciphertext.leaked_bit {
                    Some(leaked) if leaked == message_bit => 0.5f64.powi((byte_len * 8) as i32),
                    _ => 0.0,
                }
            }
            _ => self.log_probability(message, ciphertext).exp(),
        }
    }

    /// The natural logarithm of `Pr[E(K,m) = c]` under this model.
    ///
    /// `f64::NEG_INFINITY` means probability zero. The message must have the
    /// model's byte length; a mismatched message or ciphertext is outside the
    /// support and receives log-probability `-inf`.
    pub fn log_probability(&self, message: &[u8], ciphertext: &Ciphertext) -> f64 {
        match self {
            Self::PointMass { byte_len } => {
                if message.len() == *byte_len
                    && ciphertext.leaked_bit.is_none()
                    && ciphertext.body == message
                {
                    0.0
                } else {
                    f64::NEG_INFINITY
                }
            }
            Self::Uniform { byte_len } => {
                if message.len() == *byte_len
                    && ciphertext.leaked_bit.is_none()
                    && ciphertext.body.len() == *byte_len
                {
                    -(*byte_len as f64) * 8.0 * LN_2
                } else {
                    f64::NEG_INFINITY
                }
            }
            Self::ProductBits { byte_len, prob_one } => {
                if message.len() != *byte_len
                    || ciphertext.leaked_bit.is_some()
                    || ciphertext.body.len() != *byte_len
                {
                    return f64::NEG_INFINITY;
                }
                let mut log_probability = 0.0;
                for (message_byte, ciphertext_byte) in message.iter().zip(&ciphertext.body) {
                    for bit in 0..8 {
                        let message_bit_is_one = (message_byte >> bit) & 1 == 1;
                        let ciphertext_bit_is_one = (ciphertext_byte >> bit) & 1 == 1;
                        let bit_probability_one = if message_bit_is_one {
                            1.0 - prob_one
                        } else {
                            *prob_one
                        };
                        log_probability += if ciphertext_bit_is_one {
                            bit_probability_one.ln()
                        } else {
                            (1.0 - bit_probability_one).ln()
                        };
                    }
                }
                log_probability
            }
            Self::RepeatedKey { byte_len, key_len } => {
                if message.len() != *byte_len
                    || ciphertext.leaked_bit.is_some()
                    || ciphertext.body.len() != *byte_len
                {
                    return f64::NEG_INFINITY;
                }
                for index in *key_len..*byte_len {
                    if (ciphertext.body[index] ^ message[index])
                        != (ciphertext.body[index - key_len] ^ message[index - key_len])
                    {
                        return f64::NEG_INFINITY;
                    }
                }
                -((*key_len).min(*byte_len) as f64) * 8.0 * LN_2
            }
            Self::LeakedBit {
                byte_len,
                bit_index,
            } => {
                if message.len() != *byte_len || ciphertext.body.len() != *byte_len {
                    return f64::NEG_INFINITY;
                }
                let message_bit = (message[bit_index / 8] >> (bit_index % 8)) & 1 == 1;
                match ciphertext.leaked_bit {
                    Some(leaked) if leaked == message_bit => -(*byte_len as f64) * 8.0 * LN_2,
                    _ => f64::NEG_INFINITY,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DistributionModel;
    use crate::core::Ciphertext;

    fn close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-12,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn uniform_model_has_one_probability_per_ciphertext() {
        let model = DistributionModel::Uniform { byte_len: 2 };
        close(
            model
                .log_probability(&[0, 0], &Ciphertext::new(vec![0xaa, 0x55]))
                .exp(),
            1.0 / 65_536.0,
        );
        assert_eq!(
            model.log_probability(&[0], &Ciphertext::new(vec![0])),
            f64::NEG_INFINITY,
            "a mismatched message length is outside the support"
        );
        assert_eq!(
            model.log_probability(&[0, 0], &Ciphertext::with_leaked_bit(vec![0, 0], false)),
            f64::NEG_INFINITY,
            "an ordinary cipher has no leaked-bit component"
        );
    }

    #[test]
    fn point_mass_model_isolates_the_message() {
        let model = DistributionModel::PointMass { byte_len: 1 };
        close(
            model.log_probability(&[7], &Ciphertext::new(vec![7])).exp(),
            1.0,
        );
        assert_eq!(
            model.log_probability(&[7], &Ciphertext::new(vec![8])),
            f64::NEG_INFINITY
        );
    }

    #[test]
    fn product_bits_model_matches_hand_derived_values() {
        let model = DistributionModel::ProductBits {
            byte_len: 1,
            prob_one: 0.25,
        };
        // Message 0: P[c] = 0.25^w * 0.75^(8-w).
        close(
            model.log_probability(&[0], &Ciphertext::new(vec![0])).exp(),
            0.75f64.powi(8),
        );
        close(
            model.log_probability(&[0], &Ciphertext::new(vec![1])).exp(),
            0.25 * 0.75f64.powi(7),
        );
        // Message 1: only bit 0's marginal is flipped, so P[0] = 0.25 * 0.75^7.
        close(
            model.log_probability(&[1], &Ciphertext::new(vec![0])).exp(),
            0.25 * 0.75f64.powi(7),
        );
        // Message 0xff: every marginal is flipped, so P[0] = 0.25^8.
        close(
            model
                .log_probability(&[0xff], &Ciphertext::new(vec![0]))
                .exp(),
            0.25f64.powi(8),
        );
        // Degenerate bias is handled without NaN.
        let degenerate = DistributionModel::ProductBits {
            byte_len: 1,
            prob_one: 1.0,
        };
        close(
            degenerate
                .log_probability(&[0], &Ciphertext::new(vec![0xff]))
                .exp(),
            1.0,
        );
        assert_eq!(
            degenerate.log_probability(&[0], &Ciphertext::new(vec![0])),
            f64::NEG_INFINITY
        );
    }

    #[test]
    fn repeated_key_model_checks_periodicity() {
        let model = DistributionModel::RepeatedKey {
            byte_len: 3,
            key_len: 2,
        };
        // c = m + (a, b, a): periodic with period 2.
        let periodic = Ciphertext::new(vec![0x11, 0x22, 0x11]);
        close(
            model.log_probability(&[0, 0, 0], &periodic).exp(),
            1.0 / 65_536.0,
        );
        let aperiodic = Ciphertext::new(vec![0x11, 0x22, 0x33]);
        assert_eq!(
            model.log_probability(&[0, 0, 0], &aperiodic),
            f64::NEG_INFINITY
        );
        // A key as long as the message is an effective one-time pad.
        let covering = DistributionModel::RepeatedKey {
            byte_len: 2,
            key_len: 2,
        };
        close(
            covering
                .log_probability(&[0, 0], &Ciphertext::new(vec![0x12, 0x34]))
                .exp(),
            1.0 / 65_536.0,
        );
    }

    #[test]
    fn leaked_bit_model_checks_the_leaked_component() {
        let model = DistributionModel::LeakedBit {
            byte_len: 1,
            bit_index: 0,
        };
        let matching = Ciphertext::with_leaked_bit(vec![0xab], false);
        close(model.log_probability(&[0], &matching).exp(), 1.0 / 256.0);
        assert_eq!(model.log_probability(&[1], &matching), f64::NEG_INFINITY);
        assert_eq!(
            model.log_probability(&[0], &Ciphertext::new(vec![0xab])),
            f64::NEG_INFINITY,
            "a missing leaked bit is outside the support"
        );
    }
}
