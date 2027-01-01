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

    /// Whether the model assigns `(message, ciphertext)` nonzero probability:
    /// `Pr[E(K,m) = c] > 0`, i.e. some key with *positive* probability maps
    /// `m` to `c`. Each variant checks its structural support directly.
    ///
    /// The distinction from "some key, any key, can encrypt `m` to `c`"
    /// matters for degenerate keys: with `prob_one` in `{0, 1}` the biased
    /// OTP's key is deterministic, and almost every ciphertext is
    /// unreachable even though `c XOR m` names a *conceivable* key whose
    /// probability is zero.
    pub fn in_support(&self, message: &[u8], ciphertext: &Ciphertext) -> bool {
        match self {
            // Deterministic identity: the only ciphertext is the message
            // itself.
            Self::PointMass { byte_len } => {
                message.len() == *byte_len
                    && ciphertext.leaked_bit.is_none()
                    && ciphertext.body == message
            }
            // Uniform OTP: every byte string of the right length is
            // reachable, each by exactly one key.
            Self::Uniform { byte_len } => {
                message.len() == *byte_len
                    && ciphertext.leaked_bit.is_none()
                    && ciphertext.body.len() == *byte_len
            }
            // Independent biased bits: with an interior bias
            // `0 < p < 1` every bit pattern has positive probability, so
            // the support is again just the length-matching bodies. A
            // degenerate bias pins the key, leaving exactly one ciphertext
            // per message: the message itself for all-zero keys, its
            // bitwise complement for all-one keys.
            Self::ProductBits { byte_len, prob_one } => {
                if message.len() != *byte_len
                    || ciphertext.leaked_bit.is_some()
                    || ciphertext.body.len() != *byte_len
                {
                    return false;
                }
                if *prob_one > 0.0 && *prob_one < 1.0 {
                    return true;
                }
                message
                    .iter()
                    .zip(&ciphertext.body)
                    .all(|(message_byte, ciphertext_byte)| {
                        if *prob_one == 0.0 {
                            ciphertext_byte == message_byte
                        } else {
                            *ciphertext_byte == !*message_byte
                        }
                    })
            }
            // Repeating key: the derived key byte `c[i] XOR m[i]` must
            // agree across every slot the repeated key occupies. The first
            // `key_len` positions impose no constraint (the key can take
            // any value there); each later position must extend the same
            // period. When `key_len >= byte_len` the range is empty and
            // every length-matching ciphertext is reachable — an effective
            // one-time pad.
            Self::RepeatedKey { byte_len, key_len } => {
                message.len() == *byte_len
                    && ciphertext.leaked_bit.is_none()
                    && ciphertext.body.len() == *byte_len
                    && (*key_len..*byte_len).all(|index| {
                        (ciphertext.body[index] ^ message[index])
                            == (ciphertext.body[index - key_len] ^ message[index - key_len])
                    })
            }
            // Leaked-bit OTP: the padded body accepts every string of the
            // right length, but the separately carried plaintext bit must
            // match the message's bit at the leaked position.
            Self::LeakedBit {
                byte_len,
                bit_index,
            } => {
                message.len() == *byte_len
                    && ciphertext.body.len() == *byte_len
                    && ciphertext.leaked_bit
                        == Some((message[bit_index / 8] >> (bit_index % 8)) & 1 == 1)
            }
        }
    }

    /// `Pr[E(K,m) = c]` under this model.
    ///
    /// Uniform-family probabilities are exact powers of two; the independent
    /// bit products use the log-space evaluation above. The message must have
    /// the model's byte length; anything outside the support is zero.
    pub fn probability(&self, message: &[u8], ciphertext: &Ciphertext) -> f64 {
        match self {
            Self::Uniform { byte_len } | Self::LeakedBit { byte_len, .. } => {
                if self.in_support(message, ciphertext) {
                    0.5f64.powi((byte_len * 8) as i32)
                } else {
                    0.0
                }
            }
            Self::RepeatedKey { byte_len, key_len } => {
                if self.in_support(message, ciphertext) {
                    0.5f64.powi(((*key_len).min(*byte_len) * 8) as i32)
                } else {
                    0.0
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
        if !self.in_support(message, ciphertext) {
            return f64::NEG_INFINITY;
        }
        const NEG_LN_256: f64 = -8.0 * LN_2;
        match self {
            Self::PointMass { .. } => 0.0,
            Self::Uniform { byte_len } | Self::LeakedBit { byte_len, .. } => {
                *byte_len as f64 * NEG_LN_256
            }
            Self::RepeatedKey { byte_len, key_len } => {
                (*key_len).min(*byte_len) as f64 * NEG_LN_256
            }
            Self::ProductBits { prob_one, .. } => {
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

    #[test]
    fn uniform_support_is_exactly_the_length_matching_bodies() {
        let model = DistributionModel::Uniform { byte_len: 1 };
        assert!(model.in_support(&[7], &Ciphertext::new(vec![0xab])));
        assert!(!model.in_support(&[7, 7], &Ciphertext::new(vec![0xab])));
        assert!(!model.in_support(&[7], &Ciphertext::new(vec![0xab, 0xcd])));
        assert!(!model.in_support(&[7], &Ciphertext::with_leaked_bit(vec![0xab], false)));
    }

    #[test]
    fn point_mass_support_is_the_message_itself() {
        let model = DistributionModel::PointMass { byte_len: 2 };
        assert!(model.in_support(&[1, 2], &Ciphertext::new(vec![1, 2])));
        assert!(!model.in_support(&[1, 2], &Ciphertext::new(vec![1, 3])));
        assert!(!model.in_support(&[1, 2], &Ciphertext::with_leaked_bit(vec![1, 2], false)));
    }

    #[test]
    fn product_bits_support_respects_degenerate_biases() {
        // An interior bias leaves every length-matching body reachable.
        let interior = DistributionModel::ProductBits {
            byte_len: 1,
            prob_one: 0.25,
        };
        assert!(interior.in_support(&[0], &Ciphertext::new(vec![0xff])));
        assert!(!interior.in_support(&[0], &Ciphertext::with_leaked_bit(vec![0xff], false)));

        // All-zero keys: the only ciphertext is the message itself.
        let zero_key = DistributionModel::ProductBits {
            byte_len: 1,
            prob_one: 0.0,
        };
        assert!(zero_key.in_support(&[0x55], &Ciphertext::new(vec![0x55])));
        assert!(!zero_key.in_support(&[0x55], &Ciphertext::new(vec![0x54])));

        // All-one keys: the only ciphertext is the bitwise complement.
        let one_key = DistributionModel::ProductBits {
            byte_len: 1,
            prob_one: 1.0,
        };
        assert!(one_key.in_support(&[0x55], &Ciphertext::new(vec![0xaa])));
        assert!(!one_key.in_support(&[0x55], &Ciphertext::new(vec![0x55])));
    }

    #[test]
    fn repeated_key_support_is_the_periodic_coset() {
        let model = DistributionModel::RepeatedKey {
            byte_len: 3,
            key_len: 2,
        };
        assert!(model.in_support(&[0, 0, 0], &Ciphertext::new(vec![0x11, 0x22, 0x11])));
        assert!(!model.in_support(&[0, 0, 0], &Ciphertext::new(vec![0x11, 0x22, 0x33])));

        // A key as long as the message leaves no period constraint at all.
        let covering = DistributionModel::RepeatedKey {
            byte_len: 2,
            key_len: 3,
        };
        assert!(covering.in_support(&[0, 0], &Ciphertext::new(vec![0x12, 0x34])));
    }

    #[test]
    fn leaked_bit_support_requires_the_matching_bit() {
        let model = DistributionModel::LeakedBit {
            byte_len: 1,
            bit_index: 3,
        };
        assert!(model.in_support(&[0x08], &Ciphertext::with_leaked_bit(vec![0xff], true)));
        assert!(!model.in_support(&[0x00], &Ciphertext::with_leaked_bit(vec![0xff], true)));
        assert!(!model.in_support(&[0x08], &Ciphertext::new(vec![0xff])));
    }

    #[test]
    fn in_support_agrees_with_probability_for_representative_points() {
        let models = [
            DistributionModel::PointMass { byte_len: 2 },
            DistributionModel::Uniform { byte_len: 2 },
            DistributionModel::ProductBits {
                byte_len: 2,
                prob_one: 0.3,
            },
            DistributionModel::ProductBits {
                byte_len: 2,
                prob_one: 0.0,
            },
            DistributionModel::ProductBits {
                byte_len: 2,
                prob_one: 1.0,
            },
            DistributionModel::RepeatedKey {
                byte_len: 3,
                key_len: 2,
            },
            DistributionModel::LeakedBit {
                byte_len: 2,
                bit_index: 7,
            },
        ];
        for model in models {
            for body in [[0u8, 0], [0, 1], [1, 0], [0xff, 0x01]] {
                for leaked in [None, Some(false), Some(true)] {
                    let ciphertext = match leaked {
                        None => Ciphertext::new(body.to_vec()),
                        Some(bit) => Ciphertext::with_leaked_bit(body.to_vec(), bit),
                    };
                    for message in [[0u8, 0], [0, 1]] {
                        assert_eq!(
                            model.in_support(&message, &ciphertext),
                            model.probability(&message, &ciphertext) > 0.0,
                            "model {model:?}, message {message:?}, ciphertext {ciphertext:?}"
                        );
                    }
                }
            }
        }
    }
}
