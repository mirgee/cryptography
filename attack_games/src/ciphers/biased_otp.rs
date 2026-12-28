use std::any::Any;

use rand::{Rng, RngCore};

use crate::core::{
    checked_space_size, validate_probability, Cipher, Ciphertext, DistributionModel,
    EnumerableCipher, Key, Message, Result, WeightedKey,
};

use super::{validate_plain_ciphertext, xor_with_key};

/// An OTP whose independent key bits satisfy `Pr[K_i = 1] = p`.
///
/// At `p = 1/2` this is the ordinary OTP. Every other bias makes the key
/// distribution nonuniform and generally destroys perfect security.
#[derive(Clone, Debug)]
pub struct BiasedOneTimePad {
    message_len: usize,
    probability_one: f64,
}

impl BiasedOneTimePad {
    /// Constructs a biased OTP. `probability_one` is `Pr[key bit = 1]`.
    pub fn new(message_len: usize, probability_one: f64) -> Result<Self> {
        validate_probability(probability_one, "key-bit bias")?;
        Ok(Self {
            message_len,
            probability_one,
        })
    }

    /// The configured probability that an individual key bit is one.
    pub fn probability_one(&self) -> f64 {
        self.probability_one
    }

    /// Probability of one complete key under the independent-bit product distribution.
    pub fn key_probability(&self, key: &[u8]) -> f64 {
        key.iter().fold(1.0, |probability, byte| {
            (0..8).fold(probability, |probability, bit| {
                let is_one = (byte >> bit) & 1 == 1;
                probability
                    * if is_one {
                        self.probability_one
                    } else {
                        1.0 - self.probability_one
                    }
            })
        })
    }
}

impl Cipher for BiasedOneTimePad {
    fn name(&self) -> &str {
        "Biased one-time pad"
    }

    fn validate(&self) -> Result<()> {
        validate_probability(self.probability_one, "key-bit bias")
    }

    fn sample_key(&self, message_len: usize, rng: &mut dyn RngCore) -> Result<Key> {
        let mut key = vec![0u8; message_len];
        for byte in &mut key {
            for bit in 0..8 {
                if rng.gen::<f64>() < self.probability_one {
                    *byte |= 1 << bit;
                }
            }
        }
        Ok(key)
    }

    fn encrypt(&self, key: &[u8], message: &[u8]) -> Result<Ciphertext> {
        Ok(Ciphertext::new(xor_with_key(key, message)?))
    }

    fn decrypt(&self, key: &[u8], ciphertext: &Ciphertext) -> Result<Message> {
        validate_plain_ciphertext(ciphertext)?;
        xor_with_key(key, &ciphertext.body)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl EnumerableCipher for BiasedOneTimePad {
    fn enumerable_message_len(&self) -> usize {
        self.message_len
    }

    fn key_distribution(&self, message_len: usize, limit: usize) -> Result<Vec<WeightedKey>> {
        if self.probability_one == 0.0 || self.probability_one == 1.0 {
            let byte = if self.probability_one == 1.0 {
                u8::MAX
            } else {
                0
            };
            return Ok(vec![WeightedKey {
                key: vec![byte; message_len],
                probability: 1.0,
            }]);
        }

        checked_space_size(256, message_len, limit)?;
        let keys = crate::core::enumerate_byte_strings(message_len, limit)?;
        Ok(keys
            .into_iter()
            .map(|key| {
                let probability = self.key_probability(&key);
                WeightedKey { key, probability }
            })
            .filter(|weighted| weighted.probability > 0.0)
            .collect())
    }

    fn analytic_model(&self) -> Option<DistributionModel> {
        Some(DistributionModel::ProductBits {
            byte_len: self.message_len,
            prob_one: self.probability_one,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::BiasedOneTimePad;

    #[test]
    fn one_bit_biased_distribution_has_analytic_probabilities() {
        let cipher = BiasedOneTimePad::new(1, 0.25).unwrap();
        assert_eq!(
            cipher.key_probability(&[0]).to_bits(),
            0.75f64.powi(8).to_bits()
        );
        assert_eq!(cipher.key_probability(&[1]), 0.75f64.powi(7) * 0.25);
    }
}
