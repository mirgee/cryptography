use std::any::Any;

use rand::RngCore;

use crate::core::{
    checked_space_size, Cipher, Ciphertext, DistributionModel, EnumerableCipher, Key, Message,
    Result, WeightedKey,
};

use super::{uniform_key, validate_plain_ciphertext, xor_with_key};

/// Shannon's one-time pad: `E(K,m) = K xor m`, with uniform full-length keys.
#[derive(Clone, Debug)]
pub struct OneTimePad {
    message_len: usize,
}

impl OneTimePad {
    /// Constructs an OTP whose enumerable message space contains all `n`-byte strings.
    pub fn new(message_len: usize) -> Self {
        Self { message_len }
    }
}

impl Cipher for OneTimePad {
    fn name(&self) -> &str {
        "One-time pad"
    }

    fn validate(&self) -> Result<()> {
        Ok(())
    }

    fn sample_key(&self, message_len: usize, rng: &mut dyn RngCore) -> Result<Key> {
        Ok(uniform_key(message_len, rng))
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

impl EnumerableCipher for OneTimePad {
    fn enumerable_message_len(&self) -> usize {
        self.message_len
    }

    fn key_distribution(&self, message_len: usize, limit: usize) -> Result<Vec<WeightedKey>> {
        let size = checked_space_size(256, message_len, limit)?;
        let probability = 1.0 / size as f64;
        Ok(crate::core::enumerate_byte_strings(message_len, limit)?
            .into_iter()
            .map(|key| WeightedKey { key, probability })
            .collect())
    }

    fn analytic_model(&self) -> Option<DistributionModel> {
        Some(DistributionModel::Uniform {
            byte_len: self.message_len,
        })
    }
}
