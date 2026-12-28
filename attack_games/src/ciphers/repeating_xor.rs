use std::any::Any;

use rand::RngCore;

use crate::core::{
    checked_space_size, Cipher, Ciphertext, DistributionModel, EnumerableCipher, Error, Key,
    Message, Result, WeightedKey,
};

use super::{uniform_key, validate_plain_ciphertext, xor_repeating};

/// Repeating-key XOR with a uniform `r`-byte key reused across a long message.
///
/// `r = 1` is the classic repeating-byte construction. Decryption remains
/// correct for every `r`, but over all `n`-byte messages with `r < n` there are
/// fewer keys than messages, illustrating Shannon's necessary size condition.
#[derive(Clone, Debug)]
pub struct RepeatingByteXor {
    key_len: usize,
    message_len: usize,
}

impl RepeatingByteXor {
    /// Constructs a repeating-XOR cipher with `key_len` independent key bytes.
    pub fn new(key_len: usize, message_len: usize) -> Result<Self> {
        if key_len == 0 {
            return Err(Error::InvalidParameter(
                "repeating-XOR key length must be positive".to_owned(),
            ));
        }
        Ok(Self {
            key_len,
            message_len,
        })
    }

    /// Number of independent bytes sampled once and repeated.
    pub fn key_len(&self) -> usize {
        self.key_len
    }
}

impl Cipher for RepeatingByteXor {
    fn name(&self) -> &str {
        "Repeating-byte XOR"
    }

    fn validate(&self) -> Result<()> {
        if self.key_len == 0 {
            Err(Error::InvalidParameter(
                "repeating-XOR key length must be positive".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn sample_key(&self, _message_len: usize, rng: &mut dyn RngCore) -> Result<Key> {
        Ok(uniform_key(self.key_len, rng))
    }

    fn encrypt(&self, key: &[u8], message: &[u8]) -> Result<Ciphertext> {
        if key.len() != self.key_len {
            return Err(Error::InvalidKey(format!(
                "expected a {}-byte repeating key, got {}",
                self.key_len,
                key.len()
            )));
        }
        Ok(Ciphertext::new(xor_repeating(key, message)?))
    }

    fn decrypt(&self, key: &[u8], ciphertext: &Ciphertext) -> Result<Message> {
        validate_plain_ciphertext(ciphertext)?;
        if key.len() != self.key_len {
            return Err(Error::InvalidKey(format!(
                "expected a {}-byte repeating key, got {}",
                self.key_len,
                key.len()
            )));
        }
        xor_repeating(key, &ciphertext.body)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl EnumerableCipher for RepeatingByteXor {
    fn enumerable_message_len(&self) -> usize {
        self.message_len
    }

    fn key_distribution(&self, _message_len: usize, limit: usize) -> Result<Vec<WeightedKey>> {
        let size = checked_space_size(256, self.key_len, limit)?;
        let probability = 1.0 / size as f64;
        Ok(crate::core::enumerate_byte_strings(self.key_len, limit)?
            .into_iter()
            .map(|key| WeightedKey { key, probability })
            .collect())
    }

    fn analytic_model(&self) -> Option<DistributionModel> {
        Some(DistributionModel::RepeatedKey {
            byte_len: self.message_len,
            key_len: self.key_len,
        })
    }
}
