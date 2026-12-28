use std::any::Any;

use rand::RngCore;

use crate::core::{
    checked_space_size, Cipher, Ciphertext, DistributionModel, EnumerableCipher, Error, Key,
    Message, Result, WeightedKey,
};

use super::{uniform_key, xor_with_key};

/// A one-time pad whose ciphertext explicitly includes one plaintext bit.
///
/// Encryption returns `(K xor m, m[bit_index])`. Bit zero is the least
/// significant bit of byte zero. The padding component remains perfectly
/// hidden, but the additional bit makes the overall cipher trivially insecure.
#[derive(Clone, Debug)]
pub struct LeakedBitOneTimePad {
    message_len: usize,
    bit_index: usize,
}

impl LeakedBitOneTimePad {
    /// Constructs a leaking OTP and checks that the bit exists in its message space.
    pub fn new(message_len: usize, bit_index: usize) -> Result<Self> {
        if bit_index >= message_len.saturating_mul(8) {
            return Err(Error::InvalidParameter(format!(
                "leaked bit index {bit_index} is outside a {message_len}-byte message"
            )));
        }
        Ok(Self {
            message_len,
            bit_index,
        })
    }

    /// Index of the plaintext bit included in every ciphertext.
    pub fn bit_index(&self) -> usize {
        self.bit_index
    }

    fn message_bit(message: &[u8], bit_index: usize) -> Result<bool> {
        if bit_index >= message.len().saturating_mul(8) {
            return Err(Error::InvalidMessage(format!(
                "bit index {bit_index} is outside a message of {} bytes",
                message.len()
            )));
        }
        Ok((message[bit_index / 8] >> (bit_index % 8)) & 1 == 1)
    }
}

impl Cipher for LeakedBitOneTimePad {
    fn name(&self) -> &str {
        "OTP with leaked plaintext bit"
    }

    fn validate(&self) -> Result<()> {
        if self.bit_index >= self.message_len.saturating_mul(8) {
            Err(Error::InvalidParameter(
                "leaked bit index is outside the enumerable message space".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn sample_key(&self, message_len: usize, rng: &mut dyn RngCore) -> Result<Key> {
        Ok(uniform_key(message_len, rng))
    }

    fn encrypt(&self, key: &[u8], message: &[u8]) -> Result<Ciphertext> {
        let leaked_bit = Self::message_bit(message, self.bit_index)?;
        Ok(Ciphertext::with_leaked_bit(
            xor_with_key(key, message)?,
            leaked_bit,
        ))
    }

    fn decrypt(&self, key: &[u8], ciphertext: &Ciphertext) -> Result<Message> {
        if ciphertext.leaked_bit.is_none() {
            return Err(Error::InvalidCiphertext(
                "the leaking OTP ciphertext must contain its leaked-bit component".to_owned(),
            ));
        }
        xor_with_key(key, &ciphertext.body)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl EnumerableCipher for LeakedBitOneTimePad {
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
        Some(DistributionModel::LeakedBit {
            byte_len: self.message_len,
            bit_index: self.bit_index,
        })
    }
}
