use std::any::Any;

use rand::RngCore;

use crate::core::{
    Cipher, Ciphertext, DistributionModel, EnumerableCipher, Error, Key, Message, Result,
    WeightedKey,
};

use super::validate_plain_ciphertext;

/// The identity cipher `E((), m) = m` with a singleton key space.
#[derive(Clone, Debug)]
pub struct IdentityCipher {
    message_len: usize,
}

impl IdentityCipher {
    /// Constructs an identity cipher whose enumerable messages have `message_len` bytes.
    pub fn new(message_len: usize) -> Self {
        Self { message_len }
    }
}

impl Cipher for IdentityCipher {
    fn name(&self) -> &str {
        "Identity"
    }

    fn validate(&self) -> Result<()> {
        Ok(())
    }

    fn sample_key(&self, _message_len: usize, _rng: &mut dyn RngCore) -> Result<Key> {
        Ok(Vec::new())
    }

    fn encrypt(&self, key: &[u8], message: &[u8]) -> Result<Ciphertext> {
        if !key.is_empty() {
            return Err(Error::InvalidKey(
                "the identity cipher has one empty key".to_owned(),
            ));
        }
        Ok(Ciphertext::new(message.to_vec()))
    }

    fn decrypt(&self, key: &[u8], ciphertext: &Ciphertext) -> Result<Message> {
        if !key.is_empty() {
            return Err(Error::InvalidKey(
                "the identity cipher has one empty key".to_owned(),
            ));
        }
        validate_plain_ciphertext(ciphertext)?;
        Ok(ciphertext.body.clone())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl EnumerableCipher for IdentityCipher {
    fn enumerable_message_len(&self) -> usize {
        self.message_len
    }

    fn key_distribution(&self, _message_len: usize, _limit: usize) -> Result<Vec<WeightedKey>> {
        Ok(vec![WeightedKey {
            key: Vec::new(),
            probability: 1.0,
        }])
    }

    fn analytic_model(&self) -> Option<DistributionModel> {
        Some(DistributionModel::PointMass {
            byte_len: self.message_len,
        })
    }
}
