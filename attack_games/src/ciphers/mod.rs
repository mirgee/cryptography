//! Deliberately simple Chapter 2 ciphers. None is production cryptography.

mod biased_otp;
mod identity;
mod leaked_bit_otp;
mod one_time_pad;
mod repeating_xor;

pub use biased_otp::BiasedOneTimePad;
pub use identity::IdentityCipher;
pub use leaked_bit_otp::LeakedBitOneTimePad;
pub use one_time_pad::OneTimePad;
pub use repeating_xor::RepeatingByteXor;

use rand::RngCore;

use crate::core::{Ciphertext, Error, Result};

pub(crate) fn uniform_key(len: usize, rng: &mut dyn RngCore) -> Vec<u8> {
    let mut key = vec![0u8; len];
    rng.fill_bytes(&mut key);
    key
}

pub(crate) fn validate_plain_ciphertext(ciphertext: &Ciphertext) -> Result<()> {
    if ciphertext.leaked_bit.is_some() {
        Err(Error::InvalidCiphertext(
            "this cipher expects no leaked-bit component".to_owned(),
        ))
    } else {
        Ok(())
    }
}

pub(crate) fn xor_with_key(key: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    if key.len() != message.len() {
        return Err(Error::InvalidKey(format!(
            "one-time-pad key length {} must equal message length {}",
            key.len(),
            message.len()
        )));
    }
    Ok(message
        .iter()
        .zip(key)
        .map(|(message_byte, key_byte)| message_byte ^ key_byte)
        .collect())
}

pub(crate) fn xor_repeating(key: &[u8], input: &[u8]) -> Result<Vec<u8>> {
    if key.is_empty() {
        return Err(Error::InvalidKey(
            "a repeating-XOR key cannot be empty".to_owned(),
        ));
    }
    Ok(input
        .iter()
        .enumerate()
        .map(|(index, byte)| byte ^ key[index % key.len()])
        .collect())
}
