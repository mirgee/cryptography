use attack_games::ciphers::{
    BiasedOneTimePad, IdentityCipher, LeakedBitOneTimePad, OneTimePad, RepeatingByteXor,
};
use attack_games::core::{Cipher, Ciphertext};
use proptest::prelude::*;

fn assert_round_trip(cipher: &dyn Cipher, key: &[u8], message: &[u8]) {
    let ciphertext = cipher.encrypt(key, message).unwrap();
    let decrypted = cipher.decrypt(key, &ciphertext).unwrap();
    assert_eq!(decrypted, message);
}

proptest! {
    #[test]
    fn identity_round_trip(message in prop::collection::vec(any::<u8>(), 0..=32)) {
        assert_round_trip(&IdentityCipher::new(message.len()), &[], &message);
    }

    #[test]
    fn otp_round_trip(
        (message, key) in prop::collection::vec(any::<u8>(), 0..=16).prop_flat_map(|message| {
            let len = message.len();
            (Just(message), prop::collection::vec(any::<u8>(), len..=len))
        })
    ) {
        assert_round_trip(&OneTimePad::new(message.len()), &key, &message);
    }

    #[test]
    fn biased_otp_round_trip(
        (message, key) in prop::collection::vec(any::<u8>(), 0..=16).prop_flat_map(|message| {
            let len = message.len();
            (Just(message), prop::collection::vec(any::<u8>(), len..=len))
        }),
        probability in prop::sample::select(vec![0.0, 0.01, 0.25, 0.5, 0.75, 0.99, 1.0]),
    ) {
        let cipher = BiasedOneTimePad::new(message.len(), probability).unwrap();
        assert_round_trip(&cipher, &key, &message);
    }

    #[test]
    fn repeating_xor_round_trip(
        message in prop::collection::vec(any::<u8>(), 0..=32),
        key in prop::collection::vec(any::<u8>(), 1..=8),
    ) {
        let cipher = RepeatingByteXor::new(key.len(), message.len()).unwrap();
        assert_round_trip(&cipher, &key, &message);
    }

    #[test]
    fn leaked_bit_otp_round_trip(
        (message, key) in prop::collection::vec(any::<u8>(), 1..=8).prop_flat_map(|message| {
            let len = message.len();
            (Just(message), prop::collection::vec(any::<u8>(), len..=len))
        }),
    ) {
        for bit_index in 0..message.len() * 8 {
            let cipher = LeakedBitOneTimePad::new(message.len(), bit_index).unwrap();
            let ciphertext = cipher.encrypt(&key, &message).unwrap();
            let expected = (message[bit_index / 8] >> (bit_index % 8)) & 1 == 1;
            assert_eq!(ciphertext.leaked_bit, Some(expected));
            assert_eq!(cipher.decrypt(&key, &ciphertext).unwrap(), message);
        }
    }
}

#[test]
fn invalid_keys_and_ciphertexts_are_rejected() {
    let otp = OneTimePad::new(1);
    assert!(otp.encrypt(&[], &[0]).is_err());
    assert!(otp
        .decrypt(&[0], &Ciphertext::with_leaked_bit(vec![0], false))
        .is_err());

    let repeating = RepeatingByteXor::new(2, 4).unwrap();
    assert!(repeating.encrypt(&[0], &[0; 4]).is_err());
    assert!(RepeatingByteXor::new(0, 1).is_err());

    assert!(LeakedBitOneTimePad::new(0, 0).is_err());
    assert!(LeakedBitOneTimePad::new(1, 8).is_err());
    assert!(BiasedOneTimePad::new(1, -0.1).is_err());
    assert!(BiasedOneTimePad::new(1, f64::NAN).is_err());
}
