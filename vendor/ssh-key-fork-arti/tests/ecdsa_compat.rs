#![cfg(all(
    feature = "alloc",
    feature = "getrandom",
    any(feature = "p256", feature = "p384", feature = "p521")
))]

use core::num::NonZeroU32;
use rand_core::{CryptoRng, OsRng, RngCore};
use ssh_key_fork_arti::{
    private::EcdsaKeypair, Algorithm, EcdsaCurve, Error, HashAlg, LineEnding, PrivateKey, PublicKey,
};

const CURVES: &[EcdsaCurve] = &[
    #[cfg(feature = "p256")]
    EcdsaCurve::NistP256,
    #[cfg(feature = "p384")]
    EcdsaCurve::NistP384,
    #[cfg(feature = "p521")]
    EcdsaCurve::NistP521,
];

#[test]
fn generated_curve_keys_roundtrip_and_verify() {
    for &curve in CURVES {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ecdsa { curve }).unwrap();
        let pem = key.to_openssh(LineEnding::LF).unwrap();
        let restored = PrivateKey::from_openssh(pem.as_bytes()).unwrap();
        let public = PublicKey::from_openssh(&key.public_key().to_openssh().unwrap()).unwrap();
        assert_eq!(public, *restored.public_key());

        let signature = restored.sign("test", HashAlg::Sha512, b"message").unwrap();
        public.verify("test", b"message", &signature).unwrap();
        assert!(public.verify("test", b"changed", &signature).is_err());
    }
}

struct UnavailableEntropy;

impl CryptoRng for UnavailableEntropy {}

impl RngCore for UnavailableEntropy {
    fn next_u32(&mut self) -> u32 {
        panic!("expected fallible entropy request")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("expected fallible entropy request")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("expected fallible entropy request")
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
        Err(NonZeroU32::new(rand_core::Error::CUSTOM_START)
            .unwrap()
            .into())
    }
}

#[test]
fn curve_generation_propagates_entropy_failure() {
    for &curve in CURVES {
        assert!(matches!(
            EcdsaKeypair::random(&mut UnavailableEntropy, curve),
            Err(Error::Crypto)
        ));
    }
}

#[test]
fn openssh_scalar_lengths_and_legacy_padding() {
    use encoding::{Decode, Encode};
    use ssh_key_fork_arti::private::EcdsaPrivateKey;

    for (encoded, expected) in [
        (&[0, 0, 0, 1, 1][..], &[0, 0, 0, 1, 1][..]),
        (&[0, 0, 0, 2, 0, 128], &[0, 0, 0, 2, 0, 128]),
        (&[0, 0, 0, 3, 0, 0, 1], &[0, 0, 0, 1, 1]),
    ] {
        let key = EcdsaPrivateKey::<3>::decode(&mut &*encoded).unwrap();
        let mut wire = Vec::new();
        key.encode(&mut wire).unwrap();
        assert_eq!(wire, expected);
        assert_eq!(key.encoded_len().unwrap(), wire.len());
    }

    for invalid in [
        &[0, 0, 0, 1, 0x80][..],
        &[0, 0, 0, 4, 1, 1, 1, 1],
        &[0, 0, 0, 1, 0],
    ] {
        assert!(EcdsaPrivateKey::<3>::decode(&mut &*invalid).is_err());
    }
}
