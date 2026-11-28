#![cfg(all(feature = "rsa", feature = "getrandom"))]

use rand_core::OsRng;
use signature::{Signer, Verifier};
use ssh_key_fork_arti::{private::RsaKeypair, Signature};

#[test]
fn generated_rsa_key_roundtrips_and_verifies() {
    let ssh = RsaKeypair::random(&mut OsRng, 2048).unwrap();
    let key = rsa::PrivateKey::try_from(&ssh).unwrap();
    let restored = RsaKeypair::try_from(&key).unwrap();
    assert_eq!(ssh.public, restored.public);
    assert!(ssh.private == restored.private);
    assert_eq!(ssh.private.iqmp, restored.private.iqmp);

    let signature: Signature = restored.try_sign(b"test message").unwrap();
    ssh.public.verify(b"test message", &signature).unwrap();
    assert!(ssh.public.verify(b"changed", &signature).is_err());
}
