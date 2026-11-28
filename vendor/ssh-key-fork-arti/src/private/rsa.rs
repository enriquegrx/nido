//! Rivest–Shamir–Adleman (RSA) private keys.

use crate::{public::RsaPublicKey, Error, Mpint, Result};
use core::fmt;
use encoding::{CheckedSum, Decode, Encode, Reader, Writer};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

#[cfg(feature = "rsa")]
use {
    rand_core::CryptoRngCore,
    rsa::{
        pkcs1v15,
        sha2::{digest::const_oid::AssociatedOid, Digest},
        traits::{PrivateKeyParts, PublicKeyParts},
    },
};

/// RSA private key.
#[derive(Clone)]
pub struct RsaPrivateKey {
    /// RSA private exponent.
    pub d: Mpint,

    /// CRT coefficient: `(inverse of q) mod p`.
    pub iqmp: Mpint,

    /// First prime factor of `n`.
    pub p: Mpint,

    /// Second prime factor of `n`.
    pub q: Mpint,
}

impl ConstantTimeEq for RsaPrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.d.ct_eq(&other.d)
            & self.iqmp.ct_eq(&self.iqmp)
            & self.p.ct_eq(&other.p)
            & self.q.ct_eq(&other.q)
    }
}

impl Eq for RsaPrivateKey {}

impl PartialEq for RsaPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Decode for RsaPrivateKey {
    type Error = Error;

    fn decode(reader: &mut impl Reader) -> Result<Self> {
        let d = Mpint::decode(reader)?;
        let iqmp = Mpint::decode(reader)?;
        let p = Mpint::decode(reader)?;
        let q = Mpint::decode(reader)?;
        Ok(Self { d, iqmp, p, q })
    }
}

impl Encode for RsaPrivateKey {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [
            self.d.encoded_len()?,
            self.iqmp.encoded_len()?,
            self.p.encoded_len()?,
            self.q.encoded_len()?,
        ]
        .checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.d.encode(writer)?;
        self.iqmp.encode(writer)?;
        self.p.encode(writer)?;
        self.q.encode(writer)?;
        Ok(())
    }
}

impl Drop for RsaPrivateKey {
    fn drop(&mut self) {
        self.d.zeroize();
        self.iqmp.zeroize();
        self.p.zeroize();
        self.q.zeroize();
    }
}

/// RSA private/public keypair.
#[derive(Clone)]
pub struct RsaKeypair {
    /// Public key.
    pub public: RsaPublicKey,

    /// Private key.
    pub private: RsaPrivateKey,
}

impl RsaKeypair {
    /// Generate a random RSA keypair of the given size.
    #[cfg(feature = "rsa")]
    pub fn random(rng: &mut impl CryptoRngCore, bit_size: usize) -> Result<Self> {
        rsa::PrivateKey::new(&mut RsaRng(rng), bit_size)?.try_into()
    }
}

// The public SSH API accepts rand_core 0.6, while RSA expects rand_core 0.10.
// Forward the caller's fallible entropy source without adding another generator.
#[cfg(feature = "rsa")]
struct RsaRng<'a, R>(&'a mut R);

#[cfg(feature = "rsa")]
impl<R: CryptoRngCore> rsa::rand_core::TryRng for RsaRng<'_, R> {
    type Error = rsa::Error;

    fn try_next_u32(&mut self) -> rsa::Result<u32> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> rsa::Result<u64> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> rsa::Result<()> {
        self.0.try_fill_bytes(dest).map_err(|_| rsa::Error::Rng)
    }
}

#[cfg(feature = "rsa")]
impl<R: CryptoRngCore> rsa::rand_core::TryCryptoRng for RsaRng<'_, R> {}

impl ConstantTimeEq for RsaKeypair {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from((self.public == other.public) as u8) & self.private.ct_eq(&other.private)
    }
}

impl Eq for RsaKeypair {}

impl PartialEq for RsaKeypair {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Decode for RsaKeypair {
    type Error = Error;

    fn decode(reader: &mut impl Reader) -> Result<Self> {
        let n = Mpint::decode(reader)?;
        let e = Mpint::decode(reader)?;
        let public = RsaPublicKey { n, e };
        let private = RsaPrivateKey::decode(reader)?;
        Ok(RsaKeypair { public, private })
    }
}

impl Encode for RsaKeypair {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [
            self.public.n.encoded_len()?,
            self.public.e.encoded_len()?,
            self.private.encoded_len()?,
        ]
        .checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.public.n.encode(writer)?;
        self.public.e.encode(writer)?;
        self.private.encode(writer)
    }
}

impl From<RsaKeypair> for RsaPublicKey {
    fn from(keypair: RsaKeypair) -> RsaPublicKey {
        keypair.public
    }
}

impl From<&RsaKeypair> for RsaPublicKey {
    fn from(keypair: &RsaKeypair) -> RsaPublicKey {
        keypair.public.clone()
    }
}

impl fmt::Debug for RsaKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaKeypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "rsa")]
impl TryFrom<RsaKeypair> for rsa::PrivateKey {
    type Error = Error;

    fn try_from(key: RsaKeypair) -> Result<rsa::PrivateKey> {
        rsa::PrivateKey::try_from(&key)
    }
}

#[cfg(feature = "rsa")]
impl TryFrom<&RsaKeypair> for rsa::PrivateKey {
    type Error = Error;

    fn try_from(key: &RsaKeypair) -> Result<rsa::PrivateKey> {
        let public = rsa::PublicKey::try_from(&key.public)?;
        let precision = public.n().bits_precision();
        let component = |mpint: &Mpint| {
            let bytes = mpint.as_positive_bytes().ok_or(Error::Crypto)?;
            rsa::BoxedUint::from_be_slice(bytes, precision).map_err(|_| Error::Crypto)
        };
        // OpenSSH does not require equally sized factors. Select the wide-prime
        // constructor consistently, with widths determined only by the modulus.
        Ok(rsa::PrivateKey::from_components_with_wide_primes(
            public.n().as_ref().clone(),
            public.e().clone(),
            component(&key.private.d)?,
            vec![component(&key.private.p)?, component(&key.private.q)?],
        )?)
    }
}

#[cfg(feature = "rsa")]
impl TryFrom<rsa::PrivateKey> for RsaKeypair {
    type Error = Error;

    fn try_from(key: rsa::PrivateKey) -> Result<RsaKeypair> {
        RsaKeypair::try_from(&key)
    }
}

#[cfg(feature = "rsa")]
impl TryFrom<&rsa::PrivateKey> for RsaKeypair {
    type Error = Error;

    fn try_from(key: &rsa::PrivateKey) -> Result<RsaKeypair> {
        // Multi-prime keys are not supported
        let [p, q] = key.primes() else {
            return Err(Error::Crypto);
        };

        let public = RsaPublicKey::try_from(key.to_public_key())?;

        let iqmp = zeroize::Zeroizing::new(key.crt_coefficient().ok_or(Error::Crypto)?);

        let private = RsaPrivateKey {
            d: key.d().try_into()?,
            iqmp: (&*iqmp).try_into()?,
            p: p.as_ref().try_into()?,
            q: q.as_ref().try_into()?,
        };

        Ok(RsaKeypair { public, private })
    }
}

#[cfg(feature = "rsa")]
impl<D> TryFrom<&RsaKeypair> for pkcs1v15::SigningKey<D>
where
    D: Digest + AssociatedOid,
{
    type Error = Error;

    fn try_from(keypair: &RsaKeypair) -> Result<pkcs1v15::SigningKey<D>> {
        Ok(pkcs1v15::SigningKey::new(keypair.try_into()?))
    }
}
