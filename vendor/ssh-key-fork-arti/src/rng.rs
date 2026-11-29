//! Adapt the SSH API's rand_core 0.6 entropy source to RustCrypto's 0.10 traits.
use core::{error::Error, fmt};
use rand_core::CryptoRngCore;

pub(crate) struct LegacyRng<'a, R>(pub(crate) &'a mut R);

#[derive(Debug)]
pub(crate) struct RngError(rand_core::Error);

impl fmt::Display for RngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for RngError {}

impl<R: CryptoRngCore> rand_core_10::TryRng for LegacyRng<'_, R> {
    type Error = RngError;

    fn try_next_u32(&mut self) -> Result<u32, RngError> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, RngError> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.0.try_fill_bytes(dest).map_err(RngError)
    }
}

impl<R: CryptoRngCore> rand_core_10::TryCryptoRng for LegacyRng<'_, R> {}
