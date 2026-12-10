use aes_gcm::{Aes256Gcm, KeyInit};
use anyhow::{Context, Result, ensure};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

pub const HEADER_SIZE: usize = 55;
pub const CHUNK: usize = 1024 * 1024;
pub const TAG: usize = 16;
const MAX_SIZE: u64 = 64 << 30;
const MEMORY: u32 = 65_536;
const PASSES: u32 = 3;
const LANES: u32 = 1;
const MAGIC: &[u8; 8] = b"CRYPTENC";

pub struct Header {
    pub bytes: [u8; HEADER_SIZE],
    pub length: u64,
}

impl Header {
    pub fn fresh(length: u64) -> Result<Self> {
        ensure!(length <= MAX_SIZE, "Input exceeds the 64 GiB format limit.");
        let mut bytes = [0; HEADER_SIZE];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..12].copy_from_slice(&[1, 1, 1, 0]);
        bytes[12..16].copy_from_slice(&MEMORY.to_le_bytes());
        bytes[16..20].copy_from_slice(&PASSES.to_le_bytes());
        bytes[20..24].copy_from_slice(&LANES.to_le_bytes());
        getrandom::fill(&mut bytes[24..47]).context("System randomness unavailable")?;
        bytes[47..].copy_from_slice(&length.to_le_bytes());
        Ok(Self { bytes, length })
    }

    pub fn parse(bytes: [u8; HEADER_SIZE], file_size: u64) -> Result<Self> {
        ensure!(&bytes[..8] == MAGIC, "Invalid Crypt signature.");
        ensure!(bytes[8] == 1, "Unsupported file format version.");
        ensure!(
            bytes[9..12] == [1, 1, 0],
            "Unsupported cipher, KDF or flags."
        );
        ensure!(
            bytes[12..16] == MEMORY.to_le_bytes()
                && bytes[16..20] == PASSES.to_le_bytes()
                && bytes[20..24] == LANES.to_le_bytes(),
            "Invalid Argon2id parameters."
        );
        let length = u64::from_le_bytes(bytes[47..].try_into().unwrap());
        ensure!(length <= MAX_SIZE, "Invalid plaintext length.");
        let records = length.div_ceil(CHUNK as u64).max(1);
        ensure!(
            file_size == HEADER_SIZE as u64 + length + records * TAG as u64,
            "Encrypted file length mismatch (truncated or trailing data)."
        );
        Ok(Self { bytes, length })
    }

    pub fn cipher(&self, password: &[u8]) -> Result<Aes256Gcm> {
        let params = Params::new(MEMORY, PASSES, LANES, Some(32))?;
        let kdf = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; 32]);
        let mut memory = Zeroizing::new(vec![Block::default(); MEMORY as usize]);
        kdf.hash_password_into_with_memory(
            password,
            &self.bytes[24..40],
            &mut key[..],
            &mut memory[..],
        )?;
        Ok(Aes256Gcm::new((&*key).into()))
    }

    pub fn prefix(&self) -> &[u8; 7] {
        self.bytes[40..47].try_into().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_file_size_at_format_boundaries_without_deriving_a_key() {
        for (length, records) in [
            (0, 1),
            (1, 1),
            (CHUNK as u64 - 1, 1),
            (CHUNK as u64, 1),
            (CHUNK as u64 + 1, 2),
            (MAX_SIZE, 65_536),
        ] {
            let header = Header::fresh(length).unwrap();
            let size = HEADER_SIZE as u64 + length + records * TAG as u64;
            assert!(Header::parse(header.bytes, size).is_ok());
            assert!(Header::parse(header.bytes, size - 1).is_err());
            assert!(Header::parse(header.bytes, size + 1).is_err());
        }
        let mut bytes = Header::fresh(0).unwrap().bytes;
        bytes[47..].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(Header::parse(bytes, u64::MAX).is_err());
    }
}
