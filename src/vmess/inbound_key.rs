use std::io;

use aws_lc_rs::cipher::{AES_128, DecryptingKey, DecryptionContext, UnboundCipherKey};

pub(crate) struct InboundKey {
    instruction: [u8; 16],
    auth_id_key: DecryptingKey,
}

pub(super) enum AuthIdError {
    Decryption,
    Checksum,
}

impl From<AuthIdError> for io::Error {
    fn from(error: AuthIdError) -> Self {
        let message = match error {
            AuthIdError::Decryption => "AEAD auth ID decryption failed",
            AuthIdError::Checksum => "AEAD authentication failed: checksum mismatch",
        };
        io::Error::new(io::ErrorKind::InvalidData, message)
    }
}

impl InboundKey {
    pub(crate) fn new(uuid: &[u8]) -> Self {
        let input = [uuid, b"c48619fe-8f02-49e0-b9e9-edf763e17e21"].concat();
        let instruction = super::md5::compute_md5(&input);
        let derived = super::sha2::kdf(&instruction, &[b"AES Auth ID Encryption"]);
        let key = UnboundCipherKey::new(&AES_128, &derived[..16]).expect("AES-128 key length");
        let auth_id_key = DecryptingKey::ecb(key).expect("AES-128 supports ECB");
        Self {
            instruction,
            auth_id_key,
        }
    }

    pub(super) fn instruction(&self) -> [u8; 16] {
        self.instruction
    }

    pub(super) fn timestamp(&self, mut auth_id: [u8; 16]) -> Result<u64, AuthIdError> {
        self.auth_id_key
            .decrypt(&mut auth_id, DecryptionContext::None)
            .map_err(|_| AuthIdError::Decryption)?;
        let checksum = super::crc32::crc32c(&auth_id[..12]);
        let supplied = u32::from_be_bytes(auth_id[12..].try_into().unwrap());
        if checksum != supplied {
            return Err(AuthIdError::Checksum);
        }
        Ok(u64::from_be_bytes(auth_id[..8].try_into().unwrap()))
    }
}
