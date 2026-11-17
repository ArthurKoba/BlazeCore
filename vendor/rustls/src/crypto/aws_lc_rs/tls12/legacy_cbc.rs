//! TLS 1.2 ECDHE-AES-CBC record protection using AWS-LC's TLS-specific API.

use alloc::boxed::Box;
use alloc::vec;

use aws_lc_tls12_cbc::{Algorithm, Opener, Sealer};

use super::{TLS12_ECDSA_SCHEMES, TLS12_RSA_SCHEMES, Tls12Prf};
use crate::Error;
use crate::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, KeyBlockShape, MessageDecrypter, MessageEncrypter,
    Tls12AeadAlgorithm, UnsupportedOperationError, make_tls12_aad,
};
use crate::crypto::{CryptoProvider, KeyExchangeAlgorithm};
use crate::enums::CipherSuite;
use crate::msgs::fragmenter::MAX_FRAGMENT_LEN;
use crate::msgs::message::{
    InboundPlainMessage, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
};
use crate::suites::{CipherSuiteCommon, ConnectionTrafficSecrets, SupportedCipherSuite};
use crate::sync::Arc;
use crate::tls12::Tls12CipherSuite;

const IV_LEN: usize = 16;

struct CbcAlgorithm(Algorithm);

static AES128_SHA1: CbcAlgorithm = CbcAlgorithm(Algorithm::Aes128Sha1);
static AES256_SHA1: CbcAlgorithm = CbcAlgorithm(Algorithm::Aes256Sha1);
static AES128_SHA256: CbcAlgorithm = CbcAlgorithm(Algorithm::Aes128Sha256);

macro_rules! ecdhe_cbc_suite {
    ($code:ident, $sig:ident, $alg:ident) => {
        SupportedCipherSuite::Tls12(&Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite::$code,
                hash_provider: &super::super::hash::SHA256,
                confidentiality_limit: 1 << 24,
            },
            kx: KeyExchangeAlgorithm::ECDHE,
            sign: $sig,
            aead_alg: &$alg,
            prf_provider: &Tls12Prf(&aws_lc_rs::tls_prf::P_SHA256),
        })
    };
}

const SUITES: &[SupportedCipherSuite] = &[
    ecdhe_cbc_suite!(
        TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        TLS12_ECDSA_SCHEMES,
        AES128_SHA1
    ),
    ecdhe_cbc_suite!(
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        TLS12_RSA_SCHEMES,
        AES128_SHA1
    ),
    ecdhe_cbc_suite!(
        TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        TLS12_ECDSA_SCHEMES,
        AES256_SHA1
    ),
    ecdhe_cbc_suite!(
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        TLS12_RSA_SCHEMES,
        AES256_SHA1
    ),
    ecdhe_cbc_suite!(
        TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        TLS12_ECDSA_SCHEMES,
        AES128_SHA256
    ),
    ecdhe_cbc_suite!(
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        TLS12_RSA_SCHEMES,
        AES128_SHA256
    ),
];

pub(crate) fn enable(provider: &mut Arc<CryptoProvider>) {
    if provider.fips() {
        return;
    }
    let suites = &mut Arc::make_mut(provider).cipher_suites;
    for &suite in SUITES {
        if !suites
            .iter()
            .any(|current| current.suite() == suite.suite())
        {
            suites.push(suite);
        }
    }
}

impl Tls12AeadAlgorithm for CbcAlgorithm {
    fn encrypter(&self, _: AeadKey, _: &[u8], _: &[u8]) -> Box<dyn MessageEncrypter> {
        <dyn MessageEncrypter>::invalid()
    }

    fn decrypter(&self, _: AeadKey, _: &[u8]) -> Box<dyn MessageDecrypter> {
        <dyn MessageDecrypter>::invalid()
    }

    fn encrypter_with_mac(
        &self,
        key: AeadKey,
        _: &[u8],
        _: &[u8],
        mac: &[u8],
    ) -> Box<dyn MessageEncrypter> {
        match Sealer::new(self.0, key.as_ref(), mac) {
            Some(sealer) => Box::new(RecordEncrypter {
                sealer,
                mac_len: self.mac_key_len(),
            }),
            None => <dyn MessageEncrypter>::invalid(),
        }
    }

    fn decrypter_with_mac(&self, key: AeadKey, _: &[u8], mac: &[u8]) -> Box<dyn MessageDecrypter> {
        match Opener::new(self.0, key.as_ref(), mac) {
            Some(opener) => Box::new(RecordDecrypter(opener)),
            None => <dyn MessageDecrypter>::invalid(),
        }
    }

    fn mac_key_len(&self) -> usize {
        self.0.key_lengths().1
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: self.0.key_lengths().0,
            fixed_iv_len: 0,
            explicit_nonce_len: 0,
        }
    }

    fn extract_keys(
        &self,
        _: AeadKey,
        _: &[u8],
        _: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

struct RecordEncrypter {
    sealer: Sealer,
    mac_len: usize,
}

struct RecordDecrypter(Opener);

impl MessageEncrypter for RecordEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let mut iv = [0u8; IV_LEN];
        aws_lc_rs::rand::fill(&mut iv).map_err(|_| Error::EncryptError)?;
        let plain = msg.payload.to_vec();
        let aad = make_tls12_aad(seq, msg.typ, msg.version, plain.len());
        let mut ciphertext = vec![0u8; self.encrypted_payload_len(plain.len()) - IV_LEN];
        let out_len = self
            .sealer
            .seal(&iv, aad[..11].try_into().unwrap(), &plain, &mut ciphertext)
            .ok_or(Error::EncryptError)?;
        let mut payload = PrefixedPayload::with_capacity(IV_LEN + out_len);
        payload.extend_from_slice(&iv);
        payload.extend_from_slice(&ciphertext[..out_len]);
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        let authenticated_len = payload_len + self.mac_len;
        IV_LEN + authenticated_len + IV_LEN - authenticated_len % IV_LEN
    }
}

impl MessageDecrypter for RecordDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let aad = make_tls12_aad(seq, msg.typ, msg.version, 0);
        let (iv, ciphertext) = msg
            .payload
            .split_first_chunk_mut::<IV_LEN>()
            .ok_or(Error::DecryptError)?;
        let plain_len = self
            .0
            .open_in_place(iv, aad[..11].try_into().unwrap(), ciphertext)
            .ok_or(Error::DecryptError)?;
        if plain_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }
        Ok(msg.into_plain_message_range(IV_LEN..IV_LEN + plain_len))
    }
}
