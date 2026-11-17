//! Safe bindings to the stateful TLS 1.2 CBC record API in AWS-LC.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::boxed::Box;
use core::mem::MaybeUninit;

use aws_lc_sys as ffi;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub enum Algorithm {
    Aes128Sha1,
    Aes256Sha1,
    Aes128Sha256,
}

impl Algorithm {
    pub fn key_lengths(self) -> (usize, usize) {
        match self {
            Self::Aes128Sha1 => (16, 20),
            Self::Aes256Sha1 => (32, 20),
            Self::Aes128Sha256 => (16, 32),
        }
    }

    fn id(self) -> *const ffi::EVP_AEAD {
        // SAFETY: each function returns a pointer to an AWS-LC static descriptor.
        unsafe {
            match self {
                Self::Aes128Sha1 => ffi::EVP_aead_aes_128_cbc_sha1_tls(),
                Self::Aes256Sha1 => ffi::EVP_aead_aes_256_cbc_sha1_tls(),
                Self::Aes128Sha256 => ffi::EVP_aead_aes_128_cbc_sha256_tls(),
            }
        }
    }
}

struct Context(Box<MaybeUninit<ffi::EVP_AEAD_CTX>>);

// SAFETY: the native allocation has a stable address and belongs exclusively
// to this context. Operations that mutate native state require &mut self.
unsafe impl Send for Context {}
unsafe impl Sync for Context {}

impl Context {
    fn new(
        algorithm: Algorithm,
        key: &[u8],
        mac: &[u8],
        direction: ffi::evp_aead_direction_t,
    ) -> Option<Self> {
        if (key.len(), mac.len()) != algorithm.key_lengths() {
            return None;
        }
        let mut material = Zeroizing::new([0u8; 64]);
        let len = mac.len() + key.len();
        material[..mac.len()].copy_from_slice(mac);
        material[mac.len()..len].copy_from_slice(key);
        let mut ctx = Box::new(MaybeUninit::<ffi::EVP_AEAD_CTX>::uninit());
        // SAFETY: the context is correctly aligned and live, and AWS-LC copies
        // the key from the checked buffer. The context is only used on success.
        let ok = unsafe {
            ffi::EVP_AEAD_CTX_zero(ctx.as_mut_ptr());
            ffi::EVP_AEAD_CTX_init_with_direction(
                ctx.as_mut_ptr(),
                algorithm.id(),
                material.as_ptr(),
                len,
                0,
                direction,
            )
        };
        (ok == 1).then(|| Self(ctx))
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: only initialized contexts are stored and this is the sole owner.
        unsafe { ffi::EVP_AEAD_CTX_cleanup(self.0.as_mut_ptr()) };
    }
}

pub struct Sealer(Context);

impl Sealer {
    pub fn new(algorithm: Algorithm, key: &[u8], mac: &[u8]) -> Option<Self> {
        Context::new(algorithm, key, mac, ffi::evp_aead_direction_t_evp_aead_seal).map(Self)
    }

    pub fn seal(
        &mut self,
        iv: &[u8; 16],
        aad: &[u8; 11],
        plain: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        let mut len = 0;
        // SAFETY: the initialized context is exclusively borrowed, and the
        // separate live slices carry their bounds to AWS-LC.
        let ok = unsafe {
            ffi::EVP_AEAD_CTX_seal(
                self.0 .0.as_ptr(),
                out.as_mut_ptr(),
                &mut len,
                out.len(),
                iv.as_ptr(),
                iv.len(),
                plain.as_ptr(),
                plain.len(),
                aad.as_ptr(),
                aad.len(),
            )
        };
        (ok == 1 && len <= out.len()).then_some(len)
    }
}

pub struct Opener(Context);

impl Opener {
    pub fn new(algorithm: Algorithm, key: &[u8], mac: &[u8]) -> Option<Self> {
        Context::new(algorithm, key, mac, ffi::evp_aead_direction_t_evp_aead_open).map(Self)
    }

    pub fn open_in_place(
        &mut self,
        iv: &[u8; 16],
        aad: &[u8; 11],
        buffer: &mut [u8],
    ) -> Option<usize> {
        let mut len = 0;
        let ptr = buffer.as_mut_ptr();
        // SAFETY: AWS-LC permits equal input and output pointers. The context
        // is exclusively borrowed, and the IV and AAD have disjoint storage.
        let ok = unsafe {
            ffi::EVP_AEAD_CTX_open(
                self.0 .0.as_ptr(),
                ptr,
                &mut len,
                buffer.len(),
                iv.as_ptr(),
                iv.len(),
                ptr,
                buffer.len(),
                aad.as_ptr(),
                aad.len(),
            )
        };
        (ok == 1 && len <= buffer.len()).then_some(len)
    }
}
