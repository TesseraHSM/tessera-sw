// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! AES keys: block and stream modes, AES-GCM and AES-XTS.
//!
//! The HSM distinguishes plain AES, AES-GCM and AES-XTS key kinds, so a
//! key's flavour is fixed when it is generated: an `AES` key created with
//! `ChainingModeGCM` becomes an AES-GCM key, any other mode a plain AES key
//! whose mode can still be switched among CBC, ECB, CFB, CTR and OFB.
//!
//! For CBC, CFB and CTR the IV buffer is advanced in place after each call,
//! as `BCryptEncrypt` does, so a message can be processed in several calls.
//! OFB cannot be advanced on the host (it needs the keystream); process an
//! OFB message in one call.

use tsra_api::*;

use crate::algorithms::ChainingMode;
use crate::error::KspError;
use crate::error::KspResult;

/// AES block size.
pub const BLOCK: usize = 16;
/// AES-GCM nonce length supported by the HSM.
pub const GCM_NONCE_LEN: usize = 12;
/// AES-GCM tag length supported by the HSM.
pub const GCM_TAG_LEN: usize = 16;
/// The only AES-GCM key size the HSM holds.
pub const GCM_KEY_BITS: u32 = 256;
/// The only AES-XTS key size the HSM holds (two AES-256 keys).
pub const XTS_KEY_BITS: u32 = 512;

/// HSM key flavour, fixed at generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AesFlavor {
    Plain,
    Gcm,
    Xts,
}

impl AesFlavor {
    pub fn code(self) -> u8 {
        match self {
            AesFlavor::Plain => 0,
            AesFlavor::Gcm => 1,
            AesFlavor::Xts => 2,
        }
    }

    pub fn from_code(code: u8) -> KspResult<Self> {
        match code {
            0 => Ok(AesFlavor::Plain),
            1 => Ok(AesFlavor::Gcm),
            2 => Ok(AesFlavor::Xts),
            _ => Err(KspError::KeysetEntryBad),
        }
    }
}

pub enum AesKey {
    Plain(HsmAesKey),
    Gcm(HsmAesGcmKey),
    Xts(HsmAesXtsKey),
}

pub struct AesMaterial {
    pub key: AesKey,
    pub bits: u32,
}

/// Parameters of one cipher call.
pub enum CipherSpec<'a> {
    /// CBC, ECB, CFB, CTR or OFB; `iv` is advanced in place.
    Block {
        mode: ChainingMode,
        iv: Option<&'a mut [u8]>,
        padding: bool,
    },
    /// AES-GCM; `tag` is written on encryption and read on decryption.
    Gcm {
        nonce: &'a [u8],
        aad: &'a [u8],
        tag: &'a mut [u8],
    },
    /// AES-XTS with a 16-byte little-endian starting tweak.
    Xts { tweak: [u8; 16], data_unit: usize },
}

fn props(kind: HsmKeyKind, bits: u32, label: &[u8]) -> KspResult<HsmKeyProps> {
    let mut builder = HsmKeyPropsBuilder::default()
        .class(HsmKeyClass::Secret)
        .key_kind(kind)
        .bits(bits)
        .can_encrypt(true)
        .can_decrypt(true)
        .is_session(false);
    if !label.is_empty() {
        builder = builder.label(label);
    }
    Ok(builder.build()?)
}

fn require_iv(iv: &Option<&mut [u8]>) -> KspResult<Vec<u8>> {
    match iv {
        Some(iv) if iv.len() == BLOCK => Ok(iv.to_vec()),
        _ => Err(KspError::InvalidParameter),
    }
}

/// Advances `iv` after a call, where the host can compute the next IV.
fn advance_iv(mode: ChainingMode, iv: Option<&mut [u8]>, ciphertext: &[u8], len: usize) {
    let Some(iv) = iv else { return };
    match mode {
        ChainingMode::Cbc | ChainingMode::Cfb if ciphertext.len() >= BLOCK => {
            iv.copy_from_slice(&ciphertext[ciphertext.len() - BLOCK..]);
        }
        ChainingMode::Ctr => {
            let mut counter = u128::from_be_bytes(iv[..BLOCK].try_into().unwrap_or([0; BLOCK]));
            counter = counter.wrapping_add(len.div_ceil(BLOCK) as u128);
            iv.copy_from_slice(&counter.to_be_bytes());
        }
        _ => {}
    }
}

/// PKCS#7-pads `input` to a whole number of blocks.
fn pkcs7_pad(input: &[u8]) -> Vec<u8> {
    let pad = BLOCK - input.len() % BLOCK;
    let mut out = Vec::with_capacity(input.len() + pad);
    out.extend_from_slice(input);
    out.resize(input.len() + pad, pad as u8);
    out
}

/// Validates PKCS#7 padding without data-dependent branches on the pad
/// bytes and returns the unpadded length.
fn pkcs7_unpadded_len(block: &[u8]) -> KspResult<usize> {
    let Some(&last) = block.last() else {
        return Err(KspError::BadData);
    };
    let pad = last as usize;
    let mut bad = u8::from(pad == 0 || pad > BLOCK || pad > block.len());
    let tail = &block[block.len().saturating_sub(BLOCK)..];
    for (i, &b) in tail.iter().rev().enumerate() {
        let in_pad = u8::from(i < pad);
        bad |= in_pad & u8::from(b != last);
    }
    if bad != 0 {
        return Err(KspError::BadData);
    }
    Ok(block.len() - pad)
}

impl AesMaterial {
    pub fn generate(
        session: &HsmSession,
        flavor: AesFlavor,
        bits: u32,
        label: &[u8],
    ) -> KspResult<Self> {
        let key = match flavor {
            AesFlavor::Plain => AesKey::Plain(HsmKeyManager::generate_key(
                session,
                &mut HsmAesKeyGenAlgo::default(),
                props(HsmKeyKind::Aes, bits, label)?,
            )?),
            AesFlavor::Gcm => AesKey::Gcm(HsmKeyManager::generate_key(
                session,
                &mut HsmAesGcmKeyGenAlgo::default(),
                props(HsmKeyKind::AesGcm, bits, label)?,
            )?),
            AesFlavor::Xts => AesKey::Xts(HsmKeyManager::generate_key(
                session,
                &mut HsmAesXtsKeyGenAlgo::default(),
                props(HsmKeyKind::AesXts, bits, label)?,
            )?),
        };
        Ok(Self { key, bits })
    }

    pub fn unmask(session: &HsmSession, flavor: AesFlavor, masked: &[u8]) -> KspResult<Self> {
        let key = match flavor {
            AesFlavor::Plain => AesKey::Plain(HsmKeyManager::unmask_key(
                session,
                &mut HsmAesKeyUnmaskAlgo::default(),
                masked,
            )?),
            AesFlavor::Gcm => AesKey::Gcm(HsmKeyManager::unmask_key(
                session,
                &mut HsmAesGcmKeyUnmaskAlgo::default(),
                masked,
            )?),
            AesFlavor::Xts => AesKey::Xts(HsmKeyManager::unmask_key(
                session,
                &mut HsmAesXtsKeyUnmaskAlgo::default(),
                masked,
            )?),
        };
        let bits = match &key {
            AesKey::Plain(k) => k.bits(),
            AesKey::Gcm(k) => k.bits(),
            AesKey::Xts(k) => k.bits(),
        };
        Ok(Self { key, bits })
    }

    /// Wraps an existing HSM AES key (for example a derived one).
    pub fn from_plain(key: HsmAesKey) -> Self {
        let bits = key.bits();
        Self {
            key: AesKey::Plain(key),
            bits,
        }
    }

    pub fn flavor(&self) -> AesFlavor {
        match self.key {
            AesKey::Plain(_) => AesFlavor::Plain,
            AesKey::Gcm(_) => AesFlavor::Gcm,
            AesKey::Xts(_) => AesFlavor::Xts,
        }
    }

    pub fn masked(&self) -> KspResult<Vec<u8>> {
        Ok(match &self.key {
            AesKey::Plain(k) => k.masked_key_vec()?,
            AesKey::Gcm(k) => k.masked_key_vec()?,
            AesKey::Xts(k) => k.masked_key_vec()?,
        })
    }

    pub fn label(&self) -> Vec<u8> {
        match &self.key {
            AesKey::Plain(k) => k.label(),
            AesKey::Gcm(k) => k.label(),
            AesKey::Xts(k) => k.label(),
        }
    }

    /// Bytes the call produces for `input_len` bytes of input (an upper
    /// bound when decrypting with padding).
    pub fn output_len(spec: &CipherSpec<'_>, input_len: usize, encrypt: bool) -> KspResult<usize> {
        match spec {
            CipherSpec::Block { mode, padding, .. } if mode.is_block_mode() => {
                if encrypt && *padding {
                    Ok((input_len / BLOCK + 1) * BLOCK)
                } else if !input_len.is_multiple_of(BLOCK)
                    || (!encrypt && *padding && input_len == 0)
                {
                    Err(KspError::BadLength)
                } else {
                    Ok(input_len)
                }
            }
            CipherSpec::Block { padding: true, .. } => Err(KspError::InvalidParameter),
            CipherSpec::Block { .. } | CipherSpec::Gcm { .. } | CipherSpec::Xts { .. } => {
                Ok(input_len)
            }
        }
    }

    /// Encrypts or decrypts `input` into `out` (sized by [`Self::output_len`]).
    pub fn crypt(
        &self,
        spec: CipherSpec<'_>,
        input: &[u8],
        out: &mut [u8],
        encrypt: bool,
    ) -> KspResult<usize> {
        match (spec, &self.key) {
            (CipherSpec::Block { mode, iv, padding }, AesKey::Plain(key)) => {
                self.block(key, mode, iv, padding, input, out, encrypt)
            }
            (CipherSpec::Gcm { nonce, aad, tag }, AesKey::Gcm(key)) => {
                Self::gcm(key, nonce, aad, tag, input, out, encrypt)
            }
            (CipherSpec::Xts { tweak, data_unit }, AesKey::Xts(key)) => {
                let mut algo = HsmAesXtsAlgo::new(&tweak, data_unit)?;
                let n = if encrypt {
                    HsmEncrypter::encrypt(&mut algo, key, input, Some(out))?
                } else {
                    HsmDecrypter::decrypt(&mut algo, key, input, Some(out))?
                };
                Ok(n)
            }
            // The mode does not match the key flavour.
            _ => Err(KspError::NotSupported),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn block(
        &self,
        key: &HsmAesKey,
        mode: ChainingMode,
        iv: Option<&mut [u8]>,
        padding: bool,
        input: &[u8],
        out: &mut [u8],
        encrypt: bool,
    ) -> KspResult<usize> {
        macro_rules! run {
            ($algo:expr) => {{
                let mut algo = $algo;
                if encrypt {
                    HsmEncrypter::encrypt(&mut algo, key, input, Some(out))?
                } else {
                    HsmDecrypter::decrypt(&mut algo, key, input, Some(out))?
                }
            }};
        }
        let n = match mode {
            ChainingMode::Cbc => {
                let iv = require_iv(&iv)?;
                if padding {
                    run!(HsmAesCbcAlgo::with_padding(iv)?)
                } else {
                    run!(HsmAesCbcAlgo::with_no_padding(iv)?)
                }
            }
            ChainingMode::Cfb => run!(HsmAesCfbAlgo::new(require_iv(&iv)?)?),
            ChainingMode::Ctr => run!(HsmAesCtrAlgo::new(require_iv(&iv)?)?),
            ChainingMode::Ofb => run!(HsmAesOfbAlgo::new(require_iv(&iv)?)?),
            ChainingMode::Ecb => return Self::ecb(key, padding, input, out, encrypt),
            ChainingMode::Gcm => return Err(KspError::NotSupported),
        };
        let ciphertext = if encrypt { &out[..n] } else { input };
        advance_iv(mode, iv, ciphertext, input.len());
        Ok(n)
    }

    fn ecb(
        key: &HsmAesKey,
        padding: bool,
        input: &[u8],
        out: &mut [u8],
        encrypt: bool,
    ) -> KspResult<usize> {
        let mut algo = HsmAesEcbAlgo;
        if encrypt {
            let padded;
            let data = if padding {
                padded = pkcs7_pad(input);
                &padded[..]
            } else {
                input
            };
            Ok(HsmEncrypter::encrypt(&mut algo, key, data, Some(out))?)
        } else {
            let n = HsmDecrypter::decrypt(&mut algo, key, input, Some(out))?;
            if padding {
                pkcs7_unpadded_len(&out[..n])
            } else {
                Ok(n)
            }
        }
    }

    fn gcm(
        key: &HsmAesGcmKey,
        nonce: &[u8],
        aad: &[u8],
        tag: &mut [u8],
        input: &[u8],
        out: &mut [u8],
        encrypt: bool,
    ) -> KspResult<usize> {
        if nonce.len() != GCM_NONCE_LEN || tag.len() != GCM_TAG_LEN {
            return Err(KspError::InvalidParameter);
        }
        let aad = (!aad.is_empty()).then(|| aad.to_vec());
        if encrypt {
            let mut algo = HsmAesGcmAlgo::new_for_encryption(nonce.to_vec(), aad)?;
            let n = HsmEncrypter::encrypt(&mut algo, key, input, Some(out))?;
            tag.copy_from_slice(algo.tag().ok_or(KspError::Internal)?);
            Ok(n)
        } else {
            let mut algo = HsmAesGcmAlgo::new_for_decryption(nonce.to_vec(), tag.to_vec(), aad)?;
            HsmDecrypter::decrypt(&mut algo, key, input, Some(out)).map_err(|err| match err {
                HsmError::CryptoCptGcUcErrIcvMiscompare | HsmError::InvalidSignature => {
                    KspError::DecryptionFailure
                }
                other => other.into(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs7_round_trip_and_rejection() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len as u8).collect();
            let padded = pkcs7_pad(&data);
            assert_eq!(padded.len() % BLOCK, 0);
            assert_eq!(pkcs7_unpadded_len(&padded), Ok(len));
        }
        let mut bad = pkcs7_pad(b"abc");
        let last = bad.len() - 2;
        bad[last] ^= 1;
        assert_eq!(pkcs7_unpadded_len(&bad), Err(KspError::BadData));
        assert_eq!(pkcs7_unpadded_len(&[0u8; 16]), Err(KspError::BadData));
        assert_eq!(pkcs7_unpadded_len(&[17u8; 16]), Err(KspError::BadData));
        assert_eq!(pkcs7_unpadded_len(&[]), Err(KspError::BadData));
    }

    #[test]
    fn output_lengths_follow_mode_rules() {
        let cbc = |padding| CipherSpec::Block {
            mode: ChainingMode::Cbc,
            iv: None,
            padding,
        };
        assert_eq!(AesMaterial::output_len(&cbc(true), 0, true), Ok(16));
        assert_eq!(AesMaterial::output_len(&cbc(true), 16, true), Ok(32));
        assert_eq!(
            AesMaterial::output_len(&cbc(false), 17, true),
            Err(KspError::BadLength)
        );
        assert_eq!(
            AesMaterial::output_len(&cbc(true), 0, false),
            Err(KspError::BadLength)
        );
        let ctr = CipherSpec::Block {
            mode: ChainingMode::Ctr,
            iv: None,
            padding: false,
        };
        assert_eq!(AesMaterial::output_len(&ctr, 5, true), Ok(5));
        let ctr_pad = CipherSpec::Block {
            mode: ChainingMode::Ctr,
            iv: None,
            padding: true,
        };
        assert_eq!(
            AesMaterial::output_len(&ctr_pad, 5, true),
            Err(KspError::InvalidParameter)
        );
    }

    #[test]
    fn iv_advances_like_bcrypt() {
        let mut iv = [0u8; 16];
        let ct: Vec<u8> = (0..32).collect();
        advance_iv(ChainingMode::Cbc, Some(&mut iv), &ct, 32);
        assert_eq!(&iv[..], &ct[16..]);
        let mut ctr = [0u8; 16];
        ctr[15] = 0xFF;
        advance_iv(ChainingMode::Ctr, Some(&mut ctr), &[], 33);
        assert_eq!(u128::from_be_bytes(ctr), 0xFF + 3);
        let mut ofb = [7u8; 16];
        advance_iv(ChainingMode::Ofb, Some(&mut ofb), &ct, 32);
        assert_eq!(ofb, [7u8; 16], "OFB cannot be advanced on the host");
    }
}
