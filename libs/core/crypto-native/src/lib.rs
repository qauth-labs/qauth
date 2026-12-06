//! Native ML-DSA (FIPS 204) signing backend over `aws-lc-rs` (ADR-005, #244):
//! ML-DSA-65 (NIST category 3), since #1198 ML-DSA-87 (category 5), and since
//! #1241 ML-DSA-44 (category 2), which signs plain ML-DSA tokens only.
//!
//! The napi-rs performance backend, ships second behind the pure-TS
//! `@noble/post-quantum` backend (#243). It is byte-for-byte interoperable with
//! the noble backend: both key off the same 32-byte seed (ξ), and FIPS 204
//! keys expand deterministically, so a signature produced here verifies under
//! the noble backend and vice versa, for each parameter set.
//!
//! The addon exposes exactly the primitives the `SignatureBackend` seam needs,
//! three per parameter set; all higher-level shaping (MlDsaKey, base64url,
//! error normalization) stays in TypeScript so both backends present an
//! identical interface. The `aws-lc-rs` API used is the same for both sets:
//! `PqdsaKeyPair::from_seed` with `ML_DSA_44_SIGNING`, `ML_DSA_65_SIGNING` or
//! `ML_DSA_87_SIGNING`, `PqdsaKeyPair::sign`, and `UnparsedPublicKey::new` with
//! `ML_DSA_44`, `ML_DSA_65` or `ML_DSA_87`.

use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65,
    ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
};
use napi::bindgen_prelude::{Error, Result, Uint8Array};
use napi_derive::napi;

/// FIPS 204 seed length (bytes), the same for every parameter set.
const SEED_LEN: usize = 32;
/// Scratch buffer for an ML-DSA-44 signature (actual is 2420 B, FIPS 204 Table 2).
const ML_DSA_44_SIG_MAX_LEN: usize = 3072;
/// Scratch buffer for an ML-DSA-65 signature (actual is 3309 B).
const ML_DSA_65_SIG_MAX_LEN: usize = 4096;
/// Scratch buffer for an ML-DSA-87 signature (actual is 4627 B, FIPS 204 Table 2).
const ML_DSA_87_SIG_MAX_LEN: usize = 5120;

const ML_DSA_44_NAME: &str = "ML-DSA-44";
const ML_DSA_65_NAME: &str = "ML-DSA-65";
const ML_DSA_87_NAME: &str = "ML-DSA-87";

fn to_err(name: &str, context: &str) -> Error {
    Error::from_reason(format!("{name} native: {context}"))
}

fn check_seed(name: &str, seed: &Uint8Array) -> Result<()> {
    if seed.len() != SEED_LEN {
        return Err(to_err(name, "seed must be exactly 32 bytes"));
    }
    Ok(())
}

/// Sign `message` with `kp` into a scratch buffer of `max_len` bytes, and
/// return the signature alone.
fn sign_with(
    name: &str,
    kp: &PqdsaKeyPair,
    message: &[u8],
    max_len: usize,
) -> Result<Uint8Array> {
    let mut sig = vec![0u8; max_len];
    let n = kp
        .sign(message, &mut sig)
        .map_err(|_| to_err(name, "signing failed"))?;
    sig.truncate(n);
    Ok(Uint8Array::new(sig))
}

/// Expand a 32-byte seed into the raw ML-DSA-44 public key bytes (1312 B).
/// Deterministic — the same seed yields the same key as the noble backend.
#[napi]
pub fn mldsa44_public_key_from_seed(seed: Uint8Array) -> Result<Uint8Array> {
    check_seed(ML_DSA_44_NAME, &seed)?;
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, seed.as_ref())
        .map_err(|_| to_err(ML_DSA_44_NAME, "seed rejected by aws-lc-rs"))?;
    Ok(Uint8Array::new(kp.public_key().as_ref().to_vec()))
}

/// Sign `message` with the ML-DSA-44 key expanded from `seed`, hedged like
/// ML-DSA-65.
#[napi]
pub fn mldsa44_sign(seed: Uint8Array, message: Uint8Array) -> Result<Uint8Array> {
    check_seed(ML_DSA_44_NAME, &seed)?;
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, seed.as_ref())
        .map_err(|_| to_err(ML_DSA_44_NAME, "seed rejected by aws-lc-rs"))?;
    sign_with(ML_DSA_44_NAME, &kp, message.as_ref(), ML_DSA_44_SIG_MAX_LEN)
}

/// Verify an ML-DSA-44 `signature` over `message` under the raw public key.
/// Returns `false` for a forged/mismatched signature; errors only on a
/// malformed public key.
#[napi]
pub fn mldsa44_verify(
    public_key: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
) -> Result<bool> {
    let upk = UnparsedPublicKey::new(&ML_DSA_44, public_key.as_ref());
    Ok(upk.verify(message.as_ref(), signature.as_ref()).is_ok())
}

/// Expand a 32-byte seed into the raw ML-DSA-65 public key bytes (1952 B).
/// Deterministic — the same seed yields the same key as the noble backend.
#[napi]
pub fn mldsa65_public_key_from_seed(seed: Uint8Array) -> Result<Uint8Array> {
    check_seed(ML_DSA_65_NAME, &seed)?;
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed.as_ref())
        .map_err(|_| to_err(ML_DSA_65_NAME, "seed rejected by aws-lc-rs"))?;
    Ok(Uint8Array::new(kp.public_key().as_ref().to_vec()))
}

/// Sign `message` with the ML-DSA-65 key expanded from `seed`. aws-lc-rs uses
/// FIPS 204's hedged (randomized) signing by default, matching noble —
/// signatures are not byte-reproducible, but always verifiable.
#[napi]
pub fn mldsa65_sign(seed: Uint8Array, message: Uint8Array) -> Result<Uint8Array> {
    check_seed(ML_DSA_65_NAME, &seed)?;
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed.as_ref())
        .map_err(|_| to_err(ML_DSA_65_NAME, "seed rejected by aws-lc-rs"))?;
    sign_with(ML_DSA_65_NAME, &kp, message.as_ref(), ML_DSA_65_SIG_MAX_LEN)
}

/// Verify an ML-DSA-65 `signature` over `message` under the raw public key.
/// Returns `false` for a forged/mismatched signature; errors only on a
/// malformed public key.
#[napi]
pub fn mldsa65_verify(
    public_key: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
) -> Result<bool> {
    let upk = UnparsedPublicKey::new(&ML_DSA_65, public_key.as_ref());
    Ok(upk.verify(message.as_ref(), signature.as_ref()).is_ok())
}

/// Expand a 32-byte seed into the raw ML-DSA-87 public key bytes (2592 B).
/// Deterministic — the same seed yields the same key as the noble backend.
#[napi]
pub fn mldsa87_public_key_from_seed(seed: Uint8Array) -> Result<Uint8Array> {
    check_seed(ML_DSA_87_NAME, &seed)?;
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed.as_ref())
        .map_err(|_| to_err(ML_DSA_87_NAME, "seed rejected by aws-lc-rs"))?;
    Ok(Uint8Array::new(kp.public_key().as_ref().to_vec()))
}

/// Sign `message` with the ML-DSA-87 key expanded from `seed`, hedged like
/// ML-DSA-65.
#[napi]
pub fn mldsa87_sign(seed: Uint8Array, message: Uint8Array) -> Result<Uint8Array> {
    check_seed(ML_DSA_87_NAME, &seed)?;
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed.as_ref())
        .map_err(|_| to_err(ML_DSA_87_NAME, "seed rejected by aws-lc-rs"))?;
    sign_with(ML_DSA_87_NAME, &kp, message.as_ref(), ML_DSA_87_SIG_MAX_LEN)
}

/// Verify an ML-DSA-87 `signature` over `message` under the raw public key.
/// Returns `false` for a forged/mismatched signature; errors only on a
/// malformed public key.
#[napi]
pub fn mldsa87_verify(
    public_key: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
) -> Result<bool> {
    let upk = UnparsedPublicKey::new(&ML_DSA_87, public_key.as_ref());
    Ok(upk.verify(message.as_ref(), signature.as_ref()).is_ok())
}
