//! The post-quantum half of Cashu NUT-501, backed by the fork's `cashu_c.h`.
//! Key handles can be shared across threads. Proofs cover notes in slice order.
//! The caller verifies the classical signature and applies Cashu protocol rules.
//!
//! ```
//! use vole_mole_cashu::{blind, prove, verify, Error, NotePublic, NoteWitness, PublicKey, SecretKey};
//! # use vole_mole_cashu::{Secret, BlindingFactor, KeysetId};
//! # fn roundtrip(mint: &SecretKey, key: &PublicKey, keyset_id: KeysetId, amount: u64,
//! #              secret: Secret, blinding: BlindingFactor) -> Result<(), Error> {
//! let commitment = blind(&secret, &blinding)?;
//! let blind_signature = mint.sign(&keyset_id, amount, &commitment)?;
//! assert!(key.verify_issuance(&keyset_id, amount, &commitment, &blind_signature)?);
//!
//! let public = NotePublic { key, keyset_id, amount, secret };
//! let proof = prove(&[NoteWitness { public, blinding, blind_signature }])?;
//! assert!(verify(&[public], &proof)?);
//! # Ok(())
//! # }
//! # let mint = SecretKey::from_seed(b"Cashu_NUT501_UOV_R3_TestSeed_v1!")?;
//! # let key = PublicKey::from_bytes(&mint.public_key_bytes()?)?;
//! # roundtrip(&mint, &key, [3; 33], 8, [2; 33], [1; 32])?;
//! # Ok::<(), Error>(())
//! ```

use std::{fmt, ptr::NonNull};

#[allow(non_camel_case_types)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/ffi.rs"));
}

/// Compressed Nutroot secret `x`.
pub type Secret = [u8; ffi::CASHU_PQ_SECRET_BYTES as usize];
/// Full V4 keyset identifier, including the version byte.
pub type KeysetId = [u8; ffi::CASHU_PQ_KEYSET_ID_BYTES as usize];
/// Wallet blinding factor `r_pq`.
pub type BlindingFactor = [u8; ffi::CASHU_PQ_BLINDING_BYTES as usize];
/// Amount-independent blinded message `B_pq`.
pub type Commitment = [u8; ffi::CASHU_PQ_COMMITMENT_BYTES as usize];
/// UOV signing target bound to a keyset and amount.
pub type SigningTarget = [u8; ffi::CASHU_PQ_TARGET_BYTES as usize];
/// Mint's raw issuance response `C_pq_`.
pub type BlindSignature = [u8; ffi::CASHU_PQ_BLIND_SIG_BYTES as usize];
/// Seed of the mint's keyset-level UOV key.
pub type SecretKeySeed = [u8; ffi::CASHU_PQ_SK_SEED_BYTES as usize];
/// Compressed UOV public key length on the wire.
pub const PUBLIC_KEY_BYTES: usize = ffi::CASHU_PQ_PK_BYTES as usize;
/// Largest number of notes covered by one proof.
pub const MAX_BATCH_NOTES: usize = ffi::CASHU_PQ_MAX_BATCH_NOTES as usize;

type ProofSeed = [u8; ffi::CASHU_PQ_PROVE_SEED_BYTES as usize];

/// Errors from preparing or executing a native operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A compressed public key has the wrong length.
    PublicKeyLength(usize),
    /// The batch size is outside `1..=MAX_BATCH_NOTES`.
    BatchSize(usize),
    /// The C ABI reported an error, for example an invalid witness during proving.
    NativeFailure,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicKeyLength(n) => {
                write!(f, "expected {PUBLIC_KEY_BYTES} public key bytes, got {n}")
            }
            Self::BatchSize(n) => write!(f, "expected 1..={MAX_BATCH_NOTES} notes, got {n}"),
            Self::NativeFailure => f.write_str("native Cashu PQ operation failed"),
        }
    }
}
impl std::error::Error for Error {}

fn success(code: i32) -> Result<(), Error> {
    match code {
        0 => Ok(()),
        _ => Err(Error::NativeFailure),
    }
}

fn verification(code: i32) -> Result<bool, Error> {
    match code {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::NativeFailure),
    }
}

/// Blind a Nutroot secret using the wallet's blinding factor.
pub fn blind(secret: &Secret, blinding: &BlindingFactor) -> Result<Commitment, Error> {
    let mut out = Commitment::default();
    // SAFETY: all buffers have the header's exact sizes and live through the call.
    success(unsafe { ffi::cashu_pq_blind(secret.as_ptr(), blinding.as_ptr(), out.as_mut_ptr()) })?;
    Ok(out)
}

/// Compute the target authenticated by an issuance signature.
pub fn signing_target(
    id: &KeysetId,
    amount: u64,
    commitment: &Commitment,
) -> Result<SigningTarget, Error> {
    let mut out: SigningTarget = [0; ffi::CASHU_PQ_TARGET_BYTES as usize];
    // SAFETY: fixed-size inputs and the exclusive output satisfy cashu_c.h.
    success(unsafe {
        ffi::cashu_pq_signing_target(id.as_ptr(), amount, commitment.as_ptr(), out.as_mut_ptr())
    })?;
    Ok(out)
}

/// An expanded mint key. Cache one per keyset and share it with `Arc` if needed.
pub struct SecretKey(NonNull<ffi::cashu_pq_sk_t>);

// SAFETY: cashu_c.h guarantees immutable, thread-safe const handles. Rust owns
// the allocation and calls the thread-independent destructor only after the last borrow.
unsafe impl Send for SecretKey {}
// SAFETY: all shared operations on this handle take a const native pointer.
unsafe impl Sync for SecretKey {}

impl SecretKey {
    /// Expand the mint's 32-byte seed. The native handle owns the expanded key.
    pub fn from_seed(seed: &SecretKeySeed) -> Result<Self, Error> {
        // SAFETY: the constructor reads the fixed-size seed and retains no references to it.
        NonNull::new(unsafe { ffi::cashu_pq_sk_new(seed.as_ptr()) })
            .map(Self)
            .ok_or(Error::NativeFailure)
    }

    /// Export the compressed public key for the keyset's `pq_key` field.
    pub fn public_key_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![0; PUBLIC_KEY_BYTES];
        // SAFETY: self owns a live handle and the output has exactly PUBLIC_KEY_BYTES bytes.
        success(unsafe { ffi::cashu_pq_sk_public_key_bytes(self.0.as_ptr(), out.as_mut_ptr()) })?;
        Ok(out)
    }

    /// Sign a blinded commitment for the mint-approved denomination and keyset.
    pub fn sign(
        &self,
        id: &KeysetId,
        amount: u64,
        commitment: &Commitment,
    ) -> Result<BlindSignature, Error> {
        let mut out: BlindSignature = [0; ffi::CASHU_PQ_BLIND_SIG_BYTES as usize];
        // SAFETY: self owns the handle and the array types match the C ABI lengths.
        success(unsafe {
            ffi::cashu_pq_sk_sign(
                self.0.as_ptr(),
                id.as_ptr(),
                amount,
                commitment.as_ptr(),
                out.as_mut_ptr(),
            )
        })?;
        Ok(out)
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        // SAFETY: sole owner of the handle returned by cashu_pq_sk_new.
        unsafe { ffi::cashu_pq_sk_free(self.0.as_ptr()) }
    }
}

/// An expanded key for issuance checks, proving and verification.
pub struct PublicKey(NonNull<ffi::cashu_pq_pk_t>);

// SAFETY: as for SecretKey, the C ABI permits concurrent reads and transfer of ownership.
unsafe impl Send for PublicKey {}
// SAFETY: all shared operations use the immutable public key handle.
unsafe impl Sync for PublicKey {}

impl PublicKey {
    /// Expand the decoded `pq_key` bytes for reuse across notes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_KEY_BYTES {
            return Err(Error::PublicKeyLength(bytes.len()));
        }
        // SAFETY: length checked above. The constructor copies the key before returning.
        NonNull::new(unsafe { ffi::cashu_pq_pk_new(bytes.as_ptr()) })
            .map(Self)
            .ok_or(Error::NativeFailure)
    }

    /// Check the mint's issuance response. A rejected signature yields `Ok(false)`.
    pub fn verify_issuance(
        &self,
        id: &KeysetId,
        amount: u64,
        commitment: &Commitment,
        signature: &BlindSignature,
    ) -> Result<bool, Error> {
        // SAFETY: the handle is live and every input has the C ABI's exact length.
        verification(unsafe {
            ffi::cashu_pq_pk_verify_issuance(
                self.0.as_ptr(),
                id.as_ptr(),
                amount,
                commitment.as_ptr(),
                signature.as_ptr(),
            )
        })
    }
}

impl Drop for PublicKey {
    fn drop(&mut self) {
        // SAFETY: sole owner of the handle returned by cashu_pq_pk_new.
        unsafe { ffi::cashu_pq_pk_free(self.0.as_ptr()) }
    }
}

/// Public inputs for one note, in the order used to build the batch.
#[derive(Clone, Copy)]
pub struct NotePublic<'a> {
    /// Key authenticated by the keyset.
    pub key: &'a PublicKey,
    /// Full V4 keyset ID.
    pub keyset_id: KeysetId,
    /// Denomination in the keyset's unit.
    pub amount: u64,
    /// Compressed Nutroot secret.
    pub secret: Secret,
}

/// Public inputs and private issuance data required to prove one note.
pub struct NoteWitness<'a> {
    /// Inputs also available to the verifier.
    pub public: NotePublic<'a>,
    /// Wallet blinding factor used during issuance.
    pub blinding: BlindingFactor,
    /// Mint's signature on the blinded commitment.
    pub blind_signature: BlindSignature,
}

/// Exact wire length of a proof covering `count` notes.
pub fn proof_bytes(count: usize) -> Result<usize, Error> {
    // SAFETY: the ABI accepts any count and returns zero for unsupported sizes.
    match unsafe { ffi::cashu_pq_proof_bytes(count) } {
        0 => Err(Error::BatchSize(count)),
        n => Ok(n),
    }
}

/// Prove an ordered batch using fresh operating-system randomness.
pub fn prove(notes: &[NoteWitness<'_>]) -> Result<Vec<u8>, Error> {
    prove_inner(notes, None)
}

fn prove_inner(notes: &[NoteWitness<'_>], seed: Option<&ProofSeed>) -> Result<Vec<u8>, Error> {
    let size = proof_bytes(notes.len())?;
    let raw: Vec<_> = notes
        .iter()
        .map(|n| ffi::cashu_pq_note_witness_cached_t {
            pk: n.public.key.0.as_ptr(),
            keyset_id: n.public.keyset_id,
            amount: n.public.amount,
            secret: n.public.secret,
            r_pq: n.blinding,
            blind_sig: n.blind_signature,
        })
        .collect();
    let mut proof = vec![0; size];
    let mut written = 0;
    // SAFETY: notes borrow all referenced keys. The contiguous ABI records, optional
    // seed, proof buffer and length pointer remain valid throughout the call.
    success(unsafe {
        ffi::cashu_pq_prove_cached(
            raw.as_ptr(),
            raw.len(),
            seed.map_or(std::ptr::null(), |s| s.as_ptr()),
            proof.as_mut_ptr(),
            proof.len(),
            &mut written,
        )
    })?;
    if written != size {
        return Err(Error::NativeFailure);
    }
    Ok(proof)
}

/// Verify a proof for an ordered batch. A malformed or invalid proof yields `Ok(false)`.
pub fn verify(notes: &[NotePublic<'_>], proof: &[u8]) -> Result<bool, Error> {
    if proof.len() != proof_bytes(notes.len())? {
        return Ok(false);
    }
    let raw: Vec<_> = notes
        .iter()
        .map(|n| ffi::cashu_pq_note_public_cached_t {
            pk: n.key.0.as_ptr(),
            keyset_id: n.keyset_id,
            amount: n.amount,
            secret: n.secret,
        })
        .collect();
    // SAFETY: notes keep every key alive, and both buffers are valid for their passed lengths.
    verification(unsafe {
        ffi::cashu_pq_verify_cached(raw.as_ptr(), raw.len(), proof.as_ptr(), proof.len())
    })
}

#[cfg(test)]
mod tests;
