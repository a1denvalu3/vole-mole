// Cashu NUT-501 hybrid post-quantum blind signatures built on UOV (NIST Round 3 ov-Ip-pkc),
// Keccak-p[800, 12], and FAEST-EM-128s v3 VOLE-in-the-Head proofs with multi-note aggregation.

#ifndef VOLE_MOLE_CASHU_HPP
#define VOLE_MOLE_CASHU_HPP

#include "vole_mole/uov.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace vole_mole::cashu {

constexpr uint8_t VERSION = 0;

constexpr size_t SECRET_BYTES = 33;        // 33-byte compressed secp256k1 Nutroot secret x
constexpr size_t KEYSET_ID_BYTES = 33;     // 33-byte Keyset V4 ID (leading byte 0x03)
constexpr size_t BLINDING_BYTES = 32;      // 32-byte r_pq (NUT-13 derivation type 0x04)
constexpr size_t COMMITMENT_BYTES = 32;    // 32-byte blinded commitment B_pq
constexpr size_t TARGET_BYTES = uov::M;    // 45-byte UOV signing target t
constexpr size_t BLIND_SIG_BYTES = uov::N; // 119-byte raw UOV blind signature C_pq_
constexpr size_t PROVE_SEED_BYTES = 16;    // 16-byte prover randomness seed
constexpr size_t MAX_BATCH_NOTES = 16;     // max notes per aggregated FAEST proof

using Secret = std::array<uint8_t, SECRET_BYTES>;
using KeysetId = std::array<uint8_t, KEYSET_ID_BYTES>;
using BlindingFactor = std::array<uint8_t, BLINDING_BYTES>;
using Commitment = std::array<uint8_t, COMMITMENT_BYTES>;
using BlindSignature = uov::Preimage;
using ProveSeed = std::array<uint8_t, PROVE_SEED_BYTES>;

// Public inputs for verifying one Cashu v4 note inside a single or aggregated proof.
struct NotePublic {
    const uov::PublicKey* pk;
    KeysetId keyset_id;
    uint64_t amount;
    Secret secret;
};

// Full private + public witness for proving one Cashu v4 note.
struct NoteWitness {
    const uov::PublicKey* pk;
    KeysetId keyset_id;
    uint64_t amount;
    Secret secret;
    BlindingFactor r_pq;
    BlindSignature blind_sig;
};

// Step 1 (Alice): Compute blinded commitment B_pq from Nutroot secret x and 32-byte r_pq.
// Amount-independent so NUT-08 blank outputs work natively.
Commitment blind(const Secret& x, const BlindingFactor& r_pq);

// Compute the 45-byte UOV signing target t binding (keyset_id, amount, B_pq).
uov::Target signing_target(const KeysetId& keyset_id, uint64_t amount, const Commitment& b_pq);

// Step 2 (Bob): Sign blinded commitment b_pq under sk for (keyset_id, amount), returning C_pq_.
BlindSignature sign(const uov::SecretKey& sk, const KeysetId& keyset_id, uint64_t amount,
                    const Commitment& b_pq);

// Step 3a (Alice): Verify Bob's raw blind signature C_pq_ on issuance before storing the note.
bool verify_issuance(const uov::PublicKey& pk, const KeysetId& keyset_id, uint64_t amount,
                     const Commitment& b_pq, const BlindSignature& blind_sig);

// Exact byte length of a FAEST-EM-128s proof covering `num_notes` notes (1 <= num_notes <= 16).
size_t proof_bytes(size_t num_notes);

// Step 3b (Alice): Generate a single-note (k = 1) or aggregated (k <= 16) VOLE-in-the-Head proof.
std::vector<uint8_t> prove(std::span<const NoteWitness> notes);

// Deterministic variant of prove() using explicit 16-byte seed `rho` for reproducible test vectors.
std::vector<uint8_t> prove_with_seed(std::span<const NoteWitness> notes, const ProveSeed& rho);

// Step 4 (Carol / Bob): Verify a single-note or aggregated proof over the ordered public note list.
bool verify(std::span<const NotePublic> notes, std::span<const uint8_t> proof);

} // namespace vole_mole::cashu

#endif
