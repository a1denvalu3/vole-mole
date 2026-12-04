/* C ABI wrapper for Cashu NUT-501 hybrid post-quantum blind signatures. */

#ifndef VOLE_MOLE_CASHU_C_H
#define VOLE_MOLE_CASHU_C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CASHU_PQ_SECRET_BYTES 33
#define CASHU_PQ_KEYSET_ID_BYTES 33
#define CASHU_PQ_BLINDING_BYTES 32
#define CASHU_PQ_COMMITMENT_BYTES 32
#define CASHU_PQ_TARGET_BYTES 45
#define CASHU_PQ_BLIND_SIG_BYTES 119
#define CASHU_PQ_SK_SEED_BYTES 32
#define CASHU_PQ_PK_BYTES 46591
#define CASHU_PQ_PROVE_SEED_BYTES 16
#define CASHU_PQ_MAX_BATCH_NOTES 16

typedef struct {
    const uint8_t* pk; /* 46,591-byte ov-Ip-pkc public key */
    uint8_t keyset_id[CASHU_PQ_KEYSET_ID_BYTES];
    uint64_t amount;
    uint8_t secret[CASHU_PQ_SECRET_BYTES];
} cashu_pq_note_public_t;

typedef struct {
    const uint8_t* pk; /* 46,591-byte ov-Ip-pkc public key */
    uint8_t keyset_id[CASHU_PQ_KEYSET_ID_BYTES];
    uint64_t amount;
    uint8_t secret[CASHU_PQ_SECRET_BYTES];
    uint8_t r_pq[CASHU_PQ_BLINDING_BYTES];
    uint8_t blind_sig[CASHU_PQ_BLIND_SIG_BYTES];
} cashu_pq_note_witness_t;

/* Expand 32-byte secret seed into 46,591-byte public key. Returns 0 on success, -1 on error. */
int cashu_pq_public_key_from_seed(const uint8_t sk_seed[CASHU_PQ_SK_SEED_BYTES],
                                  uint8_t pk_out[CASHU_PQ_PK_BYTES]);

/* Compute 32-byte B_pq from 33-byte Nutroot secret x and 32-byte r_pq. */
void cashu_pq_blind(const uint8_t x[CASHU_PQ_SECRET_BYTES],
                    const uint8_t r_pq[CASHU_PQ_BLINDING_BYTES],
                    uint8_t b_pq_out[CASHU_PQ_COMMITMENT_BYTES]);

/* Compute 45-byte UOV signing target t for (keyset_id, amount, B_pq). */
void cashu_pq_signing_target(const uint8_t keyset_id[CASHU_PQ_KEYSET_ID_BYTES], uint64_t amount,
                             const uint8_t b_pq[CASHU_PQ_COMMITMENT_BYTES],
                             uint8_t target_out[CASHU_PQ_TARGET_BYTES]);

/* Sign B_pq under 32-byte secret key seed for (keyset_id, amount). Returns 0 on success. */
int cashu_pq_sign(const uint8_t sk_seed[CASHU_PQ_SK_SEED_BYTES],
                  const uint8_t keyset_id[CASHU_PQ_KEYSET_ID_BYTES], uint64_t amount,
                  const uint8_t b_pq[CASHU_PQ_COMMITMENT_BYTES],
                  uint8_t blind_sig_out[CASHU_PQ_BLIND_SIG_BYTES]);

/* Verify Bob's raw blind signature C_pq_ on issuance. Returns 1 if valid, 0 if invalid, -1 error. */
int cashu_pq_verify_issuance(const uint8_t pk[CASHU_PQ_PK_BYTES],
                             const uint8_t keyset_id[CASHU_PQ_KEYSET_ID_BYTES], uint64_t amount,
                             const uint8_t b_pq[CASHU_PQ_COMMITMENT_BYTES],
                             const uint8_t blind_sig[CASHU_PQ_BLIND_SIG_BYTES]);

/* Return exact proof length in bytes for `num_notes` (1..16), or 0 if out of range. */
size_t cashu_pq_proof_bytes(size_t num_notes);

/* Prove `num_notes` notes (1..16). If `seed` is NULL, OS randomness is used. Returns 0 on success. */
int cashu_pq_prove(const cashu_pq_note_witness_t* notes, size_t num_notes, const uint8_t* seed,
                   uint8_t* proof_out, size_t proof_cap, size_t* proof_len_out);

/* Verify a proof over `num_notes` public notes. Returns 1 if valid, 0 if invalid, -1 on error. */
int cashu_pq_verify(const cashu_pq_note_public_t* notes, size_t num_notes, const uint8_t* proof,
                    size_t proof_len);

#ifdef __cplusplus
}
#endif

#endif
