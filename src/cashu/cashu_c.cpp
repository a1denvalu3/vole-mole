#include "vole_mole/cashu_c.h"

#include "vole_mole/cashu.hpp"
#include "vole_mole/uov.hpp"

#include <cstring>
#include <memory>
#include <vector>

namespace {

using namespace vole_mole;

template <size_t N> std::array<uint8_t, N> copy_arr(const uint8_t* ptr) {
    std::array<uint8_t, N> out;
    std::memcpy(out.data(), ptr, N);
    return out;
}

} // namespace

extern "C" {

int cashu_pq_public_key_from_seed(const uint8_t sk_seed[CASHU_PQ_SK_SEED_BYTES],
                                  uint8_t pk_out[CASHU_PQ_PK_BYTES]) {
    if (!sk_seed || !pk_out) {
        return -1;
    }
    try {
        const uov::SecretKey sk(copy_arr<uov::SECRET_KEY_BYTES>(sk_seed));
        const auto& pk = sk.public_key_bytes();
        std::memcpy(pk_out, pk.data(), pk.size());
        return 0;
    } catch (...) {
        return -1;
    }
}

void cashu_pq_blind(const uint8_t x[CASHU_PQ_SECRET_BYTES],
                    const uint8_t r_pq[CASHU_PQ_BLINDING_BYTES],
                    uint8_t b_pq_out[CASHU_PQ_COMMITMENT_BYTES]) {
    const auto b_pq = cashu::blind(copy_arr<cashu::SECRET_BYTES>(x),
                                   copy_arr<cashu::BLINDING_BYTES>(r_pq));
    std::memcpy(b_pq_out, b_pq.data(), b_pq.size());
}

void cashu_pq_signing_target(const uint8_t keyset_id[CASHU_PQ_KEYSET_ID_BYTES], uint64_t amount,
                             const uint8_t b_pq[CASHU_PQ_COMMITMENT_BYTES],
                             uint8_t target_out[CASHU_PQ_TARGET_BYTES]) {
    const auto t = cashu::signing_target(copy_arr<cashu::KEYSET_ID_BYTES>(keyset_id), amount,
                                         copy_arr<cashu::COMMITMENT_BYTES>(b_pq));
    std::memcpy(target_out, t.data(), t.size());
}

int cashu_pq_sign(const uint8_t sk_seed[CASHU_PQ_SK_SEED_BYTES],
                  const uint8_t keyset_id[CASHU_PQ_KEYSET_ID_BYTES], uint64_t amount,
                  const uint8_t b_pq[CASHU_PQ_COMMITMENT_BYTES],
                  uint8_t blind_sig_out[CASHU_PQ_BLIND_SIG_BYTES]) {
    if (!sk_seed || !keyset_id || !b_pq || !blind_sig_out) {
        return -1;
    }
    try {
        const uov::SecretKey sk(copy_arr<uov::SECRET_KEY_BYTES>(sk_seed));
        const auto s = cashu::sign(sk, copy_arr<cashu::KEYSET_ID_BYTES>(keyset_id), amount,
                                   copy_arr<cashu::COMMITMENT_BYTES>(b_pq));
        std::memcpy(blind_sig_out, s.data(), s.size());
        return 0;
    } catch (...) {
        return -1;
    }
}

int cashu_pq_verify_issuance(const uint8_t pk[CASHU_PQ_PK_BYTES],
                             const uint8_t keyset_id[CASHU_PQ_KEYSET_ID_BYTES], uint64_t amount,
                             const uint8_t b_pq[CASHU_PQ_COMMITMENT_BYTES],
                             const uint8_t blind_sig[CASHU_PQ_BLIND_SIG_BYTES]) {
    if (!pk || !keyset_id || !b_pq || !blind_sig) {
        return -1;
    }
    try {
        const uov::PublicKey pub(copy_arr<uov::PUBLIC_KEY_BYTES>(pk));
        const bool ok =
            cashu::verify_issuance(pub, copy_arr<cashu::KEYSET_ID_BYTES>(keyset_id), amount,
                                   copy_arr<cashu::COMMITMENT_BYTES>(b_pq),
                                   copy_arr<cashu::BLIND_SIG_BYTES>(blind_sig));
        return ok ? 1 : 0;
    } catch (...) {
        return -1;
    }
}

size_t cashu_pq_proof_bytes(size_t num_notes) { return cashu::proof_bytes(num_notes); }

int cashu_pq_prove(const cashu_pq_note_witness_t* notes, size_t num_notes, const uint8_t* seed,
                   uint8_t* proof_out, size_t proof_cap, size_t* proof_len_out) {
    if (!notes || num_notes == 0 || num_notes > cashu::MAX_BATCH_NOTES || !proof_out ||
        !proof_len_out) {
        return -1;
    }
    const size_t expected = cashu::proof_bytes(num_notes);
    if (proof_cap < expected) {
        return -1;
    }
    try {
        std::vector<std::unique_ptr<uov::PublicKey>> pks;
        pks.reserve(num_notes);
        std::vector<cashu::NoteWitness> vec;
        vec.reserve(num_notes);
        for (size_t i = 0; i < num_notes; ++i) {
            if (!notes[i].pk) {
                return -1;
            }
            pks.push_back(
                std::make_unique<uov::PublicKey>(copy_arr<uov::PUBLIC_KEY_BYTES>(notes[i].pk)));
            vec.push_back(cashu::NoteWitness{
                pks.back().get(),
                copy_arr<cashu::KEYSET_ID_BYTES>(notes[i].keyset_id),
                notes[i].amount,
                copy_arr<cashu::SECRET_BYTES>(notes[i].secret),
                copy_arr<cashu::BLINDING_BYTES>(notes[i].r_pq),
                copy_arr<cashu::BLIND_SIG_BYTES>(notes[i].blind_sig),
            });
        }
        const std::vector<uint8_t> pf =
            seed ? cashu::prove_with_seed(vec, copy_arr<cashu::PROVE_SEED_BYTES>(seed))
                 : cashu::prove(vec);
        std::memcpy(proof_out, pf.data(), pf.size());
        *proof_len_out = pf.size();
        return 0;
    } catch (...) {
        return -1;
    }
}

int cashu_pq_verify(const cashu_pq_note_public_t* notes, size_t num_notes, const uint8_t* proof,
                    size_t proof_len) {
    if (!notes || num_notes == 0 || num_notes > cashu::MAX_BATCH_NOTES || !proof) {
        return -1;
    }
    try {
        std::vector<std::unique_ptr<uov::PublicKey>> pks;
        pks.reserve(num_notes);
        std::vector<cashu::NotePublic> vec;
        vec.reserve(num_notes);
        for (size_t i = 0; i < num_notes; ++i) {
            if (!notes[i].pk) {
                return -1;
            }
            pks.push_back(
                std::make_unique<uov::PublicKey>(copy_arr<uov::PUBLIC_KEY_BYTES>(notes[i].pk)));
            vec.push_back(cashu::NotePublic{
                pks.back().get(),
                copy_arr<cashu::KEYSET_ID_BYTES>(notes[i].keyset_id),
                notes[i].amount,
                copy_arr<cashu::SECRET_BYTES>(notes[i].secret),
            });
        }
        return cashu::verify(vec, std::span<const uint8_t>(proof, proof_len)) ? 1 : 0;
    } catch (...) {
        return -1;
    }
}

} // extern "C"
