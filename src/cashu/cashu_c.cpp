#include "vole_mole/cashu_c.h"

#include "vole_mole/cashu.hpp"
#include "vole_mole/uov.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <unordered_map>
#include <vector>

struct cashu_pq_sk {
    vole_mole::uov::SecretKey sk;
};

struct cashu_pq_pk {
    vole_mole::uov::PublicKey pk;
};

namespace {

using namespace vole_mole;

template <size_t N> std::array<uint8_t, N> copy_arr(const uint8_t* ptr) {
    std::array<uint8_t, N> out;
    std::memcpy(out.data(), ptr, N);
    return out;
}

const uov::PublicKey*
get_or_expand_pk(std::unordered_map<const uint8_t*, std::unique_ptr<uov::PublicKey>>& cache,
                 const uint8_t* pk_bytes) {
    auto it = cache.find(pk_bytes);
    if (it != cache.end()) {
        return it->second.get();
    }
    auto [inserted, _] = cache.emplace(
        pk_bytes, std::make_unique<uov::PublicKey>(copy_arr<uov::PUBLIC_KEY_BYTES>(pk_bytes)));
    return inserted->second.get();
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

int cashu_pq_blind(const uint8_t x[CASHU_PQ_SECRET_BYTES],
                   const uint8_t r_pq[CASHU_PQ_BLINDING_BYTES],
                   uint8_t b_pq_out[CASHU_PQ_COMMITMENT_BYTES]) {
    if (!x || !r_pq || !b_pq_out) {
        return -1;
    }
    try {
        const auto b_pq =
            cashu::blind(copy_arr<cashu::SECRET_BYTES>(x), copy_arr<cashu::BLINDING_BYTES>(r_pq));
        std::memcpy(b_pq_out, b_pq.data(), b_pq.size());
        return 0;
    } catch (...) {
        return -1;
    }
}

int cashu_pq_signing_target(const uint8_t keyset_id[CASHU_PQ_KEYSET_ID_BYTES], uint64_t amount,
                            const uint8_t b_pq[CASHU_PQ_COMMITMENT_BYTES],
                            uint8_t target_out[CASHU_PQ_TARGET_BYTES]) {
    if (!keyset_id || !b_pq || !target_out) {
        return -1;
    }
    try {
        const auto t = cashu::signing_target(copy_arr<cashu::KEYSET_ID_BYTES>(keyset_id), amount,
                                             copy_arr<cashu::COMMITMENT_BYTES>(b_pq));
        std::memcpy(target_out, t.data(), t.size());
        return 0;
    } catch (...) {
        return -1;
    }
}

cashu_pq_sk_t* cashu_pq_sk_new(const uint8_t sk_seed[CASHU_PQ_SK_SEED_BYTES]) {
    if (!sk_seed) {
        return nullptr;
    }
    try {
        return new cashu_pq_sk{uov::SecretKey(copy_arr<uov::SECRET_KEY_BYTES>(sk_seed))};
    } catch (...) {
        return nullptr;
    }
}

void cashu_pq_sk_free(cashu_pq_sk_t* sk) { delete sk; }

int cashu_pq_sk_public_key_bytes(const cashu_pq_sk_t* sk, uint8_t pk_out[CASHU_PQ_PK_BYTES]) {
    if (!sk || !pk_out) {
        return -1;
    }
    try {
        const auto& pk = sk->sk.public_key_bytes();
        std::memcpy(pk_out, pk.data(), pk.size());
        return 0;
    } catch (...) {
        return -1;
    }
}

int cashu_pq_sk_sign(const cashu_pq_sk_t* sk, const uint8_t keyset_id[CASHU_PQ_KEYSET_ID_BYTES],
                     uint64_t amount, const uint8_t b_pq[CASHU_PQ_COMMITMENT_BYTES],
                     uint8_t blind_sig_out[CASHU_PQ_BLIND_SIG_BYTES]) {
    if (!sk || !keyset_id || !b_pq || !blind_sig_out) {
        return -1;
    }
    try {
        const auto s = cashu::sign(sk->sk, copy_arr<cashu::KEYSET_ID_BYTES>(keyset_id), amount,
                                   copy_arr<cashu::COMMITMENT_BYTES>(b_pq));
        std::memcpy(blind_sig_out, s.data(), s.size());
        return 0;
    } catch (...) {
        return -1;
    }
}

cashu_pq_pk_t* cashu_pq_pk_new(const uint8_t pk_bytes[CASHU_PQ_PK_BYTES]) {
    if (!pk_bytes) {
        return nullptr;
    }
    try {
        return new cashu_pq_pk{uov::PublicKey(copy_arr<uov::PUBLIC_KEY_BYTES>(pk_bytes))};
    } catch (...) {
        return nullptr;
    }
}

void cashu_pq_pk_free(cashu_pq_pk_t* pk) { delete pk; }

int cashu_pq_pk_verify_issuance(const cashu_pq_pk_t* pk,
                                const uint8_t keyset_id[CASHU_PQ_KEYSET_ID_BYTES], uint64_t amount,
                                const uint8_t b_pq[CASHU_PQ_COMMITMENT_BYTES],
                                const uint8_t blind_sig[CASHU_PQ_BLIND_SIG_BYTES]) {
    if (!pk || !keyset_id || !b_pq || !blind_sig) {
        return -1;
    }
    try {
        const bool ok = cashu::verify_issuance(pk->pk, copy_arr<cashu::KEYSET_ID_BYTES>(keyset_id),
                                               amount, copy_arr<cashu::COMMITMENT_BYTES>(b_pq),
                                               copy_arr<cashu::BLIND_SIG_BYTES>(blind_sig));
        return ok ? 1 : 0;
    } catch (...) {
        return -1;
    }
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
        const bool ok = cashu::verify_issuance(pub, copy_arr<cashu::KEYSET_ID_BYTES>(keyset_id),
                                               amount, copy_arr<cashu::COMMITMENT_BYTES>(b_pq),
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
    for (size_t i = 0; i < num_notes; ++i) {
        if (!notes[i].pk) {
            return -1;
        }
    }
    try {
        std::unordered_map<const uint8_t*, std::unique_ptr<uov::PublicKey>> pk_cache;
        std::vector<cashu::NoteWitness> vec;
        vec.reserve(num_notes);
        for (size_t i = 0; i < num_notes; ++i) {
            vec.push_back(cashu::NoteWitness{
                get_or_expand_pk(pk_cache, notes[i].pk),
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

int cashu_pq_prove_cached(const cashu_pq_note_witness_cached_t* notes, size_t num_notes,
                          const uint8_t* seed, uint8_t* proof_out, size_t proof_cap,
                          size_t* proof_len_out) {
    if (!notes || num_notes == 0 || num_notes > cashu::MAX_BATCH_NOTES || !proof_out ||
        !proof_len_out) {
        return -1;
    }
    const size_t expected = cashu::proof_bytes(num_notes);
    if (proof_cap < expected) {
        return -1;
    }
    for (size_t i = 0; i < num_notes; ++i) {
        if (!notes[i].pk) {
            return -1;
        }
    }
    try {
        std::vector<cashu::NoteWitness> vec;
        vec.reserve(num_notes);
        for (size_t i = 0; i < num_notes; ++i) {
            vec.push_back(cashu::NoteWitness{
                &notes[i].pk->pk,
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
    for (size_t i = 0; i < num_notes; ++i) {
        if (!notes[i].pk) {
            return -1;
        }
    }
    if (proof_len != cashu::proof_bytes(num_notes)) {
        return 0;
    }
    try {
        std::unordered_map<const uint8_t*, std::unique_ptr<uov::PublicKey>> pk_cache;
        std::vector<cashu::NotePublic> vec;
        vec.reserve(num_notes);
        for (size_t i = 0; i < num_notes; ++i) {
            vec.push_back(cashu::NotePublic{
                get_or_expand_pk(pk_cache, notes[i].pk),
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

int cashu_pq_verify_cached(const cashu_pq_note_public_cached_t* notes, size_t num_notes,
                           const uint8_t* proof, size_t proof_len) {
    if (!notes || num_notes == 0 || num_notes > cashu::MAX_BATCH_NOTES || !proof) {
        return -1;
    }
    for (size_t i = 0; i < num_notes; ++i) {
        if (!notes[i].pk) {
            return -1;
        }
    }
    if (proof_len != cashu::proof_bytes(num_notes)) {
        return 0;
    }
    try {
        std::vector<cashu::NotePublic> vec;
        vec.reserve(num_notes);
        for (size_t i = 0; i < num_notes; ++i) {
            vec.push_back(cashu::NotePublic{
                &notes[i].pk->pk,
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
