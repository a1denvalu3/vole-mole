// Unit tests for the Cashu NUT-501 module (C++ API and C ABI).

#include "vole_mole/cashu.hpp"
#include "vole_mole/cashu_c.h"
#include "vole_mole/uov.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace vole_mole::cashu {
namespace {

KeysetId make_keyset_id(uint8_t tag) {
    KeysetId id{};
    id[0] = 0x03;
    for (size_t i = 1; i < id.size(); ++i) {
        id[i] = static_cast<uint8_t>(tag + i);
    }
    return id;
}

Secret make_secret(uint8_t tag) {
    Secret x{};
    x[0] = 0x02;
    for (size_t i = 1; i < x.size(); ++i) {
        x[i] = static_cast<uint8_t>(tag ^ (i * 7));
    }
    return x;
}

BlindingFactor make_r_pq(uint8_t tag) {
    BlindingFactor r{};
    for (size_t i = 0; i < r.size(); ++i) {
        r[i] = static_cast<uint8_t>(tag + i * 3);
    }
    return r;
}

uov::SecretKeyBytes make_sk_seed(uint8_t tag) {
    uov::SecretKeyBytes seed{};
    for (size_t i = 0; i < seed.size(); ++i) {
        seed[i] = static_cast<uint8_t>(tag + i);
    }
    return seed;
}

TEST(CashuTest, SingleAndAggregatedRoundtrip) {
    const uov::SecretKey sk(make_sk_seed(0x10));
    const uov::PublicKey pk(sk.public_key_bytes());
    const uov::SecretKey sk2(make_sk_seed(0x80));
    const uov::PublicKey pk2(sk2.public_key_bytes());
    const KeysetId id = make_keyset_id(0x01);

    std::vector<NoteWitness> witnesses;
    std::vector<NotePublic> publics;

    for (size_t i = 0; i < MAX_BATCH_NOTES; ++i) {
        const uint64_t amount = uint64_t{1} << (i % 8);
        const Secret x = make_secret(static_cast<uint8_t>(0x20 + i));
        const BlindingFactor r_pq = make_r_pq(static_cast<uint8_t>(0x50 + i));
        const Commitment b_pq = blind(x, r_pq);
        const BlindSignature sig = sign(sk, id, amount, b_pq);

        EXPECT_TRUE(verify_issuance(pk, id, amount, b_pq, sig));
        EXPECT_FALSE(verify_issuance(pk, id, amount + 1, b_pq, sig));
        EXPECT_FALSE(verify_issuance(pk, make_keyset_id(0x99), amount, b_pq, sig));
        EXPECT_FALSE(verify_issuance(pk2, id, amount, b_pq, sig));

        witnesses.push_back(NoteWitness{&pk, id, amount, x, r_pq, sig});
        publics.push_back(NotePublic{&pk, id, amount, x});
    }

    ProveSeed seed{};
    seed[0] = 0x42;

    // Cover k=1, 2, 4, 13 (disjoint OWF regression), and 16 (MAX_BATCH_NOTES).
    for (size_t k : {size_t{1}, size_t{2}, size_t{4}, size_t{13}, size_t{16}}) {
        EXPECT_EQ(proof_bytes(k), 2696u + 6413u * k);
        const auto proof = prove_with_seed(std::span(witnesses).first(k), seed);
        EXPECT_EQ(proof.size(), proof_bytes(k));
        EXPECT_TRUE(verify(std::span(publics).first(k), proof));

        if (k <= 2) {
            // Deterministic proof check
            const auto proof2 = prove_with_seed(std::span(witnesses).first(k), seed);
            EXPECT_EQ(proof, proof2);
        }

        // Wrong amount must reject
        auto bad_amt = publics;
        bad_amt[0].amount += 1;
        EXPECT_FALSE(verify(std::span(bad_amt).first(k), proof));

        // Wrong keyset ID must reject
        auto bad_id = publics;
        bad_id[0].keyset_id[1] ^= 0xFF;
        EXPECT_FALSE(verify(std::span(bad_id).first(k), proof));

        // Wrong secret must reject
        auto bad_sec = publics;
        bad_sec[0].secret[1] ^= 0x01;
        EXPECT_FALSE(verify(std::span(bad_sec).first(k), proof));

        // Wrong public key must reject
        auto bad_pk = publics;
        bad_pk[0].pk = &pk2;
        EXPECT_FALSE(verify(std::span(bad_pk).first(k), proof));

        // Swapped order must reject (for k >= 2)
        if (k >= 2) {
            auto swapped = publics;
            std::swap(swapped[0], swapped[1]);
            EXPECT_FALSE(verify(std::span(swapped).first(k), proof));
        }

        // Tampered proof byte and wrong proof length must reject
        auto tampered = proof;
        tampered[tampered.size() / 2] ^= 0x01;
        EXPECT_FALSE(verify(std::span(publics).first(k), tampered));
        EXPECT_FALSE(verify(std::span(publics).first(k), std::span(proof).first(proof.size() - 1)));
    }
}

TEST(CashuTest, MultiKeysetBatchAndBoundaryErrors) {
    const uov::SecretKey sk1(make_sk_seed(0x11));
    const uov::PublicKey pk1(sk1.public_key_bytes());
    const uov::SecretKey sk2(make_sk_seed(0x22));
    const uov::PublicKey pk2(sk2.public_key_bytes());
    const KeysetId id1 = make_keyset_id(0x01);
    const KeysetId id2 = make_keyset_id(0x02);

    const Secret x0 = make_secret(0xA0);
    const BlindingFactor r0 = make_r_pq(0xB0);
    const BlindSignature s0 = sign(sk1, id1, 8, blind(x0, r0));

    const Secret x1 = make_secret(0xA1);
    const BlindingFactor r1 = make_r_pq(0xB1);
    const BlindSignature s1 = sign(sk2, id2, 4, blind(x1, r1));

    const std::array<NoteWitness, 2> wits = {
        NoteWitness{&pk1, id1, 8, x0, r0, s0},
        NoteWitness{&pk2, id2, 4, x1, r1, s1},
    };
    const std::array<NotePublic, 2> pubs = {
        NotePublic{&pk1, id1, 8, x0},
        NotePublic{&pk2, id2, 4, x1},
    };

    // Random OS-seeded prove() across two distinct keysets
    const auto proof = prove(wits);
    EXPECT_EQ(proof.size(), proof_bytes(2));
    EXPECT_TRUE(verify(pubs, proof));

    // Boundary batch sizes
    EXPECT_EQ(proof_bytes(0), 0u);
    EXPECT_EQ(proof_bytes(MAX_BATCH_NOTES + 1), 0u);
    EXPECT_THROW((void)prove(std::span<const NoteWitness>{}), std::invalid_argument);
    EXPECT_FALSE(verify(std::span<const NotePublic>{}, proof));

    std::vector<NoteWitness> too_many(MAX_BATCH_NOTES + 1, wits[0]);
    EXPECT_THROW((void)prove(too_many), std::invalid_argument);
    std::vector<NotePublic> too_many_pub(MAX_BATCH_NOTES + 1, pubs[0]);
    EXPECT_FALSE(verify(too_many_pub, proof));

    // Null pk and invalid blind signature witness must throw cleanly (never assert/UB)
    auto null_wit = wits[0];
    null_wit.pk = nullptr;
    EXPECT_THROW((void)prove(std::span(&null_wit, 1)), std::invalid_argument);

    auto bad_wit = wits[0];
    bad_wit.blind_sig[0] ^= 0xFF;
    EXPECT_THROW((void)prove(std::span(&bad_wit, 1)), std::invalid_argument);

    auto bad_amt_wit = wits[0];
    bad_amt_wit.amount = 1;
    EXPECT_THROW((void)prove(std::span(&bad_amt_wit, 1)), std::invalid_argument);
}

TEST(CashuTest, CAbiRoundtripAndErrorHandling) {
    const auto sk_seed = make_sk_seed(0x70);
    std::vector<uint8_t> pk(CASHU_PQ_PK_BYTES);
    ASSERT_EQ(cashu_pq_public_key_from_seed(sk_seed.data(), pk.data()), 0);

    // Pre-expanded handle API
    cashu_pq_sk_t* sk_h = cashu_pq_sk_new(sk_seed.data());
    ASSERT_NE(sk_h, nullptr);
    std::vector<uint8_t> pk_from_h(CASHU_PQ_PK_BYTES);
    ASSERT_EQ(cashu_pq_sk_public_key_bytes(sk_h, pk_from_h.data()), 0);
    EXPECT_EQ(pk, pk_from_h);

    cashu_pq_pk_t* pk_h = cashu_pq_pk_new(pk.data());
    ASSERT_NE(pk_h, nullptr);

    const KeysetId id = make_keyset_id(0x33);
    const Secret x = make_secret(0x44);
    const BlindingFactor r_pq = make_r_pq(0x55);

    uint8_t b_pq[CASHU_PQ_COMMITMENT_BYTES];
    ASSERT_EQ(cashu_pq_blind(x.data(), r_pq.data(), b_pq), 0);

    uint8_t target[CASHU_PQ_TARGET_BYTES];
    ASSERT_EQ(cashu_pq_signing_target(id.data(), 8, b_pq, target), 0);

    uint8_t blind_sig[CASHU_PQ_BLIND_SIG_BYTES];
    ASSERT_EQ(cashu_pq_sk_sign(sk_h, id.data(), 8, b_pq, blind_sig), 0);
    uint8_t blind_sig_oneshot[CASHU_PQ_BLIND_SIG_BYTES];
    ASSERT_EQ(cashu_pq_sign(sk_seed.data(), id.data(), 8, b_pq, blind_sig_oneshot), 0);
    EXPECT_EQ(std::memcmp(blind_sig, blind_sig_oneshot, sizeof(blind_sig)), 0);

    EXPECT_EQ(cashu_pq_pk_verify_issuance(pk_h, id.data(), 8, b_pq, blind_sig), 1);
    EXPECT_EQ(cashu_pq_pk_verify_issuance(pk_h, id.data(), 1, b_pq, blind_sig), 0);
    EXPECT_EQ(cashu_pq_verify_issuance(pk.data(), id.data(), 8, b_pq, blind_sig), 1);
    EXPECT_EQ(cashu_pq_verify_issuance(pk.data(), id.data(), 1, b_pq, blind_sig), 0);

    cashu_pq_note_witness_t wit{};
    wit.pk = pk.data();
    std::copy(id.begin(), id.end(), wit.keyset_id);
    wit.amount = 8;
    std::copy(x.begin(), x.end(), wit.secret);
    std::copy(r_pq.begin(), r_pq.end(), wit.r_pq);
    std::copy_n(blind_sig, CASHU_PQ_BLIND_SIG_BYTES, wit.blind_sig);

    const size_t expected_len = cashu_pq_proof_bytes(1);
    ASSERT_EQ(expected_len, 9109u);
    std::vector<uint8_t> proof(expected_len);
    size_t proof_len = 0;
    uint8_t seed[CASHU_PQ_PROVE_SEED_BYTES] = {0x99};
    ASSERT_EQ(cashu_pq_prove(&wit, 1, seed, proof.data(), proof.size(), &proof_len), 0);
    EXPECT_EQ(proof_len, expected_len);

    // Verify cached API produces identical deterministic proof and verifies both ways
    cashu_pq_note_witness_cached_t wit_c{};
    wit_c.pk = pk_h;
    std::copy(id.begin(), id.end(), wit_c.keyset_id);
    wit_c.amount = 8;
    std::copy(x.begin(), x.end(), wit_c.secret);
    std::copy(r_pq.begin(), r_pq.end(), wit_c.r_pq);
    std::copy_n(blind_sig, CASHU_PQ_BLIND_SIG_BYTES, wit_c.blind_sig);

    std::vector<uint8_t> proof_c(expected_len);
    size_t proof_c_len = 0;
    ASSERT_EQ(cashu_pq_prove_cached(&wit_c, 1, seed, proof_c.data(), proof_c.size(), &proof_c_len),
              0);
    EXPECT_EQ(proof, proof_c);

    // seed == NULL (OS randomness) succeeds
    ASSERT_EQ(
        cashu_pq_prove_cached(&wit_c, 1, nullptr, proof_c.data(), proof_c.size(), &proof_c_len), 0);

    cashu_pq_note_public_t pub{};
    pub.pk = pk.data();
    std::copy(id.begin(), id.end(), pub.keyset_id);
    pub.amount = 8;
    std::copy(x.begin(), x.end(), pub.secret);

    cashu_pq_note_public_cached_t pub_c{};
    pub_c.pk = pk_h;
    std::copy(id.begin(), id.end(), pub_c.keyset_id);
    pub_c.amount = 8;
    std::copy(x.begin(), x.end(), pub_c.secret);

    EXPECT_EQ(cashu_pq_verify(&pub, 1, proof.data(), proof_len), 1);
    EXPECT_EQ(cashu_pq_verify_cached(&pub_c, 1, proof_c.data(), proof_c_len), 1);
    pub.amount = 1;
    pub_c.amount = 1;
    EXPECT_EQ(cashu_pq_verify(&pub, 1, proof.data(), proof_len), 0);
    EXPECT_EQ(cashu_pq_verify_cached(&pub_c, 1, proof_c.data(), proof_c_len), 0);

    // Multi-note (k = 2) C ABI batch exercising pk_cache deduplication and cached handles
    const Secret x1 = make_secret(0x45);
    const BlindingFactor r_pq1 = make_r_pq(0x56);
    uint8_t b_pq1[CASHU_PQ_COMMITMENT_BYTES];
    ASSERT_EQ(cashu_pq_blind(x1.data(), r_pq1.data(), b_pq1), 0);
    uint8_t blind_sig1[CASHU_PQ_BLIND_SIG_BYTES];
    ASSERT_EQ(cashu_pq_sk_sign(sk_h, id.data(), 4, b_pq1, blind_sig1), 0);

    cashu_pq_note_witness_t wits2[2] = {wit, wit};
    wits2[1].amount = 4;
    std::copy(x1.begin(), x1.end(), wits2[1].secret);
    std::copy(r_pq1.begin(), r_pq1.end(), wits2[1].r_pq);
    std::copy_n(blind_sig1, CASHU_PQ_BLIND_SIG_BYTES, wits2[1].blind_sig);

    cashu_pq_note_witness_cached_t wits2_c[2] = {wit_c, wit_c};
    wits2_c[1].amount = 4;
    std::copy(x1.begin(), x1.end(), wits2_c[1].secret);
    std::copy(r_pq1.begin(), r_pq1.end(), wits2_c[1].r_pq);
    std::copy_n(blind_sig1, CASHU_PQ_BLIND_SIG_BYTES, wits2_c[1].blind_sig);

    const size_t expected_len2 = cashu_pq_proof_bytes(2);
    ASSERT_EQ(expected_len2, 15522u);
    std::vector<uint8_t> proof2(expected_len2), proof2_c(expected_len2);
    size_t proof2_len = 0, proof2_c_len = 0;
    ASSERT_EQ(cashu_pq_prove(wits2, 2, seed, proof2.data(), proof2.size(), &proof2_len), 0);
    ASSERT_EQ(
        cashu_pq_prove_cached(wits2_c, 2, seed, proof2_c.data(), proof2_c.size(), &proof2_c_len),
        0);
    EXPECT_EQ(proof2, proof2_c);

    cashu_pq_note_public_t pubs2[2] = {pub, pub};
    pubs2[0].amount = 8;
    pubs2[1].amount = 4;
    std::copy(x1.begin(), x1.end(), pubs2[1].secret);

    cashu_pq_note_public_cached_t pubs2_c[2] = {pub_c, pub_c};
    pubs2_c[0].amount = 8;
    pubs2_c[1].amount = 4;
    std::copy(x1.begin(), x1.end(), pubs2_c[1].secret);

    EXPECT_EQ(cashu_pq_verify(pubs2, 2, proof2.data(), proof2_len), 1);
    EXPECT_EQ(cashu_pq_verify_cached(pubs2_c, 2, proof2_c.data(), proof2_c_len), 1);
    // Truncated proof length must fast-reject with 0
    EXPECT_EQ(cashu_pq_verify(pubs2, 2, proof2.data(), proof2_len - 1), 0);
    EXPECT_EQ(cashu_pq_verify_cached(pubs2_c, 2, proof2_c.data(), proof2_c_len - 1), 0);

    // Invalid witness must return -1 cleanly in both one-shot and cached prove (never abort/UB)
    auto bad_wit = wit;
    bad_wit.blind_sig[0] ^= 0xFF;
    EXPECT_EQ(cashu_pq_prove(&bad_wit, 1, seed, proof.data(), proof.size(), &proof_len), -1);
    auto bad_wit_c = wit_c;
    bad_wit_c.blind_sig[0] ^= 0xFF;
    EXPECT_EQ(
        cashu_pq_prove_cached(&bad_wit_c, 1, seed, proof_c.data(), proof_c.size(), &proof_c_len),
        -1);

    // Per-note notes[i].pk == NULL must return -1 in all 4 batch C ABI functions
    auto null_wits2 = wits2[1];
    null_wits2.pk = nullptr;
    cashu_pq_note_witness_t bad_wits2[2] = {wits2[0], null_wits2};
    EXPECT_EQ(cashu_pq_prove(bad_wits2, 2, seed, proof2.data(), proof2.size(), &proof2_len), -1);

    auto null_wits2_c = wits2_c[1];
    null_wits2_c.pk = nullptr;
    cashu_pq_note_witness_cached_t bad_wits2_c[2] = {wits2_c[0], null_wits2_c};
    EXPECT_EQ(cashu_pq_prove_cached(bad_wits2_c, 2, seed, proof2_c.data(), proof2_c.size(),
                                    &proof2_c_len),
              -1);

    auto null_pubs2 = pubs2[1];
    null_pubs2.pk = nullptr;
    cashu_pq_note_public_t bad_pubs2[2] = {pubs2[0], null_pubs2};
    EXPECT_EQ(cashu_pq_verify(bad_pubs2, 2, proof2.data(), proof2_len), -1);

    auto null_pubs2_c = pubs2_c[1];
    null_pubs2_c.pk = nullptr;
    cashu_pq_note_public_cached_t bad_pubs2_c[2] = {pubs2_c[0], null_pubs2_c};
    EXPECT_EQ(cashu_pq_verify_cached(bad_pubs2_c, 2, proof2_c.data(), proof2_c_len), -1);

    // Insufficient buffer, k=0, k=17, and NULL pointer guards
    EXPECT_EQ(cashu_pq_prove(&wit, 1, seed, proof.data(), expected_len - 1, &proof_len), -1);
    EXPECT_EQ(cashu_pq_prove(&wit, 0, seed, proof.data(), proof.size(), &proof_len), -1);
    EXPECT_EQ(cashu_pq_prove(&wit, CASHU_PQ_MAX_BATCH_NOTES + 1, seed, proof.data(), proof.size(),
                             &proof_len),
              -1);
    EXPECT_EQ(cashu_pq_prove(nullptr, 1, seed, proof.data(), proof.size(), &proof_len), -1);
    EXPECT_EQ(cashu_pq_prove(&wit, 1, seed, nullptr, proof.size(), &proof_len), -1);
    EXPECT_EQ(cashu_pq_prove(&wit, 1, seed, proof.data(), proof.size(), nullptr), -1);
    EXPECT_EQ(cashu_pq_verify(nullptr, 1, proof.data(), proof_len), -1);
    EXPECT_EQ(cashu_pq_verify(&pub, 0, proof.data(), proof_len), -1);
    EXPECT_EQ(cashu_pq_verify(&pub, 1, nullptr, proof_len), -1);
    EXPECT_EQ(cashu_pq_blind(nullptr, r_pq.data(), b_pq), -1);
    EXPECT_EQ(cashu_pq_blind(x.data(), nullptr, b_pq), -1);
    EXPECT_EQ(cashu_pq_blind(x.data(), r_pq.data(), nullptr), -1);
    EXPECT_EQ(cashu_pq_signing_target(nullptr, 8, b_pq, target), -1);
    EXPECT_EQ(cashu_pq_signing_target(id.data(), 8, nullptr, target), -1);
    EXPECT_EQ(cashu_pq_signing_target(id.data(), 8, b_pq, nullptr), -1);
    EXPECT_EQ(cashu_pq_sk_new(nullptr), nullptr);
    EXPECT_EQ(cashu_pq_pk_new(nullptr), nullptr);
    EXPECT_EQ(cashu_pq_sk_sign(nullptr, id.data(), 8, b_pq, blind_sig), -1);
    EXPECT_EQ(cashu_pq_pk_verify_issuance(nullptr, id.data(), 8, b_pq, blind_sig), -1);
    EXPECT_EQ(cashu_pq_prove_cached(nullptr, 1, seed, proof.data(), proof.size(), &proof_len), -1);
    EXPECT_EQ(cashu_pq_verify_cached(nullptr, 1, proof.data(), proof_len), -1);

    cashu_pq_sk_free(sk_h);
    cashu_pq_pk_free(pk_h);
    cashu_pq_sk_free(nullptr);
    cashu_pq_pk_free(nullptr);
}

} // namespace
} // namespace vole_mole::cashu
