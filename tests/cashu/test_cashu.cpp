// Unit tests for the Cashu NUT-501 module (C++ API and C ABI).

#include "vole_mole/cashu.hpp"
#include "vole_mole/cashu_c.h"
#include "vole_mole/uov.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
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

TEST(CashuTest, SingleAndAggregatedRoundtrip) {
    uov::SecretKeyBytes sk_seed{};
    for (size_t i = 0; i < sk_seed.size(); ++i) {
        sk_seed[i] = static_cast<uint8_t>(0x10 + i);
    }
    const uov::SecretKey sk(sk_seed);
    const uov::PublicKey pk(sk.public_key_bytes());
    const KeysetId id = make_keyset_id(0x01);

    const std::vector<uint64_t> amounts = {8, 4, 2, 1};
    std::vector<NoteWitness> witnesses;
    std::vector<NotePublic> publics;

    for (size_t i = 0; i < amounts.size(); ++i) {
        const Secret x = make_secret(static_cast<uint8_t>(0x20 + i));
        const BlindingFactor r_pq = make_r_pq(static_cast<uint8_t>(0x50 + i));
        const Commitment b_pq = blind(x, r_pq);
        const BlindSignature sig = sign(sk, id, amounts[i], b_pq);

        EXPECT_TRUE(verify_issuance(pk, id, amounts[i], b_pq, sig));
        EXPECT_FALSE(verify_issuance(pk, id, amounts[i] + 1, b_pq, sig));
        EXPECT_FALSE(verify_issuance(pk, make_keyset_id(0x99), amounts[i], b_pq, sig));

        witnesses.push_back(NoteWitness{&pk, id, amounts[i], x, r_pq, sig});
        publics.push_back(NotePublic{&pk, id, amounts[i], x});
    }

    ProveSeed seed{};
    seed[0] = 0x42;

    for (size_t k : {size_t{1}, size_t{2}, size_t{4}}) {
        const auto proof = prove_with_seed(std::span(witnesses).first(k), seed);
        EXPECT_EQ(proof.size(), proof_bytes(k));
        EXPECT_TRUE(verify(std::span(publics).first(k), proof));

        // Deterministic proof check
        const auto proof2 = prove_with_seed(std::span(witnesses).first(k), seed);
        EXPECT_EQ(proof, proof2);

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

        // Swapped order must reject (for k >= 2)
        if (k >= 2) {
            auto swapped = publics;
            std::swap(swapped[0], swapped[1]);
            EXPECT_FALSE(verify(std::span(swapped).first(k), proof));
        }

        // Tampered proof byte must reject
        auto tampered = proof;
        tampered[tampered.size() / 2] ^= 0x01;
        EXPECT_FALSE(verify(std::span(publics).first(k), tampered));
    }
}

TEST(CashuTest, CAbiRoundtrip) {
    uint8_t sk_seed[CASHU_PQ_SK_SEED_BYTES];
    for (size_t i = 0; i < sizeof(sk_seed); ++i) {
        sk_seed[i] = static_cast<uint8_t>(0x70 + i);
    }
    std::vector<uint8_t> pk(CASHU_PQ_PK_BYTES);
    ASSERT_EQ(cashu_pq_public_key_from_seed(sk_seed, pk.data()), 0);

    const KeysetId id = make_keyset_id(0x33);
    const Secret x = make_secret(0x44);
    const BlindingFactor r_pq = make_r_pq(0x55);

    uint8_t b_pq[CASHU_PQ_COMMITMENT_BYTES];
    cashu_pq_blind(x.data(), r_pq.data(), b_pq);

    uint8_t blind_sig[CASHU_PQ_BLIND_SIG_BYTES];
    ASSERT_EQ(cashu_pq_sign(sk_seed, id.data(), 8, b_pq, blind_sig), 0);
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
    ASSERT_GT(expected_len, 0u);
    std::vector<uint8_t> proof(expected_len);
    size_t proof_len = 0;
    uint8_t seed[CASHU_PQ_PROVE_SEED_BYTES] = {0x99};
    ASSERT_EQ(cashu_pq_prove(&wit, 1, seed, proof.data(), proof.size(), &proof_len), 0);
    EXPECT_EQ(proof_len, expected_len);

    cashu_pq_note_public_t pub{};
    pub.pk = pk.data();
    std::copy(id.begin(), id.end(), pub.keyset_id);
    pub.amount = 8;
    std::copy(x.begin(), x.end(), pub.secret);

    EXPECT_EQ(cashu_pq_verify(&pub, 1, proof.data(), proof_len), 1);
    pub.amount = 1;
    EXPECT_EQ(cashu_pq_verify(&pub, 1, proof.data(), proof_len), 0);
}

} // namespace
} // namespace vole_mole::cashu
