// End-to-end Cashu NUT-501 example: single-note and aggregated multi-note blinding,
// mint signing, client-side UOV verification, VOLE-in-the-Head proving, and public verification.

#include <vole_mole/cashu.hpp>
#include <vole_mole/uov.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <ratio>
#include <span>
#include <vector>

int main() {
    using namespace vole_mole;
    using Clock = std::chrono::steady_clock;
    const auto ms = [](Clock::time_point a, Clock::time_point b) {
        return std::chrono::duration<double, std::milli>(b - a).count();
    };

    const uov::SecretKey sk(uov::generate_secret_key_bytes());
    const uov::PublicKey pk(sk.public_key_bytes());

    cashu::KeysetId keyset_id{};
    keyset_id[0] = 0x03;
    for (size_t i = 1; i < keyset_id.size(); ++i) {
        keyset_id[i] = static_cast<uint8_t>(i);
    }

    const std::vector<uint64_t> amounts = {8, 4, 2, 1};
    std::vector<cashu::NoteWitness> witnesses;
    std::vector<cashu::NotePublic> publics;

    for (size_t i = 0; i < amounts.size(); ++i) {
        cashu::Secret x{};
        x[0] = 0x02;
        x[1] = static_cast<uint8_t>(i + 1);
        cashu::BlindingFactor r_pq{};
        r_pq[0] = static_cast<uint8_t>(0xA0 + i);

        const auto b_pq = cashu::blind(x, r_pq);
        const auto c_pq_ = cashu::sign(sk, keyset_id, amounts[i], b_pq);

        if (!cashu::verify_issuance(pk, keyset_id, amounts[i], b_pq, c_pq_)) {
            std::cerr << "Issuance UOV verification failed\n";
            return EXIT_FAILURE;
        }
        if (cashu::verify_issuance(pk, keyset_id, amounts[i] + 1, b_pq, c_pq_)) {
            std::cerr << "Issuance UOV verification accepted wrong amount!\n";
            return EXIT_FAILURE;
        }

        witnesses.push_back(cashu::NoteWitness{&pk, keyset_id, amounts[i], x, r_pq, c_pq_});
        publics.push_back(cashu::NotePublic{&pk, keyset_id, amounts[i], x});
    }

    for (size_t k : {size_t{1}, size_t{2}, size_t{4}}) {
        const auto t0 = Clock::now();
        const auto proof = cashu::prove(std::span(witnesses).first(k));
        const auto t1 = Clock::now();
        const bool ok = cashu::verify(std::span(publics).first(k), proof);
        const auto t2 = Clock::now();

        if (!ok) {
            std::cerr << "Verification failed for k=" << k << "\n";
            return EXIT_FAILURE;
        }

        // Negative check: wrong amount must fail.
        auto bad_pub = publics;
        bad_pub[0].amount ^= 1;
        if (cashu::verify(std::span(bad_pub).first(k), proof)) {
            std::cerr << "Accepted forged amount for k=" << k << "!\n";
            return EXIT_FAILURE;
        }

        // Negative check: tampered proof byte must fail.
        auto bad_proof = proof;
        bad_proof[bad_proof.size() / 2] ^= 0x01;
        if (cashu::verify(std::span(publics).first(k), bad_proof)) {
            std::cerr << "Accepted tampered proof for k=" << k << "!\n";
            return EXIT_FAILURE;
        }

        std::cout << "Cashu NUT-501 k=" << k << ": proof=" << proof.size() << " B"
                  << ", prove=" << ms(t0, t1) << " ms"
                  << ", verify=" << ms(t1, t2) << " ms"
                  << " (OK + negative checks passed)\n";
    }

    return EXIT_SUCCESS;
}
