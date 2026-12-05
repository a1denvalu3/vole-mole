// Deterministic Cashu NUT-501 test vector generator (Keyset V4: UOV R3 ov-Ip-pkc,
// Keccak-p[800, 12], and FAEST-EM-128s v3 VOLE-in-the-Head, single and 2-note roundtrip).

#include <vole_mole/cashu.hpp>
#include <vole_mole/cashu_c.h>
#include <vole_mole/uov.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace {

std::string to_hex(std::span<const uint8_t> bytes) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(HEX[b >> 4]);
        out.push_back(HEX[b & 0x0F]);
    }
    return out;
}

std::vector<uint8_t> from_hex(const std::string& s) {
    if (s.size() % 2 != 0) {
        std::cerr << "Odd hex length: " << s.size() << "\n";
        std::abort();
    }
    std::vector<uint8_t> out(s.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        auto val = [](char c) -> uint8_t {
            if (c >= '0' && c <= '9') {
                return static_cast<uint8_t>(c - '0');
            }
            if (c >= 'a' && c <= 'f') {
                return static_cast<uint8_t>(c - 'a' + 10);
            }
            if (c >= 'A' && c <= 'F') {
                return static_cast<uint8_t>(c - 'A' + 10);
            }
            std::abort();
        };
        out[i] = static_cast<uint8_t>((val(s[2 * i]) << 4) | val(s[2 * i + 1]));
    }
    return out;
}

template <size_t N> std::array<uint8_t, N> arr_from_hex(const std::string& s) {
    const auto v = from_hex(s);
    if (v.size() != N) {
        std::cerr << "Hex length mismatch: expected " << N << " bytes, got " << v.size() << "\n";
        std::abort();
    }
    std::array<uint8_t, N> out;
    std::memcpy(out.data(), v.data(), N);
    return out;
}

} // namespace

int main(int argc, char** argv) {
    using namespace vole_mole;

    // Deterministic 32-byte UOV ov-Ip-pkc secret key seed.
    uov::SecretKeyBytes sk_seed{};
    const char* seed_label = "Cashu_NUT501_UOV_R3_TestSeed_v1!";
    std::memcpy(sk_seed.data(), seed_label, sk_seed.size());

    const uov::SecretKey sk(sk_seed);
    const auto& pk_bytes = sk.public_key_bytes();
    const uov::PublicKey pk(pk_bytes);

    if (argc == 2 && std::string(argv[1]) == "--dump-pk") {
        std::cout << to_hex(sk_seed) << "\n";
        std::cout << to_hex(pk_bytes) << "\n";
        return EXIT_SUCCESS;
    }

    // Mode: --roundtrip <keyset_id_hex> <x0_hex> <r0_hex> <x1_hex> <r1_hex>
    if (argc == 7 && std::string(argv[1]) == "--roundtrip") {
        const auto kid = arr_from_hex<cashu::KEYSET_ID_BYTES>(argv[2]);
        const auto x0 = arr_from_hex<cashu::SECRET_BYTES>(argv[3]);
        const auto r0 = arr_from_hex<cashu::BLINDING_BYTES>(argv[4]);
        const auto x1 = arr_from_hex<cashu::SECRET_BYTES>(argv[5]);
        const auto r1 = arr_from_hex<cashu::BLINDING_BYTES>(argv[6]);

        const auto b0 = cashu::blind(x0, r0);
        const auto b1 = cashu::blind(x1, r1);

        const auto t0_amt8 = cashu::signing_target(kid, 8, b0);
        const auto t0_amt1 = cashu::signing_target(kid, 1, b0);
        const auto t1_amt4 = cashu::signing_target(kid, 4, b1);

        const auto s0 = cashu::sign(sk, kid, 8, b0);
        const auto s1 = cashu::sign(sk, kid, 4, b1);

        // Client-side UOV verification checks
        if (!cashu::verify_issuance(pk, kid, 8, b0, s0) ||
            cashu::verify_issuance(pk, kid, 1, b0, s0) ||
            !cashu::verify_issuance(pk, kid, 4, b1, s1) ||
            cashu::verify_issuance(pk, kid, 8, b1, s1)) {
            std::cerr << "Client UOV issuance check failed!\n";
            return EXIT_FAILURE;
        }

        // Fixed 16-byte prover seed for reproducible VOLE-in-the-Head proofs
        cashu::ProveSeed prove_seed{};
        for (size_t i = 0; i < prove_seed.size(); ++i) {
            prove_seed[i] = static_cast<uint8_t>(i);
        }

        const std::array<cashu::NoteWitness, 2> wits = {
            cashu::NoteWitness{&pk, kid, 8, x0, r0, s0},
            cashu::NoteWitness{&pk, kid, 4, x1, r1, s1},
        };
        const std::array<cashu::NotePublic, 2> pubs = {
            cashu::NotePublic{&pk, kid, 8, x0},
            cashu::NotePublic{&pk, kid, 4, x1},
        };

        const auto proof_1 = cashu::prove_with_seed(std::span(wits).first(1), prove_seed);
        const auto proof_2 = cashu::prove_with_seed(std::span(wits), prove_seed);

        // Full positive & negative verification via both C++ API and C ABI
        if (!cashu::verify(std::span(pubs).first(1), proof_1) ||
            !cashu::verify(std::span(pubs), proof_2)) {
            std::cerr << "VOLE-in-the-Head positive verification failed!\n";
            return EXIT_FAILURE;
        }
        auto bad_pub1 = pubs[0];
        bad_pub1.amount = 1;
        if (cashu::verify(std::span(&bad_pub1, 1), proof_1)) {
            std::cerr << "Accepted wrong amount!\n";
            return EXIT_FAILURE;
        }
        std::array<cashu::NotePublic, 2> swapped = {pubs[1], pubs[0]};
        if (cashu::verify(swapped, proof_2)) {
            std::cerr << "Accepted swapped note order!\n";
            return EXIT_FAILURE;
        }

        // Verify via C ABI as well
        cashu_pq_note_public_t c_pubs[2]{};
        for (size_t i = 0; i < 2; ++i) {
            c_pubs[i].pk = pk_bytes.data();
            std::memcpy(c_pubs[i].keyset_id, pubs[i].keyset_id.data(), CASHU_PQ_KEYSET_ID_BYTES);
            c_pubs[i].amount = pubs[i].amount;
            std::memcpy(c_pubs[i].secret, pubs[i].secret.data(), CASHU_PQ_SECRET_BYTES);
        }
        if (cashu_pq_verify(&c_pubs[0], 1, proof_1.data(), proof_1.size()) != 1 ||
            cashu_pq_verify(c_pubs, 2, proof_2.data(), proof_2.size()) != 1) {
            std::cerr << "C ABI verify failed!\n";
            return EXIT_FAILURE;
        }

        std::cout << "sk_seed=" << to_hex(sk_seed) << "\n";
        std::cout << "prove_seed=" << to_hex(prove_seed) << "\n";
        std::cout << "b_pq_0=" << to_hex(b0) << "\n";
        std::cout << "b_pq_1=" << to_hex(b1) << "\n";
        std::cout << "t0_amt8=" << to_hex(t0_amt8) << "\n";
        std::cout << "t0_amt1=" << to_hex(t0_amt1) << "\n";
        std::cout << "t1_amt4=" << to_hex(t1_amt4) << "\n";
        std::cout << "c_pq_blind_0=" << to_hex(s0) << "\n";
        std::cout << "c_pq_blind_1=" << to_hex(s1) << "\n";
        std::cout << "proof_1_len=" << proof_1.size() << "\n";
        std::cout << "proof_1=" << to_hex(proof_1) << "\n";
        std::cout << "proof_2_len=" << proof_2.size() << "\n";
        std::cout << "proof_2=" << to_hex(proof_2) << "\n";
        return EXIT_SUCCESS;
    }

    // Mode: --single <keyset_id_hex> <amount> <x_hex> <r_pq_hex>
    if (argc == 6 && std::string(argv[1]) == "--single") {
        const auto kid = arr_from_hex<cashu::KEYSET_ID_BYTES>(argv[2]);
        const uint64_t amount = std::stoull(argv[3]);
        const auto x = arr_from_hex<cashu::SECRET_BYTES>(argv[4]);
        const auto r = arr_from_hex<cashu::BLINDING_BYTES>(argv[5]);

        const auto b = cashu::blind(x, r);
        const auto t = cashu::signing_target(kid, amount, b);
        const auto s = cashu::sign(sk, kid, amount, b);
        if (!cashu::verify_issuance(pk, kid, amount, b, s)) {
            std::cerr << "Single issuance verify failed!\n";
            return EXIT_FAILURE;
        }
        cashu::ProveSeed prove_seed{};
        for (size_t i = 0; i < prove_seed.size(); ++i) {
            prove_seed[i] = static_cast<uint8_t>(i);
        }
        const cashu::NoteWitness wit{&pk, kid, amount, x, r, s};
        const cashu::NotePublic pub{&pk, kid, amount, x};
        const auto proof = cashu::prove_with_seed(std::span(&wit, 1), prove_seed);
        if (!cashu::verify(std::span(&pub, 1), proof)) {
            std::cerr << "Single VOLE-in-the-Head verify failed!\n";
            return EXIT_FAILURE;
        }
        std::cout << "b_pq=" << to_hex(b) << "\n";
        std::cout << "t=" << to_hex(t) << "\n";
        std::cout << "c_pq_blind=" << to_hex(s) << "\n";
        std::cout << "proof_len=" << proof.size() << "\n";
        std::cout << "proof=" << to_hex(proof) << "\n";
        return EXIT_SUCCESS;
    }

    std::cerr << "Usage: example_cashu_vectors --dump-pk | --roundtrip <kid> <x0> <r0> <x1> <r1> | "
                 "--single <kid> <amount> <x> <r>\n";
    return EXIT_FAILURE;
}
