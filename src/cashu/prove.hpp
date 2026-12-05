// QuickSilver constraints and FAEST-EM-128s v3 VOLE-in-the-Head relation for Cashu NUT-501.
//
// Proves for an ordered batch of K notes (1 <= K <= MAX_BATCH_NOTES):
//   Instance (per note j): pk_j, keyset_id_j, amount_j, x_j
//   Witness  (per note j): r_pq_j, B_pq_j, s_j, intermediate Keccak states for Com and Tag
//   Constraints (per note j):
//     1. B_pq_j = Keccak-p[800, 12](CASHU_COM_DST || r_pq_j || x_j || 0^28)[0:32]
//     2. t_j    = Keccak-p[800, 12](CASHU_TAG_DST || B_pq_j || keyset_id_j || u64_BE(amount_j)
//                                   || 0^20)[0:45]
//     3. P_{pk_j}(s_j) == t_j

#ifndef VOLE_MOLE_CASHU_PROVE_HPP
#define VOLE_MOLE_CASHU_PROVE_HPP

#include "vole_mole/cashu.hpp"
#include "vole_mole/keccak.hpp"
#include "vole_mole/uov.hpp"

#include "cashu/commit.hpp"
#include "dst.hpp"
#include "keccak/segmented.hpp"
#include "qs_bit.hpp"
#include "uov/circuit.hpp"
#include "uov/public_key.hpp"
#include "voleith.hpp"

#include "constants.hpp"   // from faest-arch-opt
#include "hash.hpp"        // from faest-arch-opt
#include "parameters.hpp"  // from faest-arch-opt
#include "polynomials.hpp" // from faest-arch-opt

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>
#include <vector>

namespace vole_mole::cashu::detail {

constexpr size_t CASHU_QS_DEGREE = std::max(keccak::detail::QS_DEGREE, size_t{2});
static_assert(CASHU_QS_DEGREE - 1 + 4 <= 32, "faest-arch-opt supports at most 32 masks");
static_assert(2 <= keccak::detail::OUTPUT_DEGREE);

// Per-note witness layout (583 bytes per note):
//     0 ..  32   r_pq (32 B secret blinding factor; uniform at offset 0 for note 0)
//    32 ..  64   B_pq (32 B intermediate commitment output)
//    64 .. 183   s    (119 B UOV Round 3 preimage)
//   183 .. 383   s5, s9 intermediate states of Com (200 B)
//   383 .. 583   s5, s9 intermediate states of Tag (200 B)
constexpr size_t NOTE_WIT_OFF_R = 0;
constexpr size_t NOTE_WIT_OFF_BPQ = NOTE_WIT_OFF_R + BLINDING_BYTES;
constexpr size_t NOTE_WIT_OFF_S = NOTE_WIT_OFF_BPQ + COMMITMENT_BYTES;
constexpr size_t NOTE_WIT_OFF_COM_STATES = NOTE_WIT_OFF_S + uov::N;
constexpr size_t NOTE_WIT_OFF_TAG_STATES =
    NOTE_WIT_OFF_COM_STATES + keccak::detail::COMMITTED_STATES_BYTES;
constexpr size_t NOTE_WITNESS_BYTES =
    NOTE_WIT_OFF_TAG_STATES + keccak::detail::COMMITTED_STATES_BYTES;
constexpr size_t NOTE_WITNESS_BITS = 8 * NOTE_WITNESS_BYTES;
static_assert(NOTE_WITNESS_BYTES == 583);

constexpr size_t NOTE_NUM_CONSTRAINTS =
    NOTE_WITNESS_BITS                             // witness bit constraints
    + 2 * keccak::detail::NUM_SEGMENT_CONSTRAINTS // Com and Tag Keccak segments
    + 8 * COMMITMENT_BYTES                        // Com output == B_pq
    + 1;                                          // combined UOV eval == Tag output

constexpr keccak::detail::InputMap make_com_map(size_t base) {
    keccak::detail::InputMap map{};
    map.fill(-1);
    for (size_t i = 0; i < BLINDING_BYTES; ++i) {
        map[COM_OFF_R + i] = static_cast<int>(base + NOTE_WIT_OFF_R + i);
    }
    return map;
}

constexpr keccak::detail::InputMap make_tag_map(size_t base) {
    keccak::detail::InputMap map{};
    map.fill(-1);
    for (size_t i = 0; i < COMMITMENT_BYTES; ++i) {
        map[TAG_OFF_BPQ + i] = static_cast<int>(base + NOTE_WIT_OFF_BPQ + i);
    }
    return map;
}

static_assert(keccak::detail::input_map_is_valid(make_com_map(0), NOTE_WIT_OFF_R,
                                                 NOTE_WIT_OFF_BPQ));
static_assert(keccak::detail::input_map_is_valid(make_tag_map(0), NOTE_WIT_OFF_BPQ,
                                                 NOTE_WIT_OFF_S));

// Distinct OWF IDs for K = 1..MAX_BATCH_NOTES (0x81..0x90), disjoint from upstream (0x49..0x72).
constexpr faest::owf cashu_owf(size_t k) {
    return static_cast<faest::owf>(((0x80u + k) << 8) |
                                   0b10'0000 /* owf_flag_witness_bits_check */);
}

static_assert(faest::is_owf_with_witness_bits_check(cashu_owf(1)));
static_assert(!faest::is_owf_with_aes_ecb(cashu_owf(1)));
static_assert(!faest::is_owf_with_aes_em(cashu_owf(1)));

} // namespace vole_mole::cashu::detail

// Specialize faest::OWF_CONSTANTS for each batch size K = 1..16.
// The witness begins with note 0's 32-byte uniform secret r_pq, which is never revealed,
// so REUSE_CRT_WITNESS = true is safe (same invariant as VOLE-IHAT and VOLE-ACT).
#define VOLE_MOLE_CASHU_OWF_CONSTANTS(K)                                                           \
    template <>                                                                                    \
    struct faest::OWF_CONSTANTS<faest::secpar::s128, vole_mole::cashu::detail::cashu_owf(K)> {     \
        constexpr static size_t WITNESS_BITS = vole_mole::cashu::detail::NOTE_WITNESS_BITS * (K);  \
        constexpr static size_t QS_DEGREE = vole_mole::cashu::detail::CASHU_QS_DEGREE;             \
        constexpr static bool REUSE_CRT_WITNESS = true;                                            \
        constexpr static bool valid = true;                                                        \
    };

VOLE_MOLE_CASHU_OWF_CONSTANTS(1)
VOLE_MOLE_CASHU_OWF_CONSTANTS(2)
VOLE_MOLE_CASHU_OWF_CONSTANTS(3)
VOLE_MOLE_CASHU_OWF_CONSTANTS(4)
VOLE_MOLE_CASHU_OWF_CONSTANTS(5)
VOLE_MOLE_CASHU_OWF_CONSTANTS(6)
VOLE_MOLE_CASHU_OWF_CONSTANTS(7)
VOLE_MOLE_CASHU_OWF_CONSTANTS(8)
VOLE_MOLE_CASHU_OWF_CONSTANTS(9)
VOLE_MOLE_CASHU_OWF_CONSTANTS(10)
VOLE_MOLE_CASHU_OWF_CONSTANTS(11)
VOLE_MOLE_CASHU_OWF_CONSTANTS(12)
VOLE_MOLE_CASHU_OWF_CONSTANTS(13)
VOLE_MOLE_CASHU_OWF_CONSTANTS(14)
VOLE_MOLE_CASHU_OWF_CONSTANTS(15)
VOLE_MOLE_CASHU_OWF_CONSTANTS(16)

#undef VOLE_MOLE_CASHU_OWF_CONSTANTS

namespace vole_mole::cashu::detail {

// Same as faest::v3::faest_em_128_s, except for the OWF.
template <size_t K>
using CashuParams =
    faest::parameter_set<faest::secpar::s128, /* TAU */ 11, cashu_owf(K), faest::prg::aes_ctr,
                         faest::prg::aes_ctr, faest::leaf_hash::aes_ctr, /* W_GRIND */ 7,
                         {faest::bavc::one_tree, /* T_OPEN */ 103},
                         /* CRT_VOLE_MASKS */ true, /* HASH_INPUTS_V3 */ true>;

namespace check {
using EM128S = faest::v3::faest_em_128_s;
using P1 = CashuParams<1>;
static_assert(std::is_same_v<P1::bavc_t, EM128S::bavc_t>);
static_assert(P1::tau_v == EM128S::tau_v);
static_assert(P1::delta_bits_v == EM128S::delta_bits_v);
static_assert(P1::vole_prg_v == EM128S::vole_prg_v);
static_assert(P1::leaf_hash_v == EM128S::leaf_hash_v);
static_assert(P1::use_crt_vole_masks == EM128S::use_crt_vole_masks);
static_assert(P1::use_v3_hash_inputs == EM128S::use_v3_hash_inputs);
static_assert(P1::use_grinding == EM128S::use_grinding);
static_assert(P1::CONSTS::REUSE_CRT_WITNESS);
static_assert(P1::CONSTS::CRT_LABEL_ROW_OFFSET == 0);
static_assert(NOTE_WIT_OFF_R == 0 && BLINDING_BYTES >= P1::secpar_bytes);
} // namespace check

template <size_t K> struct CashuRelation {
    using params = CashuParams<K>;

    struct instance {
        std::array<NotePublic, K> notes;
    };

    static constexpr size_t NUM_CONSTRAINTS = K * NOTE_NUM_CONSTRAINTS;
    static constexpr size_t WITNESS_PREFIX_BYTES = K * NOTE_WITNESS_BYTES;
    static constexpr std::span<const uint8_t> DST = CASHU_PROOF_DST;

    static void hash_instance(faest::hash_state& hasher, const instance& inst) {
        for (const NotePublic& n : inst.notes) {
            hasher.update(uov::detail::PublicKeyAccess::digest(*n.pk));
            hasher.update(n.keyset_id);
            hasher.update(encode_u64_be(n.amount));
            hasher.update(n.secret);
        }
    }

    template <typename QS>
    static void constraints(QS* qs, const instance& inst,
                            std::span<const uint8_t, params::CONSTS::QS::CHALLENGE_BYTES> chal2) {
        static_assert(QS::max_degree == CASHU_QS_DEGREE);
        using faest::poly1;
        using keccak::detail::OUTPUT_DEGREE;
        using keccak::detail::qs_lift;
        using qs_1 = keccak::detail::qs_val<QS, 1>;
        using qs_2 = keccak::detail::qs_val<QS, 2>;
        using qs_out = keccak::detail::qs_val<QS, OUTPUT_DEGREE>;
        using bit_1 = qs_bit<QS, 1>;

        constexpr size_t total_bits = K * NOTE_WITNESS_BITS;
        for (size_t i = 0; i < total_bits; ++i) {
            qs_add_bit_constraint(qs, qs->get_witness_bit(i));
        }

        // Single random linear combination table shared across all K notes.
        const uov::detail::Combination<QS> l(chal2, CASHU_COMBINE_DST);

        for (size_t j = 0; j < K; ++j) {
            const NotePublic& n = inst.notes[j];
            const size_t base = j * NOTE_WITNESS_BYTES;

            // 1. B_pq = Com(x, r_pq)
            const auto com_out = keccak::detail::qs_keccak(
                qs,
                keccak::detail::qs_input(qs, encode_com_state(n.secret, {}), make_com_map(base)),
                base + NOTE_WIT_OFF_COM_STATES, 8 * COMMITMENT_BYTES);
            for (size_t i = 0; i < 8 * COMMITMENT_BYTES; ++i) {
                const bit_1 b_i = qs->get_witness_bit(8 * (base + NOTE_WIT_OFF_BPQ) + i);
                qs->add_constraint(qs_to_gfsecpar(com_out[i] + qs_lift<OUTPUT_DEGREE>(b_i)));
            }

            // 2. t = Tag(B_pq, keyset_id, amount)
            const auto tag_out = keccak::detail::qs_keccak(
                qs,
                keccak::detail::qs_input(qs, encode_tag_state({}, n.keyset_id, n.amount),
                                         make_tag_map(base)),
                base + NOTE_WIT_OFF_TAG_STATES, 8 * uov::M);

            // 3. l(P(s)) == l(t)
            std::array<qs_1, uov::N> s;
            for (size_t i = 0; i < uov::N; ++i) {
                s[i] = qs->load_witness_8_bits_and_combine(8 * (base + NOTE_WIT_OFF_S + i));
            }
            const qs_2 lp = uov::detail::qs_eval_combined_public_map<QS>(*n.pk, s, l);
            qs_out ly(poly1(0), qs);
            for (size_t m = 0; m < uov::M; ++m) {
                ly += l.coeff(m) * keccak::detail::qs_byte(tag_out, m);
            }
            qs->add_constraint(ly + qs_lift<OUTPUT_DEGREE>(lp));
        }
    }
};

template <size_t K>
std::array<uint8_t, K * NOTE_WITNESS_BYTES>
encode_batch_witness(std::span<const NoteWitness> notes) {
    std::array<uint8_t, K * NOTE_WITNESS_BYTES> w{};
    for (size_t j = 0; j < K; ++j) {
        const NoteWitness& n = notes[j];
        const size_t base = j * NOTE_WITNESS_BYTES;
        const auto put = [&w, base](size_t off, const auto& bytes) {
            std::ranges::copy(bytes, w.begin() + static_cast<std::ptrdiff_t>(base + off));
        };

        const Kp800State com_in = encode_com_state(n.secret, n.r_pq);
        const Kp800State com_out = keccak_p800(com_in);
        Commitment b_pq;
        std::copy_n(com_out.begin(), b_pq.size(), b_pq.begin());

        put(NOTE_WIT_OFF_R, n.r_pq);
        put(NOTE_WIT_OFF_BPQ, b_pq);
        put(NOTE_WIT_OFF_S, n.blind_sig);

        using keccak::detail::COMMITTED_STATES_BYTES;
        using keccak::detail::encode_committed_states;
        encode_committed_states(std::span(w)
                                    .subspan(base + NOTE_WIT_OFF_COM_STATES)
                                    .template first<COMMITTED_STATES_BYTES>(),
                                com_in);
        encode_committed_states(std::span(w)
                                    .subspan(base + NOTE_WIT_OFF_TAG_STATES)
                                    .template first<COMMITTED_STATES_BYTES>(),
                                encode_tag_state(b_pq, n.keyset_id, n.amount));
    }
    return w;
}

template <size_t K>
std::vector<uint8_t> prove_batch(std::span<const NoteWitness> notes, const ProveSeed& rho) {
    static_assert(PROOF_BYTES<CashuRelation<K>> == 2696 + 6413 * K);
    typename CashuRelation<K>::instance inst{};
    for (size_t j = 0; j < K; ++j) {
        inst.notes[j] =
            NotePublic{notes[j].pk, notes[j].keyset_id, notes[j].amount, notes[j].secret};
    }
    const auto witness = encode_batch_witness<K>(notes);
    std::vector<uint8_t> proof(PROOF_BYTES<CashuRelation<K>>);
    voleith_prove<CashuRelation<K>>(std::span<uint8_t, PROOF_BYTES<CashuRelation<K>>>(proof),
                                    witness, inst, rho);
    return proof;
}

template <size_t K>
bool verify_batch(std::span<const NotePublic> notes, std::span<const uint8_t> proof) {
    static_assert(PROOF_BYTES<CashuRelation<K>> == 2696 + 6413 * K);
    if (proof.size() != PROOF_BYTES<CashuRelation<K>>) {
        return false;
    }
    typename CashuRelation<K>::instance inst{};
    for (size_t j = 0; j < K; ++j) {
        inst.notes[j] = notes[j];
    }
    return voleith_verify<CashuRelation<K>>(
        std::span<const uint8_t, PROOF_BYTES<CashuRelation<K>>>(proof), inst);
}

} // namespace vole_mole::cashu::detail

#endif
