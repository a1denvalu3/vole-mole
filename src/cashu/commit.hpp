// Cashu NUT-501 Keccak-p[800, 12] commitment and signing-target layouts.

#ifndef VOLE_MOLE_CASHU_COMMIT_HPP
#define VOLE_MOLE_CASHU_COMMIT_HPP

#include "vole_mole/cashu.hpp"
#include "vole_mole/keccak.hpp"
#include "vole_mole/uov.hpp"

#include "dst.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

namespace vole_mole::cashu::detail {

using namespace vole_mole::detail;

constexpr size_t AMOUNT_BYTES = 8;
using AmountBytes = std::array<uint8_t, AMOUNT_BYTES>;

constexpr AmountBytes encode_u64_be(uint64_t v) {
    AmountBytes out{};
    for (size_t i = 0; i < AMOUNT_BYTES; ++i) {
        out[i] = static_cast<uint8_t>(v >> (8 * (AMOUNT_BYTES - 1 - i)));
    }
    return out;
}

// Commitment state layout (100 bytes total):
//   "cash" || 0x00 || "c0" (7 B) || r_pq (32 B) || x (33 B) || 0^28 (28 B)
constexpr size_t COM_OFF_R = DST_BYTES;
constexpr size_t COM_OFF_X = COM_OFF_R + BLINDING_BYTES;
static_assert(COM_OFF_X + SECRET_BYTES + 28 == KP800_STATE_BYTES);

inline Kp800State encode_com_state(const Secret& x, const BlindingFactor& r_pq) {
    Kp800State state{};
    std::ranges::copy(CASHU_COM_DST, state.begin());
    std::ranges::copy(r_pq, state.begin() + COM_OFF_R);
    std::ranges::copy(x, state.begin() + COM_OFF_X);
    return state;
}

// Signing-target state layout (100 bytes total):
//   "cash" || 0x00 || "t0" (7 B) || B_pq (32 B) || keyset_id (33 B) || u64_BE(amount) (8 B)
//   || 0^20 (20 B)
constexpr size_t TAG_OFF_BPQ = DST_BYTES;
constexpr size_t TAG_OFF_ID = TAG_OFF_BPQ + COMMITMENT_BYTES;
constexpr size_t TAG_OFF_AMOUNT = TAG_OFF_ID + KEYSET_ID_BYTES;
static_assert(TAG_OFF_AMOUNT + AMOUNT_BYTES + 20 == KP800_STATE_BYTES);
static_assert(uov::M <= KP800_STATE_BYTES);

inline Kp800State encode_tag_state(const Commitment& b_pq, const KeysetId& keyset_id,
                                   uint64_t amount) {
    Kp800State state{};
    std::ranges::copy(CASHU_TAG_DST, state.begin());
    std::ranges::copy(b_pq, state.begin() + TAG_OFF_BPQ);
    std::ranges::copy(keyset_id, state.begin() + TAG_OFF_ID);
    std::ranges::copy(encode_u64_be(amount), state.begin() + TAG_OFF_AMOUNT);
    return state;
}

} // namespace vole_mole::cashu::detail

#endif
