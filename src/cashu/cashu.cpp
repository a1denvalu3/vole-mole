#include "vole_mole/cashu.hpp"

#include "vole_mole/keccak.hpp"
#include "vole_mole/random.hpp"
#include "vole_mole/uov.hpp"

#include "cashu/commit.hpp"
#include "cashu/prove.hpp"
#include "voleith.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace vole_mole::cashu {

namespace {

template <size_t... Is> size_t proof_bytes_dispatch(size_t num_notes, std::index_sequence<Is...>) {
    size_t result = 0;
    ((num_notes == Is + 1
          ? (result = vole_mole::detail::PROOF_BYTES<detail::CashuRelation<Is + 1>>, true)
          : false) ||
     ...);
    return result;
}

template <size_t... Is>
std::vector<uint8_t> prove_dispatch(std::span<const NoteWitness> notes, const ProveSeed& rho,
                                    std::index_sequence<Is...>) {
    std::vector<uint8_t> out;
    const bool matched =
        ((notes.size() == Is + 1 ? (out = detail::prove_batch<Is + 1>(notes, rho), true) : false) ||
         ...);
    if (!matched) {
        throw std::invalid_argument("cashu::prove: num_notes must be in 1..MAX_BATCH_NOTES");
    }
    return out;
}

template <size_t... Is>
bool verify_dispatch(std::span<const NotePublic> notes, std::span<const uint8_t> proof,
                     std::index_sequence<Is...>) {
    bool ok = false;
    ((notes.size() == Is + 1 ? (ok = detail::verify_batch<Is + 1>(notes, proof), true) : false) ||
     ...);
    return ok;
}

} // namespace

Commitment blind(const Secret& x, const BlindingFactor& r_pq) {
    const Kp800State out = keccak_p800(detail::encode_com_state(x, r_pq));
    Commitment b_pq;
    std::copy_n(out.begin(), b_pq.size(), b_pq.begin());
    return b_pq;
}

uov::Target signing_target(const KeysetId& keyset_id, uint64_t amount, const Commitment& b_pq) {
    const Kp800State out = keccak_p800(detail::encode_tag_state(b_pq, keyset_id, amount));
    uov::Target t;
    std::copy_n(out.begin(), t.size(), t.begin());
    return t;
}

BlindSignature sign(const uov::SecretKey& sk, const KeysetId& keyset_id, uint64_t amount,
                    const Commitment& b_pq) {
    return sk.derive_preimage(signing_target(keyset_id, amount, b_pq));
}

bool verify_issuance(const uov::PublicKey& pk, const KeysetId& keyset_id, uint64_t amount,
                     const Commitment& b_pq, const BlindSignature& blind_sig) {
    return pk.eval(blind_sig) == signing_target(keyset_id, amount, b_pq);
}

size_t proof_bytes(size_t num_notes) {
    return proof_bytes_dispatch(num_notes, std::make_index_sequence<MAX_BATCH_NOTES>{});
}

std::vector<uint8_t> prove_with_seed(std::span<const NoteWitness> notes, const ProveSeed& rho) {
    if (notes.empty() || notes.size() > MAX_BATCH_NOTES) {
        throw std::invalid_argument("cashu::prove: num_notes must be in 1..MAX_BATCH_NOTES");
    }
    for (const NoteWitness& n : notes) {
        if (n.pk == nullptr) {
            throw std::invalid_argument("cashu::prove: null public key");
        }
        const Commitment b_pq = blind(n.secret, n.r_pq);
        if (!verify_issuance(*n.pk, n.keyset_id, n.amount, b_pq, n.blind_sig)) {
            throw std::invalid_argument("cashu::prove: invalid blind signature witness");
        }
    }
    return prove_dispatch(notes, rho, std::make_index_sequence<MAX_BATCH_NOTES>{});
}

std::vector<uint8_t> prove(std::span<const NoteWitness> notes) {
    return prove_with_seed(notes, vole_mole::random_bytes<PROVE_SEED_BYTES>());
}

bool verify(std::span<const NotePublic> notes, std::span<const uint8_t> proof) {
    if (notes.empty() || notes.size() > MAX_BATCH_NOTES) {
        return false;
    }
    for (const NotePublic& n : notes) {
        if (n.pk == nullptr) {
            return false;
        }
    }
    return verify_dispatch(notes, proof, std::make_index_sequence<MAX_BATCH_NOTES>{});
}

} // namespace vole_mole::cashu
