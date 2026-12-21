# vole-mole

Various post-quantum anonymous credentials based on the [UOV][uov] signature
scheme and the VOLE-in-the-Head (VOLEitH) proof system from [FAEST][faest]:

1. [PomFRIT][pomfrit], a blind signature. Allows a client to obtain and later
   present a signature without revealing the message to the issuer.

2. [VOLE-IHAT][ihat], an issuer-hiding anonymous token (IHAT). Similar to a
   blind signature, except presentation (aka redemption) also hides the issuer
   among an anonymity set.

3. [VOLE-ACT][act], an anonymous credit token (ACT). The token carries state
   across presentations (aka spends) that the issuer updates without learning
   its value.

4. **Cashu NUT-501 (`vole_mole::cashu` and `cashu_c.h`)**, a Cashu-specific
   extension of PoMFRIT over NIST Round 3 UOV (`ov-Ip-pkc`), `Keccak-p[800, 12]`,
   and `FAEST-EM-128s` v3 VOLE-in-the-Head supporting single-keyset amount
   binding, NUT-08 blank outputs, and aggregated `k`-note proofs (`1 <= k <= 16`).

> [!WARNING]
> Experimental and not audited. Do not use in production. APIs and wire formats
> will change as the specifications evolve.

## Why a custom fork for Cashu?

This fork of [Cloudflare Research's `vole-mole`](https://github.com/cloudflareresearch/vole-mole) implements the post-quantum half of [Cashu NUT-501 (Keyset V4)](https://github.com/cashubtc/nuts/pull/501) on top of NIST PQC Round 3 UOV (`ov-Ip-pkc`: `N = 119`, `M = 45`, `46,591`-byte compressed public key) and `FAEST-EM-128s` v3.

Upstream `vole-mole` provides all underlying cryptographic primitives (`pqov`, `Keccak-p[800, 12]`, and `faest-arch-opt` QuickSilver/VOLEitH), but its built-in `pomfrit`, `ihat`, and `act` protocols cannot be used directly for Cashu for four reasons:

1. **Single-keyset public `(keyset_id, amount)` binding:** Upstream `pomfrit` signs an opaque client commitment without mint-chosen public metadata. Generating one `46.6 KB` UOV keypair per Cashu denomination (`1, 2, 4, ..., 2^63`) would inflate every keyset to ~3 MB. This fork adds a second in-circuit `Keccak-p[800, 12]` tag (`Tag(B_pq, keyset_id, amount)`) so a single keyset-level UOV keypair signs all denominations while enforcing exact keyset and amount binding inside the zero-knowledge relation.
2. **Amount-independent commitments for NUT-08 and NUT-13:** Cashu wallets must commit to outputs before knowing change amounts (NUT-08 blank outputs) and re-derive blinding factors deterministically from a seed for wallet recovery (NUT-13 type `0x04`). Upstream `pomfrit` generates ephemeral randomness inside `issue_request` and folds `pk` into the blinding step. This fork exposes a deterministic `cashu::blind(x, r_pq)` independent of `amount` and `pk`, separated from `cashu::sign(sk, keyset_id, amount, B_pq)`.
3. **Multi-note proof aggregation (`1 <= k <= 16`):** Cashu tokens and swaps routinely spend multiple notes at once, whereas upstream `vole-mole` proves only one credential per FAEST proof. This fork implements `CashuRelation<K>` (`K = 1..16`), sharing one FAEST-EM-128s v3 VOLE tree and one UOV linear-combination challenge across the whole batch (`2,696 + 6,413 * k` bytes: `9,109 B` for 1 note, `15,522 B` for 2 notes, `28,348 B` for 4 notes).
4. **Deferred proving, deterministic vectors, and a C ABI:** Upstream `pomfrit::finalize_issue` consumes an in-memory `PendingIssue` state and builds the ZK proof immediately on issuance. Cashu wallets verify the mint's raw `119`-byte UOV preimage on receipt (`cashu::verify_issuance`), persist compact `~275`-byte notes locally, and defer `cashu::prove` until send or spend time. The fork also adds `cashu::prove_with_seed` for reproducible NUT-501 test vectors (`examples/cashu_vectors.cpp`) and a plain C ABI (`include/vole_mole/cashu_c.h`) for Rust, Python, Go, TypeScript, and WASM Cashu implementations.

All upstream `vole-mole` primitives, NIST Round 3 UOV (`ov-Ip-pkc`) parameters, domain-separation checks, and existing tests remain intact.

## Build

You need [Meson][meson] 1.4 or later, Ninja, Python 3, and Clang 21 or later or
GCC 16 or later.

```sh
meson setup build
meson compile -C build
meson test -C build --print-errorlogs
```

On MacOS you might need to upgrade LLVM:

```sh
brew install meson ninja llvm@22
export CC=$(brew --prefix llvm@22)/bin/clang
export CXX=$(brew --prefix llvm@22)/bin/clang++
```

## Examples

The "Hello, World!" of this library is a blind signature:

```cpp
#include <vole_mole/pomfrit.hpp>
#include <vole_mole/uov.hpp>

using namespace vole_mole;

const uov::SecretKey sk(uov::generate_secret_key_bytes());
const uov::PublicKey pk(sk.public_key_bytes());

// Client: Generate issue request.
auto [pending, request] = pomfrit::issue_request(pk, msg);

// Issuer: Generate issue response.
const auto response = pomfrit::issue_response(sk, request);

// Client: Finalize the blind signature.
const auto sig = std::move(pending).finalize_issue(pk, response);
if (!sig) {
    return EXIT_FAILURE;
}

// Verifier: Verify the blind signature.
const bool ok = pomfrit::verify(pk, msg, *sig);
```

The `examples/` folder includes additional examples:

| Example                                         | Shows                                                 |
|:------------------------------------------------|:------------------------------------------------------|
| [`pomfrit.cpp`](examples/pomfrit.cpp)           | PomFRIT signature issuance and verification           |
| [`ihat.cpp`](examples/ihat.cpp)                 | VOLE-IHAT issuance and redemption                     |
| [`unbound_ihat.cpp`](examples/unbound_ihat.cpp) | VOLE-IHAT with late binding of the redemption context |
| [`act.cpp`](examples/act.cpp)                   | VOLE-ACT issuance and spend                           |
| [`cashu.cpp`](examples/cashu.cpp)               | Cashu NUT-501 single & aggregated blind signatures     |

## Benchmarks

```sh
meson setup build-release --buildtype=release
meson test -C build-release --benchmark  -v
```

Client messages carrying proofs are 5–17 KB. On an Apple M4 Pro, every step
takes under 2 ms, except VOLE-IHAT redemption, which grows with the number of
Anchors (about 7 ms for 64). See [docs/perf.md](docs/perf.md) for full numbers,
the smaller-proof parameter trade-off (4-12KB), and how to run the benchmarks.

## Use in a Meson project

Create `subprojects/vole-mole.wrap` in your project:

```ini
[wrap-git]
url = https://github.com/a1denvalu3/vole-mole.git
revision = <commit>
depth = 1
```

Set `revision` to a commit hash. The API is unstable, so don't track a branch.
Meson clones the repository and its dependencies during `meson setup`. Then
add to your `meson.build`:

```meson
vole_mole_dep = subproject('vole-mole',
  default_options : ['tests=false', 'benchmarks=false', 'examples=false'],
).get_variable('vole_mole_dep')
```

## Rust bindings for Cashu

The `vole-mole-cashu` crate at the repository root exposes the PQ operations in
`cashu_c.h`. Add it from the CDK crate that will call it, for example from
`crates/cashu`:

```sh
cargo add --optional --path /path/to/vole-mole
```

For a shared build, use `cargo add --optional --git https://github.com/a1denvalu3/vole-mole --rev <commit-with-bindings> vole-mole-cashu`.
Enable the optional dependency on native targets when implementing NUT-501.
CDK supplies decoded wire fields, checks the keyset and denomination, and verifies
the classical BLS signature as part of hybrid verification.

Cache a `SecretKey` per mint keyset and a `PublicKey` per authenticated `pq_key`.
The wallet calls `blind` before issuance, checks the mint's response with
`PublicKey::verify_issuance`, and retains the witness until it calls `prove`.
A receiver calls `verify` with the signed amounts, keyset IDs and secrets in
batch order. Both verification methods return `Ok(false)` for rejected signatures
or proofs and `Err` for API failures. The tests reproduce the proposal's
[issuance and proof vectors](https://github.com/a1denvalu3/nuts/blob/d02e99ae8e739153f76c4dd0ddeae85f48803cc2/tests/501-tests.md).

Build with Rust 1.85 or later, the native toolchain listed above, Git, and a
`libclang` shared library for header generation. Set `LIBCLANG_PATH` if that
library is outside the system search path. Cargo runs Meson and links a static
archive. The first build fetches the pinned native subprojects. Downloaded
sources and build products live in Cargo's target directory.

The build supports native and cross-compiled x86-64 and AArch64 targets on
Linux, macOS, Android (`aarch64-linux-android`, API 21+), and iOS
(`aarch64-apple-ios`, `aarch64-apple-ios-sim`). The x86-64 backend requires
AVX2, AES-NI, PCLMULQDQ, and BMI1 (native builds use `-march=native`). AArch64
requires ARMv8-A with cryptographic extensions (`-march=armv8-a+crypto`: AES and
64-bit PMULL). 32-bit ARM (`armeabi-v7a`) and WASM are not supported.

For Android cross-compilation via Cargo, set `ANDROID_NDK_HOME` (or use
`cargo-ndk`, which sets `CC_aarch64_linux_android` automatically) and optionally
`ANDROID_API_LEVEL` (default `21`) or `ANDROID_CXX_STDLIB` (`c++_static` by
default, or `c++_shared`):

```sh
ANDROID_NDK_HOME=/path/to/android-ndk cargo build --target aarch64-linux-android
```

For iOS cross-compilation on macOS, `rust/build.rs` discovers the Xcode SDK via
`xcrun` (override with `IPHONEOS_DEPLOYMENT_TARGET`, `SDKROOT`, or
`CC_aarch64_apple_ios` / `CXX_aarch64_apple_ios`):

```sh
cargo build --target aarch64-apple-ios
```

You can also pass a custom Meson cross-file via `MESON_CROSS_FILE` or
`MESON_CROSS_FILE_<target>`.

Run `cargo test --locked` in this repository to execute the binding tests.

## Security considerations

This code has not been audited.

The library does not prevent double spending. VOLE-IHAT `finalize_redeem` and
VOLE-ACT `spend_response` return a nullifier; before accepting the presentation,
the caller needs to ensure that it has not recorded the same nullifier in a
previous presentation. Likewise, typical applications of PomFRIT will include a
nullifier in the message that the verifier is meant to use for double spend
prevention.

## License

BSD 3-Clause, see [LICENSE](LICENSE). Meson downloads
[faest-arch-opt][arch-opt] (MIT) and [pqov][pqov] (CC0 or Apache-2.0) as
subprojects. `src/voleith.hpp` is adapted from faest-arch-opt and keeps its MIT
notice.

## Acknowledgements

This library is based on a prototype by Tianyu Zhang, written during
his Summer 2026 internship at Cloudflare Research. Tianyu also contributed to
the circuit and protocol designs.

[mole]: https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts
[pomfrit]: https://eprint.iacr.org/2026/109
[fischlin]: https://www.cryptoplexity.informatik.tu-darmstadt.de/media/crypt/publications_1/fischlinblind-sigs2006.pdf
[ihat]: https://moderation-of-unlinkable-endorsements.github.io/internet-drafts/draft-authors-mole-vole-ihat.html
[act]: https://moderation-of-unlinkable-endorsements.github.io/internet-drafts/draft-authors-mole-vole-act.html
[faest]: https://faest.info
[arch-opt]: https://github.com/faest-sign/faest-arch-opt
[pqov]: https://github.com/pqov/pqov
[meson]: https://mesonbuild.com
[uov]: https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf
