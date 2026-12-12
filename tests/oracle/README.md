# SEAL 4.7.3 KAT oracle

This directory is test-only. It links Microsoft SEAL 4.7.3 and generates:

- `tests/kat/bfv_p1.json`: end-to-end BFV scenario and NTT vectors;
- `tests/kat/rnstool_p1.json`: deterministic `seal::util::RNSTool` vectors;
- `tests/kat/p2_bgv_basic.json`: BGV encryption, evaluation, batching, and rotations;
- `tests/kat/p2_bgv_modswitch.json`: BGV modulus switching, correction factors, and balanced addition;
- `tests/kat/p2_batch_bfv.json`: unsigned and signed `BatchEncoder` vectors;
- `tests/kat/p2_galois_bfv.json`: BFV Galois keys, `apply_galois`, and rotations;
- `tests/kat/p3_ckks_basic.json`: CKKS encryption, evaluation, rescaling, and modulus switching;
- `tests/kat/p3_ckks_encoder.json`: CKKS encoder internals, encode/decode vectors, and plaintext mod switch;
- `tests/kat/p3_ckks_rotation.json`: CKKS Galois keys, `rotate_vector`, `complex_conjugate`, and post-rescale rotations.

None of the executables is part of the `seal-zig` library.

## Fixed scenario

- BFV, `poly_modulus_degree = 2048`
- `CoeffModulus::Create(2048, {27, 27})` -> `[134111233, 134176769]`
- plain modulus `65537`
- security level `tc128`
- fixed Blake2xb seed:
  `{0x0123456789abcdef, 0xfedcba9876543210, 0x1111111111111111, 0x2222222222222222,
    0x3333333333333333, 0x4444444444444444, 0x5555555555555555, 0x6666666666666666}`
- unseeded `create_public_key` / `create_relin_keys`
- symmetric, unseeded `ciphertext`
- `sum`, `product`, and `product_relin` computed from two independent copies

The JSON stores integers as `0x...` strings and byte blobs as lower-case hex.
The Zig loader (`tests/kat/loader.zig`) is the consumer.

## RNSTool vectors

`rnstool_oracle.cpp` uses `poly_modulus_degree = 8`, `q = {17, 97}`, and
`t = 65537`. It exercises every P1 `RNSTool` entry point, including lazy
output and both plain and Montgomery-form inverse-NTT inputs:

```bash
./tests/oracle/build/rnstool_oracle.exe > tests/kat/rnstool_p1.json
```

The vectors pin the base construction (`m_sk`, `gamma`, B/Bsk), fast base
extension, Shenoy-Kumaresan correction, fast floor, modulus switching,
decryption rounding, and the scaled inverse NTT path.

## P2 vectors

`p2_oracle.cpp` writes all four P2 files into the directory given as its
argument. Every scenario uses the same fixed Blake2xb seed as the P1 oracle
and tc128 security. The oracle self-checks every decryption and every
serialization round-trip, and throws instead of writing an inconsistent KAT.

- `p2_bgv_basic`: BGV, `N = 4096`, `CoeffModulus::Create(4096, {50, 50})`,
  `t = 65537`. SEAL 4.7.3's `PlainModulus::Batching(4096, 17)` returns
  114689, so the plan's fixed `t = 65537` is set explicitly; it is
  batching-compatible because `65537 = 1 mod 8192`.
- `p2_bgv_modswitch`: BGV, `N = 4096`, `t = 65537`. The plan fixed
  `{36, 36, 36}`, but at that split the mod-switched product has invariant
  noise budget 0 and does not decrypt correctly. The coefficient modulus is
  therefore `{60, 30, 19}` bits (tc128, SEAL reports 108 total bits) with the
  middle prime `q1 = 536977409` chosen so that `q1^-1 mod t = 65535 = -2`.
  The mod-switched ciphertext has budget 36, and `product` and `sum_balanced`
  decrypt exactly. The JSON records the actual coefficient modulus values.
- `p2_batch_bfv`: BFV, `N = 2048`, `{27, 27}`, `t = 65537`; unsigned and
  signed `BatchEncoder` round-trips, including `+/-32768`.
- `p2_galois_bfv`: BFV, `N = 2048`, `{27, 27}`, `t = 65537`; Galois keys for
  steps `{1, 0}`, `rotate_rows(1)`, and `rotate_columns`.

Signed values are stored as 64-bit two's-complement `0x` strings. All other
integers are `0x` strings and all byte blobs are lower-case hex.

## P3 vectors

`p3_oracle.cpp` writes all three P3 (CKKS) files into the directory given as
its argument, using the same fixed Blake2xb seed and tc128 security as the
other oracles. Every scenario self-checks decodings, slot round-trips, and
serialization round-trips before writing.

- `p3_ckks_basic`: CKKS, `N = 8192`, `CoeffModulus::Create(8192, {60, 40, 40, 60})`
  (200 bits, tc128), `scale = 2^40`. Secret-key encryption of a vector encode,
  `add`, `multiply` (size 3, `scale^2`), `square`, `relinearize`,
  `rescale_to_next` (level 2, `scale/q2`), and `mod_switch_to_next` (drop).
  `encode(int64)` and `encode(double)` scalar plaintexts are pinned byte for
  byte; vector decodings are stored as exact f64 bit patterns and compared
  within documented tolerances by the Zig tests.
- `p3_ckks_encoder`: CKKS, `N = 4096`, `{40, 30, 30}` (100 bits at the key
  level; the first ciphertext level drops the last 30-bit special prime and
  has 70 bits), `scale = 2^30`. Records the encoder internals (`root_powers`,
  `inv_root_powers`, `matrix_reps_index_map`; index 0 written as `(0, 0)`),
  complex/padded/negative/large-scalar/int64 encodes, and a small-scale
  (`2^20`) plaintext `mod_switch_to_next` (coefficients must stay below the
  remaining prime for the slots to survive).
- `p3_ckks_rotation`: CKKS, same parameters as basic. Galois keys for steps
  `{1, -1, 0}` (step 0 is the conjugation element `2N-1`). First-level
  `rotate_vector(±1)` and `complex_conjugate`, then `multiply` + `relinearize`
  + `rescale_to_next` and rotation/conjugation at level 2 (key switching at a
  non-first level). Rescaling a *fresh* ciphertext is legal but numerically
  useless (scale/q_last ~ 1 while the invariant noise stays large), so the
  scenario enters level 2 the way example 5 does.

f64 values (scales, slot values, root tables) are stored as the `0x` bit
patterns of their IEEE-754 doubles, two fields per complex slot (`_re`, `_im`)
or as flat `(re, im)` pairs for the root tables. The oracle recomputes the
encoder internals exactly as `CKKSEncoder`'s constructor does, via the public
`seal::util::ComplexRoots` and `seal::util::reverse_bits`.

## Build (Windows, MinGW)

The SEAL source path should be ASCII-only on Windows; MinGW make does not
handle the non-ASCII workspace paths used by the rest of this project.

```bash
cmake -S tests/oracle -B tests/oracle/build -G "MinGW Makefiles" \
  -DSEAL_ROOT=C:/Users/Jerry/seal-ref-4.7.3 \
  -DCMAKE_BUILD_TYPE=Release
cmake --build tests/oracle/build
./tests/oracle/build/seal_oracle.exe bfv-scenario tests/kat/bfv_p1.json
./tests/oracle/build/rnstool_oracle.exe > tests/kat/rnstool_p1.json
./tests/oracle/build/p2_oracle.exe tests/kat
./tests/oracle/build/p3_oracle.exe tests/kat
```

The P2 oracle can also be built directly against an existing static SEAL
build, without rebuilding SEAL through CMake:

```bash
g++ -std=c++17 -O2 -static \
  -I/c/Users/Jerry/seal-ref-4.7.3/native/src \
  -I/c/Users/Jerry/seal-build/native/src \
  tests/oracle/p2_oracle.cpp \
  -L/c/Users/Jerry/seal-build/lib -lseal -lbcrypt \
  -o tests/oracle/p2_oracle.exe
./tests/oracle/p2_oracle.exe tests/kat
```

If linking manually with the MinGW toolchain, add `-lbcrypt` after
`libseal.a`; SEAL's `BCryptGenRandom` dependency is not implicit.

## Updating

Regenerate only when the oracle scenario changes. Commit the resulting JSON
together with the generator change. Do not regenerate in CI.
