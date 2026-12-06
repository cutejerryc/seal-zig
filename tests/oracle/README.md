# SEAL 4.7.3 KAT oracle

This directory is test-only. It links Microsoft SEAL 4.7.3 and generates:

- `tests/kat/bfv_p1.json`: end-to-end BFV scenario and NTT vectors;
- `tests/kat/rnstool_p1.json`: deterministic `seal::util::RNSTool` vectors.

Neither executable is part of the `seal-zig` library.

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
```

If linking manually with the MinGW toolchain, add `-lbcrypt` after
`libseal.a`; SEAL's `BCryptGenRandom` dependency is not implicit.

## Updating

Regenerate only when the oracle scenario changes. Commit the resulting JSON
together with the generator change. Do not regenerate in CI.
