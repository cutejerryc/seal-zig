//! Public entry point of the `seal` module. Only types and functions intended
//! for downstream users are re-exported here; internal modules stay private.

pub const errors = @import("errors.zig");
pub const limits = @import("limits.zig");
pub const common = @import("common.zig");
pub const security = @import("security.zig");
pub const hash = @import("hash.zig");
pub const random = @import("random.zig");
pub const serialization = @import("serialization.zig");
pub const modulus = @import("modulus.zig");
pub const galois = @import("galois.zig");
pub const params = @import("params.zig");
pub const context = @import("context.zig");
pub const plaintext = @import("plaintext.zig");
pub const ckksencoder = @import("ckksencoder.zig");
pub const batchencoder = @import("batchencoder.zig");
pub const ciphertext = @import("ciphertext.zig");
pub const keys = @import("keys.zig");
pub const key_generator = @import("key_generator.zig");
pub const encryptor = @import("encryptor.zig");
pub const decryptor = @import("decryptor.zig");
pub const bfv = @import("schemes/bfv.zig");
pub const bgv = @import("schemes/bgv.zig");
pub const ckks = @import("schemes/ckks.zig");
pub const evaluator = @import("evaluator.zig");
pub const valcheck = @import("valcheck.zig");

pub const core = struct {
    pub const uint = @import("core/uint.zig");
    pub const mod_arith = @import("core/mod_arith.zig");
    pub const numth = @import("core/numth.zig");
    pub const ntt = @import("core/ntt.zig");
    pub const views = @import("core/views.zig");
    pub const rns = @import("core/rns.zig");
    pub const rnstool = @import("core/rnstool.zig");
    pub const poly = @import("core/poly.zig");
    pub const rlwe = @import("core/rlwe.zig");
    pub const ckks_fft = @import("core/ckks_fft.zig");
};

test {
    // Pull the imported modules' tests into the `zig build test` run.
    _ = @import("core/uint.zig");
    _ = @import("core/mod_arith.zig");
    _ = @import("core/numth.zig");
    _ = @import("core/ntt.zig");
    _ = @import("core/views.zig");
    _ = @import("core/rns.zig");
    _ = @import("core/rnstool.zig");
    _ = @import("core/poly.zig");
    _ = @import("core/rlwe.zig");
    _ = @import("core/ckks_fft.zig");
    _ = @import("serialization.zig");
    _ = @import("modulus.zig");
    _ = @import("galois.zig");
    _ = @import("params.zig");
    _ = @import("context.zig");
    _ = @import("plaintext.zig");
    _ = @import("ckksencoder.zig");
    _ = @import("batchencoder.zig");
    _ = @import("ciphertext.zig");
    _ = @import("keys.zig");
    _ = @import("key_generator.zig");
    _ = @import("encryptor.zig");
    _ = @import("decryptor.zig");
    _ = @import("schemes/bfv.zig");
    _ = @import("schemes/bgv.zig");
    _ = @import("schemes/ckks.zig");
    _ = @import("schemes/ntt_form.zig");
    _ = @import("evaluator.zig");
    _ = @import("valcheck.zig");
    @import("std").testing.refAllDecls(@This());
}
