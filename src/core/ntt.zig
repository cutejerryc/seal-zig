//! Negacyclic NTT used by every RNS polynomial operation.
//!
//! Values are byte-identical to SEAL's `ntt_negacyclic_harvey`: the forward
//! transform takes coefficients in natural order and produces the evaluation
//! vector in SEAL's bit-reversed order. Instead of a final permutation we use a
//! decimation-in-frequency butterfly, whose natural output is bit-reversed.
//!
//! For degree `N` and primitive `2N`-th root `zeta`:
//!   `psi[j] = zeta^j`, `omega = zeta^2`,
//!   `Y[k] = sum_j x[j] * zeta^(j(2k+1))`.
//! The forward transform multiplies by `psi`, runs a DFT of size `N` with
//! `omega`, and leaves the result bit-reversed. The inverse reverses that and
//! scales by `N^-1` and `psi^-j`.

const std = @import("std");
const errors = @import("../errors.zig");
const limits = @import("../limits.zig");
const numth = @import("numth.zig");
const mod_arith = @import("mod_arith.zig");
const uint = @import("uint.zig");

pub const NttTables = struct {
    allocator: std.mem.Allocator,
    degree: usize,
    modulus: u64,
    root: u64,
    inv_root: u64,
    /// `zeta^j`, j = 0..N-1.
    psi: []mod_arith.Operand,
    /// `zeta^-j`, j = 0..N-1.
    psi_inv: []mod_arith.Operand,
    /// `N^-1 * zeta^-j`, folded for the plain inverse scaling step.
    inv_psi_scaled: []mod_arith.Operand,
    /// Twiddles for the forward DIF stages, concatenated from len=N down to 2.
    dif_roots: []mod_arith.Operand,
    /// Twiddles for the inverse DIT stages, concatenated from len=2 up to N.
    dit_roots: []mod_arith.Operand,

    pub fn init(allocator: std.mem.Allocator, modulus: u64, degree: usize) errors.Error!NttTables {
        if (degree < limits.min_poly_modulus_degree or
            degree > limits.max_poly_modulus_degree or
            !std.math.isPowerOfTwo(degree))
        {
            return error.InvalidArgument;
        }
        if (modulus < 3 or (modulus & 1) == 0 or modulus >> 61 != 0) {
            return error.InvalidArgument;
        }

        const degree_u64: u64 = @intCast(degree);
        const root = numth.tryMinimalPrimitiveRoot(2 * degree_u64, modulus) orelse
            return error.InvalidArgument;
        const inv_root = mod_arith.tryInvert(root, modulus) orelse return error.InvalidArgument;
        const inv_degree = mod_arith.tryInvert(degree_u64, modulus) orelse return error.InvalidArgument;

        const psi = try allocator.alloc(mod_arith.Operand, degree);
        errdefer allocator.free(psi);
        const psi_inv = try allocator.alloc(mod_arith.Operand, degree);
        errdefer allocator.free(psi_inv);
        const inv_psi_scaled = try allocator.alloc(mod_arith.Operand, degree);
        errdefer allocator.free(inv_psi_scaled);
        const dif_roots = try allocator.alloc(mod_arith.Operand, degree - 1);
        errdefer allocator.free(dif_roots);
        const dit_roots = try allocator.alloc(mod_arith.Operand, degree - 1);
        errdefer allocator.free(dit_roots);

        // psi and N^-1 * psi^-1.
        psi[0] = mod_arith.precomputeOperand(1, modulus);
        psi_inv[0] = mod_arith.precomputeOperand(1, modulus);
        inv_psi_scaled[0] = mod_arith.precomputeOperand(inv_degree, modulus);
        var power: u64 = 1;
        var inv_power: u64 = 1;
        for (1..degree) |j| {
            power = mod_arith.multiplyMod(power, root, modulus);
            inv_power = mod_arith.multiplyMod(inv_power, inv_root, modulus);
            psi[j] = mod_arith.precomputeOperand(power, modulus);
            psi_inv[j] = mod_arith.precomputeOperand(inv_power, modulus);
            inv_psi_scaled[j] = mod_arith.precomputeOperand(
                mod_arith.multiplyMod(inv_power, inv_degree, modulus),
                modulus,
            );
        }

        // Forward: DIF from len=N down to 2, twiddle wlen = omega^(N/len).
        const omega = mod_arith.multiplyMod(root, root, modulus);
        const omega_inv = mod_arith.multiplyMod(inv_root, inv_root, modulus);
        var offset: usize = 0;
        var len = degree;
        while (len >= 2) : (len >>= 1) {
            const half = len >> 1;
            const wlen = uint.powMod(omega, @intCast(degree / len), modulus);
            fillTwiddles(dif_roots[offset..][0..half], wlen, modulus);
            offset += half;
        }
        std.debug.assert(offset == degree - 1);

        // Inverse: DIT from len=2 up to N, twiddle wlen = omega^-1^(N/len).
        offset = 0;
        len = 2;
        while (len <= degree) : (len <<= 1) {
            const half = len >> 1;
            const wlen = uint.powMod(omega_inv, @intCast(degree / len), modulus);
            fillTwiddles(dit_roots[offset..][0..half], wlen, modulus);
            offset += half;
        }
        std.debug.assert(offset == degree - 1);

        return .{
            .allocator = allocator,
            .degree = degree,
            .modulus = modulus,
            .root = root,
            .inv_root = inv_root,
            .psi = psi,
            .psi_inv = psi_inv,
            .inv_psi_scaled = inv_psi_scaled,
            .dif_roots = dif_roots,
            .dit_roots = dit_roots,
        };
    }

    pub fn deinit(self: *NttTables) void {
        self.allocator.free(self.psi);
        self.allocator.free(self.psi_inv);
        self.allocator.free(self.inv_psi_scaled);
        self.allocator.free(self.dif_roots);
        self.allocator.free(self.dit_roots);
        self.* = undefined;
    }
};

fn fillTwiddles(out: []mod_arith.Operand, wlen: u64, modulus: u64) void {
    var w: u64 = 1;
    for (out) |*entry| {
        entry.* = mod_arith.precomputeOperand(w, modulus);
        w = mod_arith.multiplyMod(w, wlen, modulus);
    }
}

/// Forward negacyclic NTT, natural order in, SEAL bit-reversed order out.
pub fn forward(tables: *const NttTables, poly: []u64) void {
    std.debug.assert(poly.len == tables.degree);
    const modulus = tables.modulus;

    for (poly, tables.psi) |*coeff, psi| {
        coeff.* = mod_arith.multiplyOperand(coeff.*, psi, modulus);
    }

    var offset: usize = 0;
    var len = tables.degree;
    while (len >= 2) : (len >>= 1) {
        const half = len >> 1;
        const twiddles = tables.dif_roots[offset..][0..half];
        var block: usize = 0;
        while (block < poly.len) : (block += len) {
            for (0..half) |j| {
                const u = poly[block + j];
                const v = poly[block + j + half];
                poly[block + j] = mod_arith.addMod(u, v, modulus);
                poly[block + j + half] =
                    mod_arith.multiplyOperand(mod_arith.subMod(u, v, modulus), twiddles[j], modulus);
            }
        }
        offset += half;
    }
}

/// Inverse of `forward`; input is SEAL bit-reversed order.
pub fn inverse(tables: *const NttTables, poly: []u64) void {
    std.debug.assert(poly.len == tables.degree);
    inverseCore(tables, poly);
    for (poly, tables.inv_psi_scaled) |*coeff, scale| {
        coeff.* = mod_arith.multiplyOperand(coeff.*, scale, tables.modulus);
    }
}

/// SEAL `inverse_ntt_negacyclic_harvey_scaled`: inverse DIT followed by a
/// caller-supplied scalar instead of `N^-1`.
pub fn inverseScaled(tables: *const NttTables, poly: []u64, scalar: u64) void {
    std.debug.assert(poly.len == tables.degree);
    const modulus = tables.modulus;
    inverseCore(tables, poly);

    // SEAL folds the scalar into N^-1: result = scalar * normal_inverse.
    const factor = mod_arith.multiplyMod(
        scalar % modulus,
        tables.inv_psi_scaled[0].operand,
        modulus,
    );
    const factor_operand = mod_arith.precomputeOperand(factor, modulus);
    for (poly, tables.psi_inv) |*coeff, psi_inv| {
        const scale = mod_arith.multiplyOperand(psi_inv.operand, factor_operand, modulus);
        coeff.* = mod_arith.multiplyMod(coeff.*, scale, modulus);
    }
}

fn inverseCore(tables: *const NttTables, poly: []u64) void {
    const modulus = tables.modulus;
    var offset: usize = 0;
    var len: usize = 2;
    while (len <= tables.degree) : (len <<= 1) {
        const half = len >> 1;
        const twiddles = tables.dit_roots[offset..][0..half];
        var block: usize = 0;
        while (block < poly.len) : (block += len) {
            for (0..half) |j| {
                const u = poly[block + j];
                const v = mod_arith.multiplyOperand(poly[block + j + half], twiddles[j], modulus);
                poly[block + j] = mod_arith.addMod(u, v, modulus);
                poly[block + j + half] = mod_arith.subMod(u, v, modulus);
            }
        }
        offset += half;
    }
}

test "NTT roundtrip" {
    const allocator = std.testing.allocator;
    var tables = try NttTables.init(allocator, 65537, 8);
    defer tables.deinit();

    const poly = try allocator.dupe(u64, &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    defer allocator.free(poly);

    forward(&tables, poly);
    inverse(&tables, poly);
    try std.testing.expectEqualSlices(u64, &.{ 1, 2, 3, 4, 5, 6, 7, 8 }, poly);
}

test "NTT multiplication equals naive negacyclic convolution" {
    const allocator = std.testing.allocator;
    const modulus: u64 = 65537;
    const degree = 8;
    var tables = try NttTables.init(allocator, modulus, degree);
    defer tables.deinit();

    const a = [_]u64{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const b = [_]u64{ 8, 7, 6, 5, 4, 3, 2, 1 };

    var expected: [degree]u64 = undefined;
    @memset(&expected, 0);
    for (a, 0..) |av, i| {
        for (b, 0..) |bv, j| {
            const index = i + j;
            const product: u64 = @intCast((@as(u128, av) * bv) % modulus);
            if (index < degree) {
                expected[index] = mod_arith.addMod(expected[index], product, modulus);
            } else {
                expected[index - degree] = mod_arith.subMod(expected[index - degree], product, modulus);
            }
        }
    }

    var fa = a;
    var fb = b;
    forward(&tables, &fa);
    forward(&tables, &fb);
    for (&fa, fb) |*x, y| {
        x.* = mod_arith.multiplyMod(x.*, y, modulus);
    }
    inverse(&tables, &fa);

    try std.testing.expectEqualSlices(u64, &expected, &fa);
}

test "inverseScaled replaces the N^-1 factor" {
    const allocator = std.testing.allocator;
    const modulus: u64 = 65537;
    const degree = 8;
    var tables = try NttTables.init(allocator, modulus, degree);
    defer tables.deinit();

    const original = [_]u64{ 1, 2, 3, 4, 5, 6, 7, 8 };
    var normal = original;
    forward(&tables, &normal);
    inverse(&tables, &normal);

    var scaled = original;
    forward(&tables, &scaled);
    const scalar: u64 = 5;
    inverseScaled(&tables, &scaled, scalar);

    for (normal, scaled) |expected, actual| {
        try std.testing.expectEqual(
            mod_arith.multiplyMod(expected, scalar, modulus),
            actual,
        );
    }
}

test "NTT handles degree 2" {
    const allocator = std.testing.allocator;
    var tables = try NttTables.init(allocator, 17, 2);
    defer tables.deinit();

    var poly = [_]u64{ 5, 7 };
    forward(&tables, &poly);
    inverse(&tables, &poly);
    try std.testing.expectEqualSlices(u64, &.{ 5, 7 }, &poly);
}
