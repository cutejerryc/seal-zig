//! Galois automorphisms of the negacyclic ring `Z_q[X]/(X^N + 1)`, mirroring
//! SEAL 4.7.3 `util/galois.h`. The tool translates rotation steps into Galois
//! elements `3^step mod 2N` and applies the induced coefficient or NTT-domain
//! permutation. Tables are generated on demand, so `deinit` is a no-op.

const std = @import("std");
const errors = @import("errors.zig");
const limits = @import("limits.zig");
const common = @import("common.zig");
const mod_arith = @import("core/mod_arith.zig");
const uint = @import("core/uint.zig");
const ntt = @import("core/ntt.zig");

/// Applies Galois automorphisms `X -> X^elt` for odd `elt < 2N`.
/// No permutation tables are cached: `deinit` is a no-op and each call
/// computes its permutation on the fly (SEAL caches them per element).
pub const GaloisTool = struct {
    allocator: std.mem.Allocator,
    coeff_count_power: u6,
    coeff_count: usize,

    pub const generator: u64 = 3;

    /// SEAL `GaloisTool::initialize` accepts any power of two in the global
    /// polynomial degree range, not only the batching-friendly sizes.
    pub fn init(allocator: std.mem.Allocator, coeff_count: usize) errors.Error!GaloisTool {
        if (coeff_count < limits.min_poly_modulus_degree or
            coeff_count > limits.max_poly_modulus_degree)
        {
            return error.InvalidArgument;
        }
        const power = common.getPowerOfTwo(coeff_count) orelse return error.InvalidArgument;
        return .{
            .allocator = allocator,
            .coeff_count_power = power,
            .coeff_count = coeff_count,
        };
    }

    /// No cached state, so nothing to release.
    pub fn deinit(self: *GaloisTool) void {
        _ = self;
    }

    /// SEAL `GaloisTool::GetIndexFromElt`: the odd-element table slot.
    pub fn getIndexFromElt(elt: u32) u32 {
        return (elt - 1) >> 1;
    }

    /// SEAL `get_elt_from_step`: `3^step mod 2N`, with negative steps mapped to
    /// `3^(N/2 - |step|) mod 2N`. `i32` magnitude is taken in unsigned
    /// arithmetic so `minInt(i32)` cannot overflow.
    pub fn getEltFromStep(self: *const GaloisTool, step: i32) errors.Error!u32 {
        const n: u32 = @intCast(self.coeff_count);
        const m32: u32 = 2 * n;
        const m: u64 = m32;

        if (step == 0) return m32 - 1;

        const sign = step < 0;
        const magnitude: u64 = if (step < 0)
            @intCast(-@as(i64, step))
        else
            @intCast(step);
        if (magnitude >= @as(u64, n >> 1)) return error.InvalidArgument;

        const pos_step = @as(u32, @intCast(magnitude)) & (m32 - 1);
        const exponent: u32 = if (sign) (n >> 1) - pos_step else pos_step;
        return @intCast(uint.powMod(generator, exponent, m));
    }

    /// Coefficient-form automorphism: `result[index] = +/-operand[i]`, where
    /// `index = (i * elt) mod 2N` and the sign is negative exactly when the
    /// quotient bit `(i * elt) >> logN` is set. `result` must not overlap
    /// `operand`.
    pub fn applyGalois(
        self: *const GaloisTool,
        operand: []const u64,
        elt: u32,
        modulus: u64,
        result: []u64,
    ) errors.Error!void {
        try self.validateApply(operand, elt, result);
        if (modulus == 0) return error.InvalidArgument;

        const mask: u64 = @intCast(self.coeff_count - 1);
        var index_raw: u64 = 0;
        for (0..self.coeff_count) |i| {
            const index: usize = @intCast(index_raw & mask);
            var value = operand[i];
            if (((index_raw >> self.coeff_count_power) & 1) != 0) {
                value = if (value == 0) 0 else modulus - value;
            }
            result[index] = value;
            index_raw += elt;
        }
    }

    /// NTT-form automorphism. The permutation table is generated exactly as
    /// SEAL `generate_table_ntt` and applied as `result[i] = operand[table[i]]`.
    /// `result` must not overlap `operand`.
    pub fn applyGaloisNtt(
        self: *const GaloisTool,
        operand: []const u64,
        elt: u32,
        result: []u64,
    ) errors.Error!void {
        try self.validateApply(operand, elt, result);

        const log_n = self.coeff_count_power;
        const mask: u64 = @intCast(self.coeff_count - 1);
        var table_index: usize = 0;
        var i: usize = self.coeff_count;
        while (i < 2 * self.coeff_count) : (i += 1) {
            const reversed = common.reverseBits(@intCast(i), log_n + 1);
            const index_raw = ((@as(u64, elt) * reversed) >> 1) & mask;
            const source: usize = @intCast(common.reverseBits(index_raw, log_n));
            result[table_index] = operand[source];
            table_index += 1;
        }
        std.debug.assert(table_index == self.coeff_count);
    }

    /// Returns `2N - 1`, then for every `i < logN - 1` the pair
    /// `3^(2^i) mod 2N` and its inverse. Caller owns the slice.
    pub fn getEltsAll(self: *const GaloisTool, allocator: std.mem.Allocator) errors.Error![]u32 {
        const count: usize = 2 * @as(usize, self.coeff_count_power) - 1;
        const m: u64 = @intCast(2 * self.coeff_count);
        const result = try allocator.alloc(u32, count);
        errdefer allocator.free(result);

        result[0] = @intCast(m - 1);

        var pos_power: u64 = generator;
        var neg_power = mod_arith.tryInvert(generator, m) orelse return error.InvalidArgument;
        var index: usize = 1;
        var i: u6 = 0;
        while (i < self.coeff_count_power - 1) : (i += 1) {
            result[index] = @intCast(pos_power);
            pos_power = (pos_power * pos_power) & (m - 1);
            index += 1;

            result[index] = @intCast(neg_power);
            neg_power = (neg_power * neg_power) & (m - 1);
            index += 1;
        }
        std.debug.assert(index == count);
        return result;
    }

    fn validateApply(
        self: *const GaloisTool,
        operand: []const u64,
        elt: u32,
        result: []const u64,
    ) errors.Error!void {
        if (operand.len != self.coeff_count or result.len != self.coeff_count) {
            return error.InvalidArgument;
        }
        const max_elt: u64 = @intCast(2 * self.coeff_count);
        if ((elt & 1) == 0 or elt >= max_elt) return error.InvalidArgument;
        if (slicesOverlap(operand, result)) return error.InvalidArgument;
    }
};

fn slicesOverlap(a: []const u64, b: []const u64) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const a_end = a_start + a.len * @sizeOf(u64);
    const b_start = @intFromPtr(b.ptr);
    const b_end = b_start + b.len * @sizeOf(u64);
    return a_start < b_end and b_start < a_end;
}

test "GaloisTool init validates degree range" {
    try std.testing.expectError(error.InvalidArgument, GaloisTool.init(std.testing.allocator, 1));
    try std.testing.expectError(error.InvalidArgument, GaloisTool.init(std.testing.allocator, 1023));
    try std.testing.expectError(error.InvalidArgument, GaloisTool.init(std.testing.allocator, 262144));

    for ([_]usize{ 2, 512, 1024, 4096, 32768, 65536, 131072 }) |degree| {
        var tool = try GaloisTool.init(std.testing.allocator, degree);
        defer tool.deinit();
        try std.testing.expectEqual(degree, tool.coeff_count);
        try std.testing.expectEqual(
            @as(u6, std.math.log2_int(usize, degree)),
            tool.coeff_count_power,
        );
    }
}

test "getEltFromStep matches SEAL" {
    var tool = try GaloisTool.init(std.testing.allocator, 1024);
    defer tool.deinit();

    try std.testing.expectEqual(@as(u32, 2047), try tool.getEltFromStep(0));
    try std.testing.expectEqual(@as(u32, 3), try tool.getEltFromStep(1));
    try std.testing.expectEqual(@as(u32, 683), try tool.getEltFromStep(-1));
    try std.testing.expectEqual(@as(u32, 81), try tool.getEltFromStep(4));
    try std.testing.expectEqual(@as(u32, 9), try tool.getEltFromStep(2));
    // -511 maps to 3^(N/2 - 511) = 3.
    try std.testing.expectEqual(@as(u32, 3), try tool.getEltFromStep(-511));

    try std.testing.expectError(error.InvalidArgument, tool.getEltFromStep(512));
    try std.testing.expectError(error.InvalidArgument, tool.getEltFromStep(-512));
    try std.testing.expectError(error.InvalidArgument, tool.getEltFromStep(std.math.minInt(i32)));
    try std.testing.expectError(error.InvalidArgument, tool.getEltFromStep(std.math.maxInt(i32)));
}

test "getIndexFromElt maps an element to its odd-index table slot" {
    try std.testing.expectEqual(@as(u32, 0), GaloisTool.getIndexFromElt(1));
    try std.testing.expectEqual(@as(u32, 1), GaloisTool.getIndexFromElt(3));
    try std.testing.expectEqual(@as(u32, 1023), GaloisTool.getIndexFromElt(2047));
}

test "getEltsAll returns 2*logN-1 elements" {
    var tool = try GaloisTool.init(std.testing.allocator, 1024);
    defer tool.deinit();

    const elts = try tool.getEltsAll(std.testing.allocator);
    defer std.testing.allocator.free(elts);

    try std.testing.expectEqual(@as(usize, 19), elts.len);
    try std.testing.expectEqual(@as(u32, 2047), elts[0]);
    try std.testing.expectEqual(@as(u32, 3), elts[1]);
    try std.testing.expectEqual(@as(u32, 683), elts[2]);
    try std.testing.expectEqual(@as(u32, 9), elts[3]);
    try std.testing.expectEqual(@as(u32, 1593), elts[4]);

    for (elts) |elt| {
        try std.testing.expect((elt & 1) != 0);
        try std.testing.expect(elt < 2048);
    }
    var i: usize = 1;
    while (i + 1 < elts.len) : (i += 2) {
        const product: u64 = @as(u64, elts[i]) * elts[i + 1] % 2048;
        try std.testing.expectEqual(@as(u64, 1), product);
    }

    // Minimum degree: logN = 1, so the only element is 2N - 1.
    var tiny = try GaloisTool.init(std.testing.allocator, 2);
    defer tiny.deinit();
    const tiny_elts = try tiny.getEltsAll(std.testing.allocator);
    defer std.testing.allocator.free(tiny_elts);
    try std.testing.expectEqualSlices(u32, &.{3}, tiny_elts);
}

test "applyGalois permutes monomials and negates the wrap" {
    const allocator = std.testing.allocator;
    const q: u64 = 65537;
    var tool = try GaloisTool.init(allocator, 1024);
    defer tool.deinit();

    const x = try allocator.alloc(u64, 1024);
    defer allocator.free(x);
    @memset(x, 0);
    x[1] = 1;

    const result = try allocator.alloc(u64, 1024);
    defer allocator.free(result);

    try tool.applyGalois(x, 3, q, result);
    try std.testing.expectEqual(@as(u64, 1), result[3]);
    for (result, 0..) |value, i| {
        if (i != 3) try std.testing.expectEqual(@as(u64, 0), value);
    }

    // X -> X^(2N-1) = X^-1 = -X^(N-1) in Z_q[X]/(X^N + 1).
    try tool.applyGalois(x, 2047, q, result);
    try std.testing.expectEqual(q - 1, result[1023]);
    for (result, 0..) |value, i| {
        if (i != 1023) try std.testing.expectEqual(@as(u64, 0), value);
    }
}

test "applyGalois validates arguments" {
    const allocator = std.testing.allocator;
    const q: u64 = 65537;
    var tool = try GaloisTool.init(allocator, 1024);
    defer tool.deinit();

    var operand: [1024]u64 = @splat(0);
    var result: [1024]u64 = @splat(0);

    try std.testing.expectError(error.InvalidArgument, tool.applyGalois(&operand, 3, 0, &result));
    try std.testing.expectError(error.InvalidArgument, tool.applyGalois(&operand, 2, q, &result));
    try std.testing.expectError(error.InvalidArgument, tool.applyGalois(&operand, 2048, q, &result));
    try std.testing.expectError(error.InvalidArgument, tool.applyGalois(operand[0..512], 3, q, &result));
    try std.testing.expectError(error.InvalidArgument, tool.applyGalois(&operand, 3, q, result[0..512]));
    try std.testing.expectError(error.InvalidArgument, tool.applyGalois(&operand, 3, q, &operand));

    try std.testing.expectError(error.InvalidArgument, tool.applyGaloisNtt(&operand, 2, &result));
    try std.testing.expectError(error.InvalidArgument, tool.applyGaloisNtt(&operand, 2048, &result));
    try std.testing.expectError(error.InvalidArgument, tool.applyGaloisNtt(operand[0..512], 3, &result));
    try std.testing.expectError(error.InvalidArgument, tool.applyGaloisNtt(&operand, 3, result[0..512]));
    try std.testing.expectError(error.InvalidArgument, tool.applyGaloisNtt(&operand, 3, &operand));
}

test "applyGaloisNtt equals NTT of applyGalois" {
    const allocator = std.testing.allocator;
    const q: u64 = 65537;
    const n = 1024;
    var tool = try GaloisTool.init(allocator, n);
    defer tool.deinit();
    var tables = try ntt.NttTables.init(allocator, q, n);
    defer tables.deinit();

    const coeff = try allocator.alloc(u64, n);
    defer allocator.free(coeff);
    var seed: u64 = 0x0123_4567_89ab_cdef;
    for (coeff) |*value| {
        seed = seed *% 6364136223846793005 +% 1442695040888963407;
        value.* = seed % q;
    }

    const expected = try allocator.alloc(u64, n);
    defer allocator.free(expected);
    const operand_ntt = try allocator.alloc(u64, n);
    defer allocator.free(operand_ntt);
    const actual = try allocator.alloc(u64, n);
    defer allocator.free(actual);

    for ([_]u32{ 3, 9, 27, 683, 2047 }) |elt| {
        @memcpy(expected, coeff);
        try tool.applyGalois(coeff, elt, q, expected);
        ntt.forward(&tables, expected);

        @memcpy(operand_ntt, coeff);
        ntt.forward(&tables, operand_ntt);
        try tool.applyGaloisNtt(operand_ntt, elt, actual);

        try std.testing.expectEqualSlices(u64, expected, actual);
    }
}
