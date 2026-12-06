//! Coefficient-wise modular polynomial operations. Inputs are coefficient
//! slices (natural or NTT domain); `nttMultiply` assumes both inputs are in the
//! same NTT domain and performs pointwise multiplication.
//!
//! Operation is coefficient-local, so `out` may alias an input as long as the
//! views have the same degree.

const std = @import("std");
const mod_arith = @import("mod_arith.zig");
const ntt = @import("ntt.zig");
const views = @import("views.zig");

pub fn addMod(a: views.PolyView, b: views.PolyView, out: views.PolyView, modulus: u64) void {
    checkDegrees(a, b, out);
    for (a.data, b.data, out.data) |x, y, *z| {
        z.* = mod_arith.addMod(x, y, modulus);
    }
}

pub fn subMod(a: views.PolyView, b: views.PolyView, out: views.PolyView, modulus: u64) void {
    checkDegrees(a, b, out);
    for (a.data, b.data, out.data) |x, y, *z| {
        z.* = mod_arith.subMod(x, y, modulus);
    }
}

pub fn negateMod(a: views.PolyView, out: views.PolyView, modulus: u64) void {
    std.debug.assert(a.degree == out.degree);
    for (a.data, out.data) |x, *z| {
        z.* = mod_arith.negateMod(x, modulus);
    }
}

pub fn multiplyScalarMod(a: views.PolyView, scalar: u64, out: views.PolyView, modulus: u64) void {
    std.debug.assert(a.degree == out.degree);
    const s = scalar % modulus;
    for (a.data, out.data) |x, *z| {
        z.* = mod_arith.multiplyMod(x, s, modulus);
    }
}

/// Pointwise NTT-domain multiplication.
pub fn nttMultiply(
    a: views.PolyView,
    b: views.PolyView,
    out: views.PolyView,
    tables: *const ntt.NttTables,
) void {
    checkDegrees(a, b, out);
    std.debug.assert(a.degree == tables.degree);
    const modulus = tables.modulus;
    for (a.data, b.data, out.data) |x, y, *z| {
        z.* = mod_arith.multiplyMod(x, y, modulus);
    }
}

fn checkDegrees(a: views.PolyView, b: views.PolyView, out: views.PolyView) void {
    std.debug.assert(a.degree == b.degree and a.degree == out.degree);
}

test "poly add/sub/negate" {
    var a: [4]u64 = .{ 1, 2, 3, 4 };
    var b: [4]u64 = .{ 4, 3, 2, 1 };
    var out: [4]u64 = undefined;
    const va = try views.PolyView.init(&a, 4);
    const vb = try views.PolyView.init(&b, 4);
    const vo = try views.PolyView.init(&out, 4);

    addMod(va, vb, vo, 5);
    try std.testing.expectEqualSlices(u64, &.{ 0, 0, 0, 0 }, &out);
    subMod(va, vb, vo, 5);
    try std.testing.expectEqualSlices(u64, &.{ 2, 4, 1, 3 }, &out);
    negateMod(va, vo, 5);
    try std.testing.expectEqualSlices(u64, &.{ 4, 3, 2, 1 }, &out);
}

test "poly scalar multiply" {
    var a: [4]u64 = .{ 1, 2, 3, 4 };
    var out: [4]u64 = undefined;
    multiplyScalarMod(try views.PolyView.init(&a, 4), 3, try views.PolyView.init(&out, 4), 5);
    try std.testing.expectEqualSlices(u64, &.{ 3, 1, 4, 2 }, &out);
}

test "NTT-domain pointwise multiply equals naive negacyclic convolution" {
    const allocator = std.testing.allocator;
    const modulus: u64 = 65537;
    const degree = 8;
    var tables = try ntt.NttTables.init(allocator, modulus, degree);
    defer tables.deinit();

    const a = [_]u64{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const b = [_]u64{ 8, 7, 6, 5, 4, 3, 2, 1 };

    var expected: [degree]u64 = undefined;
    @memset(&expected, 0);
    for (a, 0..) |av, i| {
        for (b, 0..) |bv, j| {
            const product: u64 = @intCast((@as(u128, av) * bv) % modulus);
            const index = i + j;
            if (index < degree) {
                expected[index] = mod_arith.addMod(expected[index], product, modulus);
            } else {
                expected[index - degree] = mod_arith.subMod(expected[index - degree], product, modulus);
            }
        }
    }

    var fa = a;
    var fb = b;
    var fc: [degree]u64 = undefined;
    ntt.forward(&tables, &fa);
    ntt.forward(&tables, &fb);
    nttMultiply(
        try views.PolyView.init(&fa, degree),
        try views.PolyView.init(&fb, degree),
        try views.PolyView.init(&fc, degree),
        &tables,
    );
    ntt.inverse(&tables, &fc);
    try std.testing.expectEqualSlices(u64, &expected, &fc);
}
