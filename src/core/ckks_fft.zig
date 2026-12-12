//! Complex roots of unity and the discrete weighted transform used by the
//! CKKS encoder — the Zig equivalent of SEAL 4.7.3 `util/croots.h/.cpp` and
//! the complex specialization of `util/dwthandler.h`.
//!
//! All arithmetic is `f64` in strict IEEE mode; the operation order mirrors
//! SEAL statement by statement so results match the C++ implementation bit
//! for bit (SEAL compiles with `SEAL_NO_FP_CONTRACT`).
//!
//! `ComplexRoots` precomputes `degree/8 + 1` powers of the primitive
//! `degree`-th root (`degree = 2N` for poly modulus degree `N`) and expands
//! the rest by 8-fold symmetry. The DWT butterflies consume *scrambled* root
//! powers in the order `roots[1], roots[2], ...`, mirroring SEAL's `*++roots`
//! reads that skip index 0.

const std = @import("std");
const errors = @import("../errors.zig");
const common = @import("../common.zig");

pub const Complex = std.math.Complex(f64);

/// SEAL `ComplexRoots`.
pub const ComplexRoots = struct {
    allocator: std.mem.Allocator,
    /// Contains powers 0..degree/8 of the primitive root.
    roots: []Complex,
    degree_of_roots: usize,

    const pi = 3.1415926535897932384626433832795028842;

    /// `degree_of_roots` must be a power of two of at least 8 (SEAL requires
    /// `m >= 8`; smaller degrees never occur for valid CKKS parameters).
    pub fn init(allocator: std.mem.Allocator, degree_of_roots: usize) errors.Error!ComplexRoots {
        if (degree_of_roots < 8 or !std.math.isPowerOfTwo(degree_of_roots)) {
            return error.InvalidArgument;
        }
        const roots = try allocator.alloc(Complex, degree_of_roots / 8 + 1);
        errdefer allocator.free(roots);

        // Generate 1/8 of all roots. `std.math.Complex.polar` is not used:
        // SEAL calls `std::polar(1.0, angle)` = (cos(angle), sin(angle)).
        for (roots, 0..) |*root, i| {
            const angle = 2 * pi * @as(f64, @floatFromInt(i)) / @as(f64, @floatFromInt(degree_of_roots));
            root.* = .{ .re = std.math.cos(angle), .im = std.math.sin(angle) };
        }

        return .{
            .allocator = allocator,
            .roots = roots,
            .degree_of_roots = degree_of_roots,
        };
    }

    pub fn deinit(self: *ComplexRoots) void {
        self.allocator.free(self.roots);
        self.* = undefined;
    }

    pub fn getRoot(self: *const ComplexRoots, index_in: usize) Complex {
        const index = index_in & (self.degree_of_roots - 1);
        const n = self.degree_of_roots;
        const m = self.roots;

        // 8-fold symmetry of the n-th roots.
        if (index <= n / 8) {
            return m[index];
        } else if (index <= n / 4) {
            return mirror(m[n / 4 - index]);
        } else if (index <= n / 2) {
            return negate(conjugate(self.getRoot(n / 2 - index)));
        } else if (index <= 3 * n / 4) {
            return negate(self.getRoot(index - n / 2));
        } else {
            return conjugate(self.getRoot(n - index));
        }
    }
};

fn mirror(a: Complex) Complex {
    return .{ .re = a.im, .im = a.re };
}

fn conjugate(a: Complex) Complex {
    return .{ .re = a.re, .im = -a.im };
}

fn negate(a: Complex) Complex {
    return .{ .re = -a.re, .im = -a.im };
}

/// `(a + bi) * (c + di)` with the same operand order as `std::complex`
/// multiplication, so results match C++ bit for bit.
pub fn mulComplex(a: Complex, b: Complex) Complex {
    return .{
        .re = a.re * b.re - a.im * b.im,
        .im = a.re * b.im + a.im * b.re,
    };
}

/// SEAL `DWTHandler::transform_to_rev` for complex values: forward DWT,
/// natural order in, bit-reversed order out. `roots` holds the scrambled
/// forward powers (`rootPowers`); index 0 is never read, mirroring SEAL's
/// `*++roots` pattern. `scalar` (SEAL's optional scalar) multiplies the
/// final layer.
pub fn transformToRev(values: []Complex, log_n: u6, roots: []const Complex, scalar: ?f64) void {
    const n = @as(usize, 1) << @intCast(log_n);
    std.debug.assert(values.len == n);

    var gap = n >> 1;
    var m: usize = 1;
    var root_index: usize = 0;

    while (m < (n >> 1)) : ({
        gap >>= 1;
        m <<= 1;
    }) {
        var offset: usize = 0;
        for (0..m) |_| {
            root_index += 1;
            const r = roots[root_index];
            var x = offset;
            var y = x + gap;
            for (0..gap) |_| {
                const u = values[x];
                const v = mulComplex(values[y], r);
                values[x] = addComplex(u, v);
                values[y] = subComplex(u, v);
                x += 1;
                y += 1;
            }
            offset += gap << 1;
        }
    }

    var rest = values;
    if (scalar) |s| {
        for (0..m) |_| {
            root_index += 1;
            const r = roots[root_index];
            const scaled_r = mulComplex(r, .{ .re = s, .im = 0 });
            const u = mulComplex(rest[0], .{ .re = s, .im = 0 });
            const v = mulComplex(rest[1], scaled_r);
            rest[0] = addComplex(u, v);
            rest[1] = subComplex(u, v);
            rest = rest[2..];
        }
    } else {
        for (0..m) |_| {
            root_index += 1;
            const r = roots[root_index];
            const u = rest[0];
            const v = mulComplex(rest[1], r);
            rest[0] = addComplex(u, v);
            rest[1] = subComplex(u, v);
            rest = rest[2..];
        }
    }
}

/// SEAL `DWTHandler::transform_from_rev`: inverse DWT, bit-reversed order in,
/// natural order out. `roots` holds the scrambled inverse powers
/// (`invRootPowers`). The scalar (SEAL's `fix`) multiplies the output; the
/// 1/n of the IDWT is folded into the final layer exactly as in SEAL.
pub fn transformFromRev(values: []Complex, log_n: u6, roots: []const Complex, scalar: ?f64) void {
    const n = @as(usize, 1) << @intCast(log_n);
    std.debug.assert(values.len == n);

    var gap: usize = 1;
    var m = n >> 1;
    var root_index: usize = 0;

    while (m > 1) : ({
        gap <<= 1;
        m >>= 1;
    }) {
        var offset: usize = 0;
        for (0..m) |_| {
            root_index += 1;
            const r = roots[root_index];
            var x = offset;
            var y = x + gap;
            for (0..gap) |_| {
                const u = values[x];
                const v = values[y];
                values[x] = addComplex(u, v);
                values[y] = mulComplex(subComplex(u, v), r);
                x += 1;
                y += 1;
            }
            offset += gap << 1;
        }
    }

    // Final layer over `gap` pairs, with or without the scalar.
    root_index += 1;
    const r = roots[root_index];
    var x: usize = 0;
    var y: usize = gap;
    if (scalar) |s| {
        const scaled_r = mulComplex(r, .{ .re = s, .im = 0 });
        for (0..gap) |_| {
            const u = values[x];
            const v = values[y];
            values[x] = mulComplex(addComplex(u, v), .{ .re = s, .im = 0 });
            values[y] = mulComplex(subComplex(u, v), scaled_r);
            x += 1;
            y += 1;
        }
    } else {
        for (0..gap) |_| {
            const u = values[x];
            const v = values[y];
            values[x] = addComplex(u, v);
            values[y] = mulComplex(subComplex(u, v), r);
            x += 1;
            y += 1;
        }
    }
}

fn addComplex(a: Complex, b: Complex) Complex {
    return .{ .re = a.re + b.re, .im = a.im + b.im };
}

fn subComplex(a: Complex, b: Complex) Complex {
    return .{ .re = a.re - b.re, .im = a.im - b.im };
}

/// CKKS encoder's forward root table: `root_powers[i] =
/// get_root(reverse_bits(i, logn))` for `i` in `1..N`; index 0 is written as
/// `(0, 0)` (SEAL leaves it unset).
pub fn rootPowers(allocator: std.mem.Allocator, roots: *const ComplexRoots, coeff_count: usize) errors.Error![]Complex {
    const logn = std.math.log2_int(usize, coeff_count);
    const table = try allocator.alloc(Complex, coeff_count);
    errdefer allocator.free(table);
    table[0] = .{ .re = 0, .im = 0 };
    for (1..coeff_count) |i| {
        table[i] = roots.getRoot(common.reverseBits(i, @intCast(logn)));
    }
    return table;
}

/// CKKS encoder's inverse root table: `inv_root_powers[i] =
/// conj(get_root(reverse_bits(i - 1, logn) + 1))` for `i` in `1..N`; index 0
/// is written as `(0, 0)` (SEAL leaves it unset).
pub fn invRootPowers(allocator: std.mem.Allocator, roots: *const ComplexRoots, coeff_count: usize) errors.Error![]Complex {
    const logn = std.math.log2_int(usize, coeff_count);
    const table = try allocator.alloc(Complex, coeff_count);
    errdefer allocator.free(table);
    table[0] = .{ .re = 0, .im = 0 };
    for (1..coeff_count) |i| {
        const root = roots.getRoot(common.reverseBits(i - 1, @intCast(logn)) + 1);
        table[i] = conjugate(root);
    }
    return table;
}

test "ComplexRoots covers the unit circle with 8-fold symmetry" {
    const allocator = std.testing.allocator;
    var roots = try ComplexRoots.init(allocator, 64);
    defer roots.deinit();

    try std.testing.expectEqual(@as(usize, 9), roots.roots.len);
    const root0 = roots.getRoot(0);
    try std.testing.expectEqual(@as(f64, 1.0), root0.re);
    try std.testing.expectApproxEqAbs(@as(f64, 0.0), root0.im, 1e-15);
    // omega^(n/4) = i and omega^(n/2) = -1 for the primitive n-th root.
    const root_n_over_4 = roots.getRoot(16);
    try std.testing.expectApproxEqAbs(@as(f64, 0.0), root_n_over_4.re, 1e-15);
    try std.testing.expectApproxEqAbs(@as(f64, 1.0), root_n_over_4.im, 1e-15);
    const root_n_over_2 = roots.getRoot(32);
    try std.testing.expectApproxEqAbs(@as(f64, -1.0), root_n_over_2.re, 1e-15);
    try std.testing.expectApproxEqAbs(@as(f64, 0.0), root_n_over_2.im, 1e-15);
    // 8-fold symmetry: |root| == 1 for all indices.
    var i: usize = 0;
    while (i < 64) : (i += 7) {
        const r = roots.getRoot(i);
        const magnitude = @sqrt(r.re * r.re + r.im * r.im);
        try std.testing.expectApproxEqAbs(@as(f64, 1.0), magnitude, 1e-14);
    }
    // Mirror symmetry: conj(root(i)) == root(m - i).
    const a = roots.getRoot(17);
    const b = roots.getRoot(64 - 17);
    try std.testing.expectEqual(a.re, b.re);
    try std.testing.expectEqual(a.im, -b.im);
}

test "ComplexRoots rejects invalid degrees" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidArgument, ComplexRoots.init(allocator, 4));
    try std.testing.expectError(error.InvalidArgument, ComplexRoots.init(allocator, 12));
    try std.testing.expectError(error.InvalidArgument, ComplexRoots.init(allocator, 0));
}

test "forward and inverse transforms invert each other up to a constant" {
    const allocator = std.testing.allocator;
    const n = 256;
    var complex_roots = try ComplexRoots.init(allocator, 2 * n);
    defer complex_roots.deinit();
    const forward = try rootPowers(allocator, &complex_roots, n);
    defer allocator.free(forward);
    const inverse = try invRootPowers(allocator, &complex_roots, n);
    defer allocator.free(inverse);

    const values = try allocator.alloc(Complex, n);
    defer allocator.free(values);
    var seed: u64 = 0x1234_5678_9abc_def0;
    for (values) |*v| {
        seed = seed *% 6364136223846793005 +% 1442695040888963407;
        const re: f64 = @as(f64, @floatFromInt(seed % 2001)) / 1000.0 - 1.0;
        seed = seed *% 6364136223846793005 +% 1442695040888963407;
        const im: f64 = @as(f64, @floatFromInt(seed % 2001)) / 1000.0 - 1.0;
        v.* = .{ .re = re, .im = im };
    }

    const original = try allocator.dupe(Complex, values);
    defer allocator.free(original);

    // Determine the round-trip constant empirically (linear maps compose to a
    // scalar multiple of the identity).
    transformFromRev(values, std.math.log2_int(usize, n), inverse, null);
    transformToRev(values, std.math.log2_int(usize, n), forward, null);
    // transformFromRev folds the 1/n of the IDWT into its final layer, so the
    // composition scales by exactly n.
    var ratio: f64 = values[0].re / original[0].re;
    if (original[0].re == 0) ratio = values[1].re / original[1].re;
    for (values, original) |v, o| {
        try std.testing.expectApproxEqAbs(o.re * ratio, v.re, 1e-12 * n);
        try std.testing.expectApproxEqAbs(o.im * ratio, v.im, 1e-12 * n);
    }
    try std.testing.expectApproxEqAbs(@as(f64, @floatFromInt(n)), ratio, 1e-12);
}

test "inverse transform maps conjugate-symmetric slots to real coefficients" {
    const allocator = std.testing.allocator;
    const n = 128;
    const slots = n / 2;
    var complex_roots = try ComplexRoots.init(allocator, 2 * n);
    defer complex_roots.deinit();
    const inverse = try invRootPowers(allocator, &complex_roots, n);
    defer allocator.free(inverse);

    // Reproduce the CKKS embedding: index map with generator 3 and the
    // conjugate mirror, then scale by fix = 1 (scale/n folded away).
    const logn = std.math.log2_int(usize, n);
    const map = try allocator.alloc(usize, n);
    defer allocator.free(map);
    var pos: u64 = 1;
    const m: u64 = @as(u64, n) << 1;
    for (0..slots) |i| {
        const index1 = (pos - 1) >> 1;
        const index2 = (m - pos - 1) >> 1;
        map[i] = @intCast(common.reverseBits(index1, @intCast(logn)));
        map[slots | i] = @intCast(common.reverseBits(index2, @intCast(logn)));
        pos *= 3;
        pos &= m - 1;
    }

    const values = try allocator.alloc(Complex, n);
    defer allocator.free(values);
    @memset(values, .{ .re = 0, .im = 0 });
    var seed: u64 = 0xfeed_beef;
    for (0..slots) |i| {
        seed = seed *% 6364136223846793005 +% 1442695040888963407;
        const re: f64 = @as(f64, @floatFromInt(seed % 2001)) / 1000.0 - 1.0;
        seed = seed *% 6364136223846793005 +% 1442695040888963407;
        const im: f64 = @as(f64, @floatFromInt(seed % 2001)) / 1000.0 - 1.0;
        values[map[i]] = .{ .re = re, .im = im };
        values[map[slots | i]] = .{ .re = re, .im = -im };
    }

    transformFromRev(values, std.math.log2_int(usize, n), inverse, null);

    // The coefficients of a conjugate-symmetric slot vector are real.
    for (values) |v| {
        try std.testing.expectApproxEqAbs(@as(f64, 0.0), v.im, 1e-9);
    }
}
