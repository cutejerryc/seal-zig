//! Lightweight views over coefficient buffers.
//!
//! RNS polynomials are stored modulus-major, matching SEAL:
//! `[poly(0) coefficients..., poly(1) coefficients..., ...]`.
//! Views never own memory; callers keep the backing buffer alive.

const std = @import("std");
const errors = @import("../errors.zig");

pub const PolyView = struct {
    data: []u64,
    degree: usize,

    pub fn init(data: []u64, degree: usize) errors.Error!PolyView {
        if (degree == 0 or data.len < degree) return error.InvalidArgument;
        return .{ .data = data[0..degree], .degree = degree };
    }

    pub fn slice(self: PolyView) []u64 {
        return self.data;
    }
};

pub const RnsView = struct {
    data: []u64,
    degree: usize,
    base_size: usize,

    /// Splits `data` into `data.len / degree` equal coefficient rows.
    pub fn init(data: []u64, degree: usize) errors.Error!RnsView {
        if (degree == 0 or data.len == 0 or data.len % degree != 0) {
            return error.InvalidArgument;
        }
        return .{ .data = data, .degree = degree, .base_size = data.len / degree };
    }

    /// Uses the first `base_size * degree` coefficients of `data`.
    pub fn initWithBase(data: []u64, degree: usize, base_size: usize) errors.Error!RnsView {
        if (degree == 0 or base_size == 0) return error.InvalidArgument;
        if (base_size > data.len / degree) return error.InvalidArgument;
        return .{ .data = data[0 .. degree * base_size], .degree = degree, .base_size = base_size };
    }

    pub fn poly(self: RnsView, index: usize) []u64 {
        std.debug.assert(index < self.base_size);
        return self.data[index * self.degree ..][0..self.degree];
    }

    pub fn constPoly(self: RnsView, index: usize) []const u64 {
        std.debug.assert(index < self.base_size);
        return self.data[index * self.degree ..][0..self.degree];
    }
};

test "RnsView slices" {
    var data: [6]u64 = .{ 1, 2, 3, 4, 5, 6 };
    const v = try RnsView.init(&data, 3);
    try std.testing.expectEqual(@as(usize, 2), v.base_size);
    try std.testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, v.poly(0));
    try std.testing.expectEqualSlices(u64, &.{ 4, 5, 6 }, v.poly(1));
    try std.testing.expectError(error.InvalidArgument, RnsView.init(&data, 4));
}

test "PolyView borrows a prefix" {
    var data: [4]u64 = .{ 9, 8, 7, 6 };
    const v = try PolyView.init(&data, 3);
    try std.testing.expectEqualSlices(u64, &.{ 9, 8, 7 }, v.slice());
}
