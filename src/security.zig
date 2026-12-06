//! Security-level tables from Microsoft SEAL 4.7.3
//! (`native/src/seal/util/hestdparms.h`). The secret key is ternary, so these
//! are the `*_tc` (classical) tables.

const std = @import("std");

/// Standard security level, mirroring `seal::sec_level_type`.
pub const SecLevel = enum { none, tc128, tc192, tc256 };

/// Returns the largest coefficient-modulus bit count that meets `level` for
/// `poly_modulus_degree`. `none` disables the check, and degrees missing from
/// the SEAL table return 0 (as in SEAL).
pub fn maxBitCount(poly_modulus_degree: usize, level: SecLevel) usize {
    return switch (level) {
        .none => std.math.maxInt(usize),
        .tc128 => switch (poly_modulus_degree) {
            1024 => 27,
            2048 => 54,
            4096 => 109,
            8192 => 218,
            16384 => 438,
            32768 => 881,
            else => 0,
        },
        .tc192 => switch (poly_modulus_degree) {
            1024 => 19,
            2048 => 37,
            4096 => 75,
            8192 => 152,
            16384 => 305,
            32768 => 611,
            else => 0,
        },
        .tc256 => switch (poly_modulus_degree) {
            1024 => 14,
            2048 => 29,
            4096 => 58,
            8192 => 118,
            16384 => 237,
            32768 => 476,
            else => 0,
        },
    };
}

test "maxBitCount matches SEAL 4.7.3 hestdparms.h" {
    // Ternary secret; 128 bits classical security.
    try std.testing.expectEqual(@as(usize, 27), maxBitCount(1024, .tc128));
    try std.testing.expectEqual(@as(usize, 54), maxBitCount(2048, .tc128));
    try std.testing.expectEqual(@as(usize, 109), maxBitCount(4096, .tc128));
    try std.testing.expectEqual(@as(usize, 218), maxBitCount(8192, .tc128));
    try std.testing.expectEqual(@as(usize, 438), maxBitCount(16384, .tc128));
    try std.testing.expectEqual(@as(usize, 881), maxBitCount(32768, .tc128));

    // Ternary secret; 192 bits classical security.
    try std.testing.expectEqual(@as(usize, 19), maxBitCount(1024, .tc192));
    try std.testing.expectEqual(@as(usize, 37), maxBitCount(2048, .tc192));
    try std.testing.expectEqual(@as(usize, 75), maxBitCount(4096, .tc192));
    try std.testing.expectEqual(@as(usize, 152), maxBitCount(8192, .tc192));
    try std.testing.expectEqual(@as(usize, 305), maxBitCount(16384, .tc192));
    try std.testing.expectEqual(@as(usize, 611), maxBitCount(32768, .tc192));

    // Ternary secret; 256 bits classical security.
    try std.testing.expectEqual(@as(usize, 14), maxBitCount(1024, .tc256));
    try std.testing.expectEqual(@as(usize, 29), maxBitCount(2048, .tc256));
    try std.testing.expectEqual(@as(usize, 58), maxBitCount(4096, .tc256));
    try std.testing.expectEqual(@as(usize, 118), maxBitCount(8192, .tc256));
    try std.testing.expectEqual(@as(usize, 237), maxBitCount(16384, .tc256));
    try std.testing.expectEqual(@as(usize, 476), maxBitCount(32768, .tc256));
}

test "maxBitCount handles none and unknown degrees" {
    try std.testing.expectEqual(std.math.maxInt(usize), maxBitCount(4096, .none));
    try std.testing.expectEqual(@as(usize, 0), maxBitCount(65536, .tc128));
    try std.testing.expectEqual(@as(usize, 0), maxBitCount(12345, .tc256));
}
