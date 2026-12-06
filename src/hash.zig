//! SEAL `util/hash.h` equivalent. `parms_id` is a 32-byte BLAKE2b-256 digest
//! over the little-endian `u64` word sequence
//! `[scheme, poly_modulus_degree, coeff_moduli..., plain_modulus]`.

const std = @import("std");

pub const ParmsId = [4]u64;

pub fn blake2b256(data: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.blake2.Blake2b256.hash(data, &out, .{});
    return out;
}

pub fn parmsId(words: []const u64) ParmsId {
    var hasher = std.crypto.hash.blake2.Blake2b256.init(.{});
    var word_bytes: [8]u8 = undefined;
    for (words) |word| {
        std.mem.writeInt(u64, &word_bytes, word, .little);
        hasher.update(&word_bytes);
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);

    var id: ParmsId = undefined;
    for (0..4) |i| {
        id[i] = std.mem.readInt(u64, digest[i * 8 ..][0..8], .little);
    }
    // SEAL reserves the all-zero block for "not in NTT form".
    std.debug.assert(!std.mem.allEqual(u64, &id, 0));
    return id;
}

test "Blake2b-256 test vector" {
    const d = blake2b256("abc");
    try std.testing.expectEqualSlices(u8, &.{
        0xbd, 0xdd, 0x81, 0x3c, 0x63, 0x42, 0x39, 0x72,
        0x31, 0x71, 0xef, 0x3f, 0xee, 0x98, 0x57, 0x9b,
        0x94, 0x96, 0x4e, 0x3b, 0xb1, 0xcb, 0x3e, 0x42,
        0x72, 0x62, 0xc8, 0xc0, 0x68, 0xd5, 0x23, 0x19,
    }, &d);
}

test "parmsId hashes little-endian u64 words" {
    // BFV(1), N=2048, plain=65537, interpreted as LE words then BLAKE2b-256.
    const id = parmsId(&.{ 1, 2048, 65537 });
    try std.testing.expectEqualSlices(u64, &.{
        0xa718067b41859489,
        0xff8d37e28e9ed6ba,
        0xd882d65ef2566b54,
        0xc8a3e7b6012a427b,
    }, &id);
}
