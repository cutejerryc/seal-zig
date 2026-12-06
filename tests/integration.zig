const std = @import("std");
const seal = @import("seal");
const kat = @import("kat/loader.zig");

test "integration harness is wired" {
    try std.testing.expect(true);
}

test "P1 KAT parses" {
    var raw = try kat.load(std.testing.allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    try std.testing.expectEqualStrings("61cc4c779e4fac2ef13f8d3daab716298d345e2e", raw.seal_commit);
    try std.testing.expectEqual(@as(usize, 2048), raw.poly_modulus_degree);
    try std.testing.expectEqual(@as(usize, 2), raw.coeff_modulus.len);
    try std.testing.expectEqual(@as(usize, 4), raw.parms_id.len);
    try std.testing.expectEqual(@as(usize, 2048), raw.ntt_input.len);
    try std.testing.expectEqual(@as(usize, 2048), raw.ntt_output.len);
}

test "NTT matches SEAL KAT" {
    var raw = try kat.load(std.testing.allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    var tables = try seal.core.ntt.NttTables.init(
        std.testing.allocator,
        raw.ntt_modulus,
        raw.poly_modulus_degree,
    );
    defer tables.deinit();

    const actual = try std.testing.allocator.dupe(u64, raw.ntt_input);
    defer std.testing.allocator.free(actual);

    seal.core.ntt.forward(&tables, actual);
    try std.testing.expectEqualSlices(u64, raw.ntt_output, actual);
}

test {
    _ = @import("rnstool_kat.zig");
}
