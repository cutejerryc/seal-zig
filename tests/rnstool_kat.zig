const std = @import("std");
const seal = @import("seal");

fn jsonHexU64(obj: std.json.ObjectMap, name: []const u8) !u64 {
    const value = obj.get(name) orelse return error.InvalidArgument;
    return switch (value) {
        .string => |s| std.fmt.parseInt(u64, s, 16),
        else => error.InvalidArgument,
    };
}

fn jsonHexArray(allocator: std.mem.Allocator, obj: std.json.ObjectMap, name: []const u8) ![]u64 {
    const value = obj.get(name) orelse return error.InvalidArgument;
    const items = switch (value) {
        .array => |a| a.items,
        else => return error.InvalidArgument,
    };
    const out = try allocator.alloc(u64, items.len);
    errdefer allocator.free(out);
    for (items, 0..) |item, i| {
        out[i] = switch (item) {
            .string => |s| try std.fmt.parseInt(u64, s, 16),
            else => return error.InvalidArgument,
        };
    }
    return out;
}

test "RNSTool matches SEAL 4.7.3 vectors" {
    const allocator = std.testing.allocator;
    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        @embedFile("kat/rnstool_p1.json"),
        .{},
    );
    defer parsed.deinit();
    const obj = parsed.value.object;

    const degree: usize = @intCast(try jsonHexU64(obj, "poly_modulus_degree"));
    const plain = try jsonHexU64(obj, "plain_modulus");
    const base_q = try jsonHexArray(allocator, obj, "base_q");
    defer allocator.free(base_q);

    var tool = try seal.core.rnstool.RnsTool.init(allocator, degree, base_q, plain);
    defer tool.deinit();

    try std.testing.expectEqual(try jsonHexU64(obj, "m_sk"), tool.m_sk);
    try std.testing.expectEqual(try jsonHexU64(obj, "gamma"), tool.gamma);
    try std.testing.expectEqual(try jsonHexU64(obj, "q_last_mod_t"), tool.q_last_mod_t);
    {
        const expected = try jsonHexArray(allocator, obj, "base_B");
        defer allocator.free(expected);
        try std.testing.expectEqualSlices(u64, expected, tool.base_B.moduli);
    }
    {
        const expected = try jsonHexArray(allocator, obj, "base_Bsk");
        defer allocator.free(expected);
        try std.testing.expectEqualSlices(u64, expected, tool.base_Bsk.moduli);
    }
    {
        const expected = try jsonHexArray(allocator, obj, "base_Bsk_m_tilde");
        defer allocator.free(expected);
        try std.testing.expectEqualSlices(u64, expected, tool.base_Bsk_m_tilde.moduli);
    }

    const q_size = tool.base_q.size();
    const bsk_size = tool.base_Bsk.size();
    const bsk_m_tilde_size = tool.base_Bsk_m_tilde.size();

    {
        const input = try jsonHexArray(allocator, obj, "fastbconv_sk_in");
        defer allocator.free(input);
        const expected = try jsonHexArray(allocator, obj, "fastbconv_sk_out");
        defer allocator.free(expected);
        const output = try allocator.alloc(u64, q_size * degree);
        defer allocator.free(output);
        tool.fastbconvSk(
            try seal.core.views.RnsView.init(input, degree),
            try seal.core.views.RnsView.init(output, degree),
        );
        try std.testing.expectEqualSlices(u64, expected, output);
    }

    {
        const input = try jsonHexArray(allocator, obj, "sm_mrq_in");
        defer allocator.free(input);
        const expected = try jsonHexArray(allocator, obj, "sm_mrq_out");
        defer allocator.free(expected);
        const output = try allocator.alloc(u64, bsk_size * degree);
        defer allocator.free(output);
        tool.smMrq(
            try seal.core.views.RnsView.init(input, degree),
            try seal.core.views.RnsView.init(output, degree),
            false,
        );
        try std.testing.expectEqualSlices(u64, expected, output);
    }

    {
        const input = try jsonHexArray(allocator, obj, "fast_floor_in");
        defer allocator.free(input);
        const expected = try jsonHexArray(allocator, obj, "fast_floor_out");
        defer allocator.free(expected);
        const output = try allocator.alloc(u64, bsk_size * degree);
        defer allocator.free(output);
        tool.fastFloor(
            try seal.core.views.RnsView.init(input, degree),
            try seal.core.views.RnsView.init(output, degree),
        );
        try std.testing.expectEqualSlices(u64, expected, output);
    }

    {
        const input = try jsonHexArray(allocator, obj, "fastbconv_m_tilde_in");
        defer allocator.free(input);
        const expected = try jsonHexArray(allocator, obj, "fastbconv_m_tilde_out");
        defer allocator.free(expected);
        const output = try allocator.alloc(u64, bsk_m_tilde_size * degree);
        defer allocator.free(output);
        tool.fastbconvMTilde(
            try seal.core.views.RnsView.init(input, degree),
            try seal.core.views.RnsView.init(output, degree),
        );
        try std.testing.expectEqualSlices(u64, expected, output);
    }

    {
        const input = try jsonHexArray(allocator, obj, "fastbconv_m_tilde_sm_mrq_in");
        defer allocator.free(input);
        const expected = try jsonHexArray(allocator, obj, "fastbconv_m_tilde_sm_mrq_out");
        defer allocator.free(expected);
        const expected_lazy = try jsonHexArray(allocator, obj, "fastbconv_m_tilde_sm_mrq_lazy");
        defer allocator.free(expected_lazy);
        const output = try allocator.alloc(u64, bsk_size * degree);
        defer allocator.free(output);
        const lazy = try allocator.alloc(u64, bsk_size * degree);
        defer allocator.free(lazy);
        tool.fastbconvMTildeSmMrq(
            try seal.core.views.RnsView.init(input, degree),
            try seal.core.views.RnsView.init(output, degree),
            false,
        );
        tool.fastbconvMTildeSmMrq(
            try seal.core.views.RnsView.init(input, degree),
            try seal.core.views.RnsView.init(lazy, degree),
            true,
        );
        try std.testing.expectEqualSlices(u64, expected, output);
        try std.testing.expectEqualSlices(u64, expected_lazy, lazy);
    }

    {
        const input = try jsonHexArray(allocator, obj, "divide_and_round_in");
        defer allocator.free(input);
        const expected = try jsonHexArray(allocator, obj, "divide_and_round_out");
        defer allocator.free(expected);
        const output = try allocator.alloc(u64, (q_size - 1) * degree);
        defer allocator.free(output);
        tool.divideAndRoundQLast(
            try seal.core.views.RnsView.init(input, degree),
            try seal.core.views.RnsView.init(output, degree),
        );
        try std.testing.expectEqualSlices(u64, expected, output);
    }

    {
        const input = try jsonHexArray(allocator, obj, "decrypt_scale_in");
        defer allocator.free(input);
        const expected = try jsonHexArray(allocator, obj, "decrypt_scale_out");
        defer allocator.free(expected);
        const output = try allocator.alloc(u64, degree);
        defer allocator.free(output);
        tool.decryptScaleAndRound(
            try seal.core.views.RnsView.init(input, degree),
            try seal.core.views.PolyView.init(output, degree),
        );
        try std.testing.expectEqualSlices(u64, expected, output);
    }

    {
        const input_q_original = try jsonHexArray(allocator, obj, "inverse_ntt_q_in");
        defer allocator.free(input_q_original);
        const input_bsk_original = try jsonHexArray(allocator, obj, "inverse_ntt_bsk_in");
        defer allocator.free(input_bsk_original);
        const expected = try jsonHexArray(allocator, obj, "inverse_ntt_out");
        defer allocator.free(expected);
        const expected_q_after = try jsonHexArray(allocator, obj, "inverse_ntt_q_after");
        defer allocator.free(expected_q_after);
        const expected_bsk_after = try jsonHexArray(allocator, obj, "inverse_ntt_bsk_after");
        defer allocator.free(expected_bsk_after);
        const input_q = try allocator.dupe(u64, input_q_original);
        defer allocator.free(input_q);
        const input_bsk = try allocator.dupe(u64, input_bsk_original);
        defer allocator.free(input_bsk);
        const output = try allocator.alloc(u64, q_size * degree);
        defer allocator.free(output);

        const q_tables = try allocator.alloc(seal.core.ntt.NttTables, q_size);
        var initialized: usize = 0;
        defer {
            for (q_tables[0..initialized]) |*table| table.deinit();
            allocator.free(q_tables);
        }
        for (q_tables, 0..) |*table, i| {
            table.* = try seal.core.ntt.NttTables.init(allocator, tool.base_q.at(i), degree);
            initialized += 1;
        }

        tool.inverseNttMultiplyTFastFloorFastbconvSk(
            try seal.core.views.RnsView.init(input_q, degree),
            try seal.core.views.RnsView.init(input_bsk, degree),
            q_tables,
            false,
            try seal.core.views.RnsView.init(output, degree),
        );
        try std.testing.expectEqualSlices(u64, expected_q_after, input_q);
        try std.testing.expectEqualSlices(u64, expected_bsk_after, input_bsk);
        try std.testing.expectEqualSlices(u64, expected, output);
    }

    {
        const input_q_original = try jsonHexArray(allocator, obj, "inverse_ntt_mont_q_in");
        defer allocator.free(input_q_original);
        const input_bsk_original = try jsonHexArray(allocator, obj, "inverse_ntt_mont_bsk_in");
        defer allocator.free(input_bsk_original);
        const expected = try jsonHexArray(allocator, obj, "inverse_ntt_mont_out");
        defer allocator.free(expected);
        const expected_q_after = try jsonHexArray(allocator, obj, "inverse_ntt_mont_q_after");
        defer allocator.free(expected_q_after);
        const expected_bsk_after = try jsonHexArray(allocator, obj, "inverse_ntt_mont_bsk_after");
        defer allocator.free(expected_bsk_after);
        const input_q = try allocator.dupe(u64, input_q_original);
        defer allocator.free(input_q);
        const input_bsk = try allocator.dupe(u64, input_bsk_original);
        defer allocator.free(input_bsk);
        const output = try allocator.alloc(u64, q_size * degree);
        defer allocator.free(output);

        const q_tables = try allocator.alloc(seal.core.ntt.NttTables, q_size);
        var initialized: usize = 0;
        defer {
            for (q_tables[0..initialized]) |*table| table.deinit();
            allocator.free(q_tables);
        }
        for (q_tables, 0..) |*table, i| {
            table.* = try seal.core.ntt.NttTables.init(allocator, tool.base_q.at(i), degree);
            initialized += 1;
        }

        tool.inverseNttMultiplyTFastFloorFastbconvSk(
            try seal.core.views.RnsView.init(input_q, degree),
            try seal.core.views.RnsView.init(input_bsk, degree),
            q_tables,
            true,
            try seal.core.views.RnsView.init(output, degree),
        );
        try std.testing.expectEqualSlices(u64, expected_q_after, input_q);
        try std.testing.expectEqualSlices(u64, expected_bsk_after, input_bsk);
        try std.testing.expectEqualSlices(u64, expected, output);
    }
}
