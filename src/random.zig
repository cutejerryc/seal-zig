//! SEAL's Blake2xb PRNG. The byte stream is BLAKE2xb with a 64-byte key and a
//! 4096-byte refill buffer; the refill input is the little-endian `counter`.

const std = @import("std");

pub const Seed = [8]u64;
pub const prng_seed_byte_count = 64;
pub const buffer_size = 4096;

pub const PrngType = enum(u8) { unknown = 0, blake2xb = 1, shake256 = 2 };

/// A byte-for-byte match of `seal::Blake2xbPRNG` for a fixed seed.
pub const Blake2xbPrng = struct {
    seed: Seed,
    counter: u64 = 0,
    buffer: [buffer_size]u8 = undefined,
    buffer_pos: usize = buffer_size,

    pub fn init(seed: Seed) Blake2xbPrng {
        return .{ .seed = seed };
    }

    fn refill(self: *Blake2xbPrng) void {
        var seed_bytes: [prng_seed_byte_count]u8 = undefined;
        for (self.seed, 0..) |word, i| {
            std.mem.writeInt(u64, seed_bytes[i * 8 ..][0..8], word, .little);
        }

        var counter_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &counter_bytes, self.counter, .little);

        blake2xb(&self.buffer, &counter_bytes, &seed_bytes);
        self.counter += 1;
        self.buffer_pos = 0;
    }

    pub fn fill(self: *Blake2xbPrng, out: []u8) void {
        var written: usize = 0;
        while (written < out.len) {
            if (self.buffer_pos == buffer_size) self.refill();
            const available = buffer_size - self.buffer_pos;
            const take = @min(available, out.len - written);
            @memcpy(out[written..][0..take], self.buffer[self.buffer_pos..][0..take]);
            self.buffer_pos += take;
            written += take;
        }
    }

    pub fn nextU64(self: *Blake2xbPrng) u64 {
        var bytes: [8]u8 = undefined;
        self.fill(&bytes);
        return std.mem.readInt(u64, &bytes, .little);
    }
};

const iv = [8]u64{
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
};

const sigma = [12][16]u8{
    .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    .{ 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    .{ 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    .{ 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    .{ 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    .{ 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    .{ 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    .{ 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    .{ 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    .{ 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
    .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    .{ 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
};

const Blake2bState = struct {
    h: [8]u64,
    t: [2]u64,
    f: [2]u64,
    buf: [128]u8,
    buf_len: usize,

    fn initParam(
        digest_length: u8,
        key_length: u8,
        fanout: u8,
        depth: u8,
        leaf_length: u32,
        node_offset: u32,
        xof_length: u32,
        node_depth: u8,
        inner_length: u8,
    ) Blake2bState {
        var state = Blake2bState{
            .h = iv,
            .t = .{ 0, 0 },
            .f = .{ 0, 0 },
            .buf = undefined,
            .buf_len = 0,
        };
        state.h[0] ^= @as(u64, digest_length) |
            (@as(u64, key_length) << 8) |
            (@as(u64, fanout) << 16) |
            (@as(u64, depth) << 24) |
            (@as(u64, leaf_length) << 32);
        state.h[1] ^= @as(u64, node_offset) | (@as(u64, xof_length) << 32);
        state.h[2] ^= @as(u64, node_depth) | (@as(u64, inner_length) << 8);
        return state;
    }

    fn incrementCounter(self: *Blake2bState, inc: u64) void {
        self.t[0] +%= inc;
        self.t[1] +%= @intFromBool(self.t[0] < inc);
    }

    fn g(m: *const [16]u64, v: *[16]u64, a: usize, b: usize, c: usize, d: usize, x: u8, y: u8) void {
        v[a] = v[a] +% v[b] +% m[x];
        v[d] = std.math.rotr(u64, v[d] ^ v[a], 32);
        v[c] = v[c] +% v[d];
        v[b] = std.math.rotr(u64, v[b] ^ v[c], 24);
        v[a] = v[a] +% v[b] +% m[y];
        v[d] = std.math.rotr(u64, v[d] ^ v[a], 16);
        v[c] = v[c] +% v[d];
        v[b] = std.math.rotr(u64, v[b] ^ v[c], 63);
    }

    fn compress(self: *Blake2bState, block: *const [128]u8) void {
        var m: [16]u64 = undefined;
        for (0..16) |i| {
            m[i] = std.mem.readInt(u64, block[i * 8 ..][0..8], .little);
        }

        var v: [16]u64 = undefined;
        v[0..8].* = self.h;
        v[8..16].* = .{
            iv[0], iv[1], iv[2], iv[3],
            iv[4], iv[5], iv[6], iv[7],
        };
        v[12] ^= self.t[0];
        v[13] ^= self.t[1];
        v[14] ^= self.f[0];
        v[15] ^= self.f[1];

        for (sigma) |s| {
            g(&m, &v, 0, 4, 8, 12, s[0], s[1]);
            g(&m, &v, 1, 5, 9, 13, s[2], s[3]);
            g(&m, &v, 2, 6, 10, 14, s[4], s[5]);
            g(&m, &v, 3, 7, 11, 15, s[6], s[7]);
            g(&m, &v, 0, 5, 10, 15, s[8], s[9]);
            g(&m, &v, 1, 6, 11, 12, s[10], s[11]);
            g(&m, &v, 2, 7, 8, 13, s[12], s[13]);
            g(&m, &v, 3, 4, 9, 14, s[14], s[15]);
        }

        for (0..8) |i| {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn update(self: *Blake2bState, input: []const u8) void {
        if (input.len == 0) return;

        var in = input;
        const left = self.buf_len;
        const fill = 128 - left;
        if (in.len > fill) {
            self.buf_len = 0;
            @memcpy(self.buf[left..][0..fill], in[0..fill]);
            self.incrementCounter(128);
            self.compress(&self.buf);
            in = in[fill..];
            while (in.len > 128) {
                self.incrementCounter(128);
                self.compress(in[0..128]);
                in = in[128..];
            }
        }
        @memcpy(self.buf[self.buf_len..][0..in.len], in);
        self.buf_len += in.len;
    }

    fn final(self: *Blake2bState, out: *[64]u8) void {
        self.incrementCounter(@intCast(self.buf_len));
        self.f[0] = std.math.maxInt(u64);
        @memset(self.buf[self.buf_len..], 0);
        self.compress(&self.buf);
        for (0..8) |i| {
            std.mem.writeInt(u64, out[i * 8 ..][0..8], self.h[i], .little);
        }
    }
};

/// BLAKE2xb, keyed, arbitrary output length. This is the subset SEAL needs:
/// 64-byte key, output length 4096, input is an 8-byte counter.
pub fn blake2xb(out: []u8, input: []const u8, key: []const u8) void {
    std.debug.assert(out.len > 0);
    std.debug.assert(key.len <= 64);

    var root = Blake2bState.initParam(64, @intCast(key.len), 1, 1, 0, 0, @intCast(out.len), 0, 0);
    if (key.len > 0) {
        var key_block: [128]u8 = undefined;
        @memset(&key_block, 0);
        @memcpy(key_block[0..key.len], key);
        root.update(&key_block);
    }
    root.update(input);

    var root_digest: [64]u8 = undefined;
    root.final(&root_digest);

    var offset: usize = 0;
    var node: u32 = 0;
    while (offset < out.len) : (node += 1) {
        const block_size = @min(@as(usize, 64), out.len - offset);
        var child = Blake2bState.initParam(
            @intCast(block_size),
            0,
            0,
            0,
            64,
            node,
            @intCast(out.len),
            0,
            64,
        );
        child.update(&root_digest);
        var child_digest: [64]u8 = undefined;
        child.final(&child_digest);
        @memcpy(out[offset..][0..block_size], child_digest[0..block_size]);
        offset += block_size;
    }
}

test "Blake2xb is deterministic and seed-sensitive" {
    const seed: Seed = .{
        0x0123456789abcdef,
        0xfedcba9876543210,
        0x1111111111111111,
        0x2222222222222222,
        0x3333333333333333,
        0x4444444444444444,
        0x5555555555555555,
        0x6666666666666666,
    };
    var a = Blake2xbPrng.init(seed);
    var b = Blake2xbPrng.init(seed);
    var out_a: [32]u8 = undefined;
    var out_b: [32]u8 = undefined;
    a.fill(&out_a);
    b.fill(&out_b);
    try std.testing.expectEqualSlices(u8, &out_a, &out_b);

    var c = Blake2xbPrng.init(.{ 0, 0, 0, 0, 0, 0, 0, 0 });
    var out_c: [32]u8 = undefined;
    c.fill(&out_c);
    try std.testing.expect(!std.mem.eql(u8, &out_a, &out_c));
}

test "Blake2xb PRNG matches the SEAL KAT prefix" {
    const seed: Seed = .{
        0x0123456789abcdef,
        0xfedcba9876543210,
        0x1111111111111111,
        0x2222222222222222,
        0x3333333333333333,
        0x4444444444444444,
        0x5555555555555555,
        0x6666666666666666,
    };
    var prng = Blake2xbPrng.init(seed);
    var prefix: [128]u8 = undefined;
    prng.fill(&prefix);
    try std.testing.expectEqualSlices(u8, &.{
        0x5a, 0x15, 0x0d, 0xb8, 0xa6, 0x06, 0xf3, 0x25,
        0x61, 0x4c, 0xef, 0x1e, 0x34, 0xa8, 0x2a, 0x71,
        0xae, 0x6e, 0x9c, 0x9e, 0x6e, 0xa0, 0x5e, 0x2e,
        0xfd, 0x51, 0x73, 0x4b, 0x6a, 0xcb, 0x1f, 0x4a,
    }, prefix[0..32]);
}
