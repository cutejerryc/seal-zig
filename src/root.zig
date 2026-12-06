//! Public entry point of the `seal` module. Only types and functions intended
//! for downstream users are re-exported here; internal modules stay private.

pub const errors = @import("errors.zig");
pub const limits = @import("limits.zig");
pub const common = @import("common.zig");
pub const security = @import("security.zig");
pub const hash = @import("hash.zig");
pub const random = @import("random.zig");

test {
    // Pull the imported modules' tests into the `zig build test` run.
    @import("std").testing.refAllDecls(@This());
}
