const std = @import("std");
const x86 = @import("../../arch/x86.zig");
const smp = @import("../smp.zig");
const random = @import("../../native/core/secure_random.zig");

var generator: random.Generator = .{};
var entropy: HardwareEntropy = .{};
var boot_instance: [16]u8 = @splat(0);

const HardwareEntropy = struct {
    supported: bool = false,
    collector: random.SeedCollector = .{},

    pub fn readWord(_: *HardwareEntropy) ?u64 {
        return x86.rdseed64();
    }
    pub fn pause(_: *HardwareEntropy) void {
        asm volatile ("pause");
    }
    pub fn readSeed(self: *HardwareEntropy, out: *random.Seed) random.Error!void {
        if (!self.supported) return error.Unsupported;
        try self.collector.collect(self, out);
    }
};

// Boot initializes this once on the BSP, before it publishes its CPU identity
// or starts APs, and before interrupts or user services can consume it.
pub fn initialize(rdseed_supported: bool) random.Error!void {
    if (generator.initialized) return error.AlreadyInitialized;
    entropy.supported = rdseed_supported;
    try generator.initialize(&entropy);
    try fillWithInterruptsDisabled(&boot_instance);
}

// Disabling interrupts serializes callers on one CPU only, so the generator
// belongs to the BSP runtime owner; reject any other CPU. Requests are <=4 KiB.
pub fn fill(out: []u8) random.Error!void {
    if (!smp.isRuntimeOwner()) @panic("kernel random requires the BSP runtime owner");
    try fillWithInterruptsDisabled(out);
}

// Keep interrupt handlers from consuming or reseeding the same state while a
// request is in progress.
fn fillWithInterruptsDisabled(out: []u8) random.Error!void {
    const interrupts_enabled = x86.interruptsEnabled();
    asm volatile ("cli" ::: .{ .memory = true });
    defer if (interrupts_enabled) asm volatile ("sti" ::: .{ .memory = true });
    try generator.fill(&entropy, out);
}

// Public correlation identifier; neither the seed nor secret generator state.
pub fn bootInstanceId() [16]u8 {
    std.debug.assert(generator.initialized);
    return boot_instance;
}
