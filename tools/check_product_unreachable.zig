const std = @import("std");
const common = @import("check_common.zig");

// In ReleaseFast, `catch unreachable` and `orelse unreachable` are undefined
// behavior rather than panics. Past smoke flakes stayed undiagnosable because
// failures limped into later proofs (bbacd8a6, a4674c83, ce7bf8a2, 2cb237de).
// Product and proof code must propagate errors or pin genuine invariants with
// impossibleByInvariant / impossibleByInvariantError / bootProofFailure /
// benchStepFailure. Test blocks, *_test.zig / *tests.zig files, and the
// benchmark harness may keep plain unreachable.

const SOURCE_DIRS = [_][]const u8{ "src", "tools" };
const IGNORED_DIRS = [_][]const u8{ ".zig-cache", "zig-cache", "zig-out", "build" };

const FORBIDDEN_ZERO_PREFIXES = [_][]const u8{
    "src/native/session/proofs/",
    "src/native/platform/recovery_environment.zig",
    "src/native/sync/device_graph.zig",
    "src/kernel/boot/benchmark/",
};

// Per-file budgets freeze remaining debt. A path absent from this table has
// budget 0. Shrink a budget when converting a site; never raise one without a
// new historical incident that justifies leaving ReleaseFast UB in place.
const FILE_BUDGETS = [_]struct { path: []const u8, max: usize }{
    .{ .path = "src/arch/cache_policy.zig", .max = 1 },
    .{ .path = "src/arch/sparse_physical_map.zig", .max = 1 },
    .{ .path = "src/kernel/drivers/intel_i225_hw.zig", .max = 2 },
    .{ .path = "src/kernel/drivers/nvme_pipeline.zig", .max = 1 },
    .{ .path = "src/kernel/drivers/xhci_hw.zig", .max = 3 },
    .{ .path = "src/kernel/interrupts/isr.zig", .max = 1 },
    .{ .path = "src/kernel/memory/firmware_memory_map.zig", .max = 3 },
    .{ .path = "src/kernel/memory/kernel_physical_mapper.zig", .max = 3 },
    .{ .path = "src/kernel/memory/paging64.zig", .max = 2 },
    .{ .path = "src/kernel/smp.zig", .max = 6 },
    .{ .path = "src/kernel/smp/cache_rendezvous.zig", .max = 1 },
    .{ .path = "src/native/core/noise_xx.zig", .max = 1 },
    .{ .path = "src/native/core/text_layout.zig", .max = 1 },
    .{ .path = "src/native/core/unicode.zig", .max = 1 },
    .{ .path = "src/native/kernel_api/syscall_broker.zig", .max = 8 },
    .{ .path = "src/native/platform/secret_sealing.zig", .max = 4 },
    .{ .path = "src/native/platform/secure_secret_store.zig", .max = 3 },
    .{ .path = "src/native/services/document_operation_worker.zig", .max = 2 },
    .{ .path = "src/native/services/identity_owner.zig", .max = 3 },
    .{ .path = "src/native/session/clipboard_sessions.zig", .max = 3 },
    .{ .path = "src/native/session/document_launcher.zig", .max = 3 },
    .{ .path = "src/native/session/session_manager_boot_flow.zig", .max = 3 },
    .{ .path = "src/native/session/session_manager_contexts.zig", .max = 2 },
    .{ .path = "src/native/storage/workspace/index.zig", .max = 1 },
    .{ .path = "src/native/sync/peer_admission.zig", .max = 2 },
    .{ .path = "src/native/sync/peer_attestation.zig", .max = 2 },
    .{ .path = "src/native/task/embedded_file.zig", .max = 5 },
    .{ .path = "src/native/task/userspace_executor.zig", .max = 2 },
    .{ .path = "src/tools/zigos_sign.zig", .max = 1 },
    .{ .path = "src/userspace/clipboard_client.zig", .max = 1 },
    .{ .path = "src/userspace/document_editor.zig", .max = 1 },
    .{ .path = "src/userspace/launcher_client.zig", .max = 4 },
    .{ .path = "tools/host/fat.zig", .max = 2 },
};

const FIX_HINT =
    \\ReleaseFast treats `catch unreachable` / `orelse unreachable` as undefined behavior.
    \\Propagate the error, or pin a genuine invariant with impossibleByInvariant,
    \\impossibleByInvariantError, bootProofFailure, or benchStepFailure.
;

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();

    var errors = std.ArrayList([]const u8).empty;
    var sources = std.StringHashMap(void).init(allocator);
    for (SOURCE_DIRS) |dir| try collectZigSources(allocator, io, dir, &sources);

    var counts = std.StringHashMap(usize).init(allocator);
    var source_it = sources.iterator();
    while (source_it.next()) |entry| {
        const path = entry.key_ptr.*;
        if (isExemptPath(path)) continue;
        const source = try common.readFileAlloc(allocator, io, path, common.source_file_max_bytes);
        const count = countProductUnreachable(source);
        if (count == 0) continue;
        try counts.put(path, count);
    }

    for (FORBIDDEN_ZERO_PREFIXES) |prefix| {
        var it = counts.iterator();
        while (it.next()) |entry| {
            if (!pathMatchesPrefix(entry.key_ptr.*, prefix)) continue;
            try common.addError(
                &errors,
                allocator,
                "{s}: {d} product-path catch/orelse unreachable site(s); this surface must stay at zero. {s}",
                .{ entry.key_ptr.*, entry.value_ptr.*, FIX_HINT },
            );
        }
    }

    var budget_hits = std.StringHashMap(void).init(allocator);
    for (FILE_BUDGETS) |budget| {
        try budget_hits.put(budget.path, {});
        const count = counts.get(budget.path) orelse 0;
        if (count > budget.max) {
            try common.addError(
                &errors,
                allocator,
                "{s}: {d} product-path catch/orelse unreachable site(s); budget is {d}. {s}",
                .{ budget.path, count, budget.max, FIX_HINT },
            );
        }
    }

    var count_it = counts.iterator();
    while (count_it.next()) |entry| {
        if (budget_hits.contains(entry.key_ptr.*)) continue;
        if (isForbiddenZeroPath(entry.key_ptr.*)) continue;
        try common.addError(
            &errors,
            allocator,
            "{s}: {d} product-path catch/orelse unreachable site(s); this file has no debt budget. {s}",
            .{ entry.key_ptr.*, entry.value_ptr.*, FIX_HINT },
        );
    }

    for (FILE_BUDGETS) |budget| {
        const count = counts.get(budget.path) orelse 0;
        if (count < budget.max) {
            try common.addError(
                &errors,
                allocator,
                "{s}: budget is {d} but only {d} site(s) remain; lower FILE_BUDGETS in tools/check_product_unreachable.zig.",
                .{ budget.path, budget.max, count },
            );
        }
    }

    if (errors.items.len > 0) {
        common.printErrors(errors.items);
        std.process.exit(1);
    }

    var total: usize = 0;
    var budgets_used: usize = 0;
    for (FILE_BUDGETS) |budget| {
        const count = counts.get(budget.path) orelse 0;
        total += count;
        if (count != 0) budgets_used += 1;
    }
    try common.printStdout(
        io,
        "Product unreachable OK: {d} frozen site(s) across {d} budgeted file(s); cleaned surfaces stay at zero\n",
        .{ total, budgets_used },
    );
}

fn isExemptPath(path: []const u8) bool {
    if (std.mem.eql(u8, path, "tools/check_product_unreachable.zig")) return true;
    if (std.mem.endsWith(u8, path, "_test.zig")) return true;
    if (std.mem.endsWith(u8, path, "tests.zig")) return true;
    if (std.mem.indexOf(u8, path, "/benchmark/") != null) return true;
    if (std.mem.startsWith(u8, path, "tools/benchmark_")) return true;
    return false;
}

fn isForbiddenZeroPath(path: []const u8) bool {
    for (FORBIDDEN_ZERO_PREFIXES) |prefix| {
        if (pathMatchesPrefix(path, prefix)) return true;
    }
    return false;
}

fn pathMatchesPrefix(path: []const u8, prefix: []const u8) bool {
    if (std.mem.endsWith(u8, prefix, ".zig")) return std.mem.eql(u8, path, prefix);
    return std.mem.startsWith(u8, path, prefix);
}

fn countProductUnreachable(source: []const u8) usize {
    var count: usize = 0;
    var in_test = false;
    var depth: i32 = 0;
    var test_depth: i32 = 0;
    var lines = std.mem.splitScalar(u8, source, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trimStart(u8, line, " \t");
        if (!in_test and std.mem.startsWith(u8, trimmed, "test \"")) {
            in_test = true;
            test_depth = depth;
        }
        if (!in_test and lineHasProductUnreachable(line)) count += 1;
        depth += @as(i32, @intCast(std.mem.count(u8, line, "{"))) - @as(i32, @intCast(std.mem.count(u8, line, "}")));
        if (in_test and depth <= test_depth) in_test = false;
    }
    return count;
}

fn lineHasProductUnreachable(line: []const u8) bool {
    return std.mem.indexOf(u8, line, "catch unreachable") != null or
        std.mem.indexOf(u8, line, "orelse unreachable") != null;
}

fn collectZigSources(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    sources: *std.StringHashMap(void),
) !void {
    var dir = try std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true, .follow_symlinks = false });
    defer dir.close(io);

    var iterator = dir.iterate();
    while (try iterator.next(io)) |entry| {
        const child = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ path, entry.name });
        switch (entry.kind) {
            .directory => if (!isIgnoredDir(entry.name)) try collectZigSources(allocator, io, child, sources),
            .file => if (std.mem.endsWith(u8, entry.name, ".zig")) try sources.put(child, {}),
            else => {},
        }
    }
}

fn isIgnoredDir(name: []const u8) bool {
    for (IGNORED_DIRS) |ignored| {
        if (std.mem.eql(u8, name, ignored)) return true;
    }
    return false;
}

test "product unreachable detector skips test blocks and counts product sites" {
    const source =
        \\fn product() void {
        \\    _ = fallible() catch unreachable;
        \\    const value = optional orelse unreachable;
        \\}
        \\
        \\test "fixture" {
        \\    _ = fallible() catch unreachable;
        \\    const value = optional orelse unreachable;
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 2), countProductUnreachable(source));
}

test "product unreachable detector reproduces the boot-evidence failure mode" {
    // bbacd8a6: boot evidence used catch unreachable; ReleaseFast turned faults into UB.
    const boot_evidence_repro =
        \\fn storageCrashRestartProof() void {
        \\    const restored = reloadWorkspace() catch unreachable;
        \\    _ = restored;
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), countProductUnreachable(boot_evidence_repro));
}

test "forbidden proof prefix matching" {
    try std.testing.expect(pathMatchesPrefix("src/native/session/proofs/tpm2_quote_proof.zig", "src/native/session/proofs/"));
    try std.testing.expect(pathMatchesPrefix("src/native/platform/recovery_environment.zig", "src/native/platform/recovery_environment.zig"));
    try std.testing.expect(!pathMatchesPrefix("src/native/platform/secret_sealing.zig", "src/native/session/proofs/"));
}
