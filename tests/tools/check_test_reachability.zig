// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros
//
//! Fails when a `test` block in the source tree is in no test binary.
//!
//! Zig only collects tests from files that semantic analysis reaches, so an
//! `@import` whose result is unused drops the tests of that file without a
//! word. This tool compares the source with the compiled binaries instead of
//! guessing from the imports: the compiler stores the qualified name of each
//! collected test ("context.key_update.test.<name>") in the binary.
//!
//! Arguments, produced by build.zig from the build graph:
//!   --binary <root source> <test binary>   run by the default test step
//!   --root <root source>                   run by another step only
//!
//! A `--root` binary may need libraries this machine lacks, so it is not
//! inspected. It counts for its root file alone, whose tests are always
//! collected, and never for files that the root imports.

const std = @import("std");
const Ast = std.zig.Ast;

const source_dirs = [_][]const u8{ "src", "tests", "examples" };
const max_source_bytes = 16 * 1024 * 1024;
const max_binary_bytes = 1024 * 1024 * 1024;

const Names = std.StringHashMapUnmanaged(void);
const Binary = struct { root: []const u8, names: Names };

const Totals = struct { tests: usize = 0, unreachable_tests: usize = 0, unreachable_files: usize = 0 };

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();

    var binaries: std.ArrayList(Binary) = .empty;
    var other_roots: std.ArrayList([]const u8) = .empty;
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, arena);
    _ = args.next();
    while (args.next()) |flag| {
        const root = try normalized(arena, args.next() orelse return error.MissingArgument);
        if (std.mem.eql(u8, flag, "--root")) {
            try other_roots.append(arena, root);
        } else if (std.mem.eql(u8, flag, "--binary")) {
            const path = args.next() orelse return error.MissingArgument;
            const bytes = try cwd.readFileAlloc(init.io, path, arena, .limited(max_binary_bytes));
            try binaries.append(arena, .{ .root = root, .names = try collectNames(arena, bytes) });
        } else return error.UnknownArgument;
    }
    if (binaries.items.len == 0) return error.NoTestBinaries;

    var totals: Totals = .{};
    for (source_dirs) |dir_name| {
        // `examples` is not part of the published package.
        var dir = cwd.openDir(init.io, dir_name, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer dir.close(init.io);
        var walker = try dir.walk(arena);
        while (try walker.next(init.io)) |entry| {
            if (entry.kind != .file or !std.mem.endsWith(u8, entry.basename, ".zig")) continue;
            const file = try normalized(arena, try std.fs.path.join(arena, &.{ dir_name, entry.path }));
            const source = try cwd.readFileAllocOptions(init.io, file, arena, .limited(max_source_bytes), .of(u8), 0);
            try checkFile(arena, file, source, binaries.items, other_roots.items, &totals);
        }
    }

    if (totals.unreachable_tests != 0) {
        std.debug.print(
            "{d} of {d} tests, in {d} file(s), are in no test binary. Reference each file from a `test` block of a file that is, or give it a test target in build.zig.\n",
            .{ totals.unreachable_tests, totals.tests, totals.unreachable_files },
        );
        std.process.exit(1);
    }
}

fn checkFile(
    arena: std.mem.Allocator,
    file: []const u8,
    source: [:0]const u8,
    binaries: []const Binary,
    other_roots: []const []const u8,
    totals: *Totals,
) !void {
    const tree = try Ast.parse(arena, source, .zig);
    if (tree.errors.len != 0) {
        std.debug.print("{s}: does not parse\n", .{file});
        return error.InvalidSource;
    }

    var missing: std.ArrayList([]const u8) = .empty;
    var found: usize = 0;
    var unnamed: usize = 0;
    for (tree.rootDecls()) |node| {
        if (tree.nodeTag(node) != .test_decl) continue;
        found += 1;
        const symbol = if (tree.nodeData(node).opt_token_and_node[0].unwrap()) |token| switch (tree.tokenTag(token)) {
            .string_literal => try std.fmt.allocPrint(arena, "test.{s}", .{
                try std.zig.string_literal.parseAlloc(arena, tree.tokenSlice(token)),
            }),
            else => try std.fmt.allocPrint(arena, "decltest.{s}", .{tree.tokenSlice(token)}),
        } else blk: {
            defer unnamed += 1;
            break :blk try std.fmt.allocPrint(arena, "test_{d}", .{unnamed});
        };
        if (!try isCollected(arena, file, symbol, binaries, other_roots)) try missing.append(arena, symbol);
    }

    // A test inside a nested container is collected only if that container is
    // analyzed, and its name depends on the nesting. None exist; refuse them
    // rather than let one go unchecked.
    var total: usize = 0;
    for (tree.nodes.items(.tag)) |tag| total += @intFromBool(tag == .test_decl);
    if (total != found) {
        std.debug.print("{s}: has a `test` block inside a nested container, which cannot be checked; move it to file scope\n", .{file});
        return error.NestedTest;
    }

    totals.tests += found;
    if (missing.items.len == 0) return;
    totals.unreachable_tests += missing.items.len;
    totals.unreachable_files += 1;
    std.debug.print("{s}: {d} of {d} tests never run\n", .{ file, missing.items.len, found });
    for (missing.items) |symbol| std.debug.print("    {s}\n", .{symbol});
}

fn isCollected(
    arena: std.mem.Allocator,
    file: []const u8,
    symbol: []const u8,
    binaries: []const Binary,
    other_roots: []const []const u8,
) !bool {
    for (other_roots) |root| if (std.mem.eql(u8, root, file)) return true;
    for (binaries) |binary| {
        const name = try qualifiedName(arena, binary.root, file, symbol) orelse continue;
        if (binary.names.contains(name)) return true;
    }
    return false;
}

/// The name the compiler gives `symbol` of `file` in a module rooted at
/// `root`, or null if `file` is outside that module's directory.
fn qualifiedName(arena: std.mem.Allocator, root: []const u8, file: []const u8, symbol: []const u8) !?[]const u8 {
    const root_dir = std.fs.path.dirnamePosix(root) orelse return null;
    if (file.len <= root_dir.len + 1 or !std.mem.startsWith(u8, file, root_dir) or file[root_dir.len] != '/') return null;
    const module_path = try arena.dupe(u8, file[root_dir.len + 1 .. file.len - ".zig".len]);
    std.mem.replaceScalar(u8, module_path, '/', '.');
    return try std.fmt.allocPrint(arena, "{s}.{s}", .{ module_path, symbol });
}

/// Every NUL-terminated string in `bytes` that has the shape of a qualified
/// test name. Whole names are compared, so "key_update.test.x" is not taken
/// for "context.key_update.test.x", nor "alert.test.x" for "alert.test.xy".
fn collectNames(arena: std.mem.Allocator, bytes: []const u8) !Names {
    var names: Names = .empty;
    for ([_][]const u8{ ".test", ".decltest." }) |marker| {
        var from: usize = 0;
        while (std.mem.indexOfPos(u8, bytes, from, marker)) |at| : (from = at + 1) {
            var start = at;
            while (start > 0 and isPathByte(bytes[start - 1])) start -= 1;
            const end = std.mem.indexOfScalarPos(u8, bytes, at, 0) orelse break;
            try names.put(arena, bytes[start..end], {});
        }
    }
    return names;
}

fn isPathByte(byte: u8) bool {
    return byte == '.' or byte == '_' or std.ascii.isAlphanumeric(byte);
}

fn normalized(arena: std.mem.Allocator, path: []const u8) ![]const u8 {
    const copy = try arena.dupe(u8, path);
    std.mem.replaceScalar(u8, copy, '\\', '/');
    return copy;
}

const testing = std.testing;

test "qualifiedName follows the module's directory" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try testing.expectEqualStrings(
        "context.key_update.test.a b",
        (try qualifiedName(arena, "src/tls13/mod.zig", "src/tls13/context/key_update.zig", "test.a b")).?,
    );
    try testing.expectEqual(null, try qualifiedName(arena, "src/tls13/mod.zig", "src/tls13_full.zig", "test_0"));
}

test "collectNames keeps whole names only" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const names = try collectNames(
        arena_state.allocator(),
        "\x00context.key_update.test.x \u{a7}4.6\x00alert.test.xy\x00lib.test_0\x00a.decltest.f\x00",
    );
    for ([_][]const u8{ "context.key_update.test.x \u{a7}4.6", "alert.test.xy", "lib.test_0", "a.decltest.f" }) |name| {
        try testing.expect(names.contains(name));
    }
    for ([_][]const u8{ "key_update.test.x \u{a7}4.6", "context.key_update.test.x", "alert.test.x" }) |name| {
        try testing.expect(!names.contains(name));
    }
}
