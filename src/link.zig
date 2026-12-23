// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Canonical OpenSSL linking helper. Reused verbatim by every consumer
//! build.zig that links the fips backend, so the include/lib paths and
//! platform branches stay in one place.
const std = @import("std");

/// Link libcrypto + libssl onto `m`. When `openssl_path` is non-null it
/// is treated as an install prefix (`<prefix>/include`, `<prefix>/lib`,
/// `<prefix>/lib64`); otherwise the system libraries are used. On
/// Windows a VCPKG_ROOT include path is added when present (mirrors
/// tls/build.zig:982-986).
pub fn linkOpenssl(b: *std.Build, m: *std.Build.Module, openssl_path: ?[]const u8) void {
    const os_tag = m.resolved_target.?.result.os.tag;
    if (openssl_path) |p| {
        m.addIncludePath(.{ .cwd_relative = b.fmt("{s}/include", .{p}) });
        // Most x86_64 OpenSSL installs use lib64; some use lib. Both are
        // added (a missing one only yields a benign linker warning).
        m.addLibraryPath(.{ .cwd_relative = b.fmt("{s}/lib64", .{p}) });
        m.addLibraryPath(.{ .cwd_relative = b.fmt("{s}/lib", .{p}) });
        // RPATH the prefix libdirs so the FIPS-build libcrypto (which has
        // the fips.so provider in its compiled-in MODULESDIR) is the one
        // loaded at RUNTIME — not a system libcrypto that lacks the FIPS
        // provider config. Without this the binary links fine but
        // OSSL_PROVIDER_load(ctx, "fips") fails because the system
        // libcrypto resolves first on the loader path.
        if (os_tag != .windows) {
            m.addRPath(.{ .cwd_relative = b.fmt("{s}/lib64", .{p}) });
            m.addRPath(.{ .cwd_relative = b.fmt("{s}/lib", .{p}) });
        }
    } else if (os_tag == .windows) {
        if (b.graph.environ_map.get("VCPKG_ROOT")) |root| {
            m.addIncludePath(.{ .cwd_relative = b.fmt("{s}/installed/x64-windows/include", .{root}) });
            m.addLibraryPath(.{ .cwd_relative = b.fmt("{s}/installed/x64-windows/lib", .{root}) });
        }
    } else if (os_tag == .macos) {
        // Homebrew openssl@3 keg-only prefix.
        m.addIncludePath(.{ .cwd_relative = "/opt/homebrew/opt/openssl@3/include" });
        m.addLibraryPath(.{ .cwd_relative = "/opt/homebrew/opt/openssl@3/lib" });
    }
    // FIPS-140-3 requires the CERTIFIED SHARED OpenSSL build — libcrypto/
    // libssl plus their dynamically-loaded `fips.so` provider — to be the
    // crypto actually used. Force DYNAMIC linking with NO static fallback
    // (`search_strategy = .no_fallback`): Zig's default `.paths_first` would
    // happily link `libcrypto.a` when the FIPS `enable-fips` build installs
    // both `.so` and `.a`, embedding a static libcrypto that can diverge from
    // the dynamically-loaded `fips.so` module and void the validation. With
    // forced dynamic linking the binary carries a DT_NEEDED on libcrypto.so/
    // libssl.so, and the prefix RPATH added above makes the certified shared
    // libraries (and their fips.so) the ones resolved at runtime. The build
    // fails loudly if only a static OpenSSL is present — the correct posture
    // for a FIPS build, never a silent static embed.
    const dynamic_fips: std.Build.Module.LinkSystemLibraryOptions = .{
        .preferred_link_mode = .dynamic,
        .search_strategy = .no_fallback,
    };
    m.linkSystemLibrary("ssl", dynamic_fips);
    m.linkSystemLibrary("crypto", dynamic_fips);
    m.link_libc = true;
}

test "linkOpenssl never falls back to a static OpenSSL" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const cwd: std.Build.Cache.Directory = .{ .path = null, .handle = std.Io.Dir.cwd() };
    // Only the fields that module bookkeeping reads are set.
    var graph: std.Build.Graph = .{
        .io = std.testing.io,
        .arena = arena,
        .cache = undefined,
        .zig_exe = "zig",
        .environ_map = std.process.Environ.Map.init(arena),
        .global_cache_root = cwd,
        .zig_lib_directory = cwd,
        .host = .{ .query = .{}, .result = @import("builtin").target },
        .time_report = false,
    };
    const b = try std.Build.create(&graph, cwd, cwd, &.{});

    for ([_]?[]const u8{ null, "/opt/openssl-fips" }) |prefix| {
        const m = b.createModule(.{ .target = graph.host });
        linkOpenssl(b, m, prefix);
        var libraries: usize = 0;
        for (m.link_objects.items) |object| switch (object) {
            .system_lib => |lib| {
                libraries += 1;
                try std.testing.expectEqual(std.builtin.LinkMode.dynamic, lib.preferred_link_mode);
                try std.testing.expectEqual(.no_fallback, lib.search_strategy);
            },
            else => {},
        };
        try std.testing.expectEqual(@as(usize, 2), libraries);
    }
}
