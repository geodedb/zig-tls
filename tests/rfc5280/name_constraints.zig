//! RFC 5280 §4.2.1.10 / §6.1.4(g): name constraints on whole chains.

const std = @import("std");
const b = @import("chain_builder.zig");

const violation = error.NameConstraintsViolation;

const Fixture = struct {
    arena: std.heap.ArenaAllocator,

    fn init() Fixture {
        return .{ .arena = .init(std.testing.allocator) };
    }
    fn deinit(self: *Fixture) void {
        self.arena.deinit();
    }

    /// Leaf under one self-signed CA carrying `nc`.
    fn check(self: *Fixture, nc: []const u8, subject: []const u8, san: []const []const u8, server_name: []const u8) !void {
        const a = self.arena.allocator();
        const ca = try b.cn(a, "CA");
        return b.validate(&.{
            try b.cert(a, .{ .subject = subject, .issuer = ca, .key = 1, .signer = 2, .san = san }),
            try b.cert(a, .{ .subject = ca, .issuer = ca, .key = 2, .signer = 2, .ca = true, .name_constraints = nc }),
        }, server_name);
    }

    /// Leaf for `dns_name` under an intermediate named `inter_cn` under a root.
    fn checkThree(self: *Fixture, inter_cn: []const u8, inter_nc: ?[]const u8, root_nc: ?[]const u8, dns_name: []const u8) !void {
        const a = self.arena.allocator();
        const inter = try b.cn(a, inter_cn);
        const root = try b.cn(a, "Root");
        return b.validate(&.{
            try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = inter, .key = 1, .signer = 2, .san = &.{try b.dns(a, dns_name)} }),
            try b.cert(a, .{ .subject = inter, .issuer = root, .key = 2, .signer = 3, .ca = true, .name_constraints = inter_nc }),
            try b.cert(a, .{ .subject = root, .issuer = root, .key = 3, .signer = 3, .ca = true, .name_constraints = root_nc }),
        }, dns_name);
    }
};

const net10 = [_]u8{ 10, 0, 0, 0, 255, 0, 0, 0 };
const doc_v6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ [_]u8{0} ** 12 ++ [_]u8{0xff} ** 4 ++ [_]u8{0} ** 12;
const doc_v6_host = [_]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ [_]u8{0} ** 11 ++ [_]u8{1};
const other_v6_host = [_]u8{ 0x20, 0x02 } ++ [_]u8{0} ** 13 ++ [_]u8{1};

test "RFC 5280 §4.2.1.10: iPAddress constraints apply to iPAddress SANs" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const leaf = try b.cn(a, "leaf");
    const in_v4 = [_][]const u8{try b.ip(a, &.{ 10, 1, 2, 3 })};
    const out_v4 = [_][]const u8{try b.ip(a, &.{ 192, 0, 2, 1 })};
    const in_v6 = [_][]const u8{try b.ip(a, &doc_v6_host)};
    const out_v6 = [_][]const u8{try b.ip(a, &other_v6_host)};

    const permit_v4 = try b.constraints(a, &.{try b.ip(a, &net10)}, &.{});
    try f.check(permit_v4, leaf, &in_v4, "10.1.2.3");
    try std.testing.expectError(violation, f.check(permit_v4, leaf, &out_v4, "192.0.2.1"));
    // Only IPv4 is permitted, so no IPv6 address is.
    try std.testing.expectError(violation, f.check(permit_v4, leaf, &in_v6, "2001:db8::1"));

    const exclude_v4 = try b.constraints(a, &.{}, &.{try b.ip(a, &net10)});
    try std.testing.expectError(violation, f.check(exclude_v4, leaf, &in_v4, "10.1.2.3"));
    try f.check(exclude_v4, leaf, &out_v4, "192.0.2.1");
    try f.check(exclude_v4, leaf, &in_v6, "2001:db8::1");

    const permit_v6 = try b.constraints(a, &.{try b.ip(a, &doc_v6)}, &.{});
    try f.check(permit_v6, leaf, &in_v6, "2001:db8::1");
    try std.testing.expectError(violation, f.check(permit_v6, leaf, &out_v6, "2002::1"));
    const exclude_v6 = try b.constraints(a, &.{}, &.{try b.ip(a, &doc_v6)});
    try std.testing.expectError(violation, f.check(exclude_v6, leaf, &in_v6, "2001:db8::1"));
}

test "RFC 5280 §4.2.1.10: excluding all addresses leaves DNS-only certificates valid" {
    // The usual shape of a technically constrained WebPKI sub-CA.
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const nc = try b.constraints(
        a,
        &.{try b.dns(a, "good.test")},
        &.{ try b.ip(a, &([_]u8{0} ** 8)), try b.ip(a, &([_]u8{0} ** 32)) },
    );
    const leaf = try b.cn(a, "leaf");
    try f.check(nc, leaf, &.{try b.dns(a, "h.good.test")}, "h.good.test");
    try std.testing.expectError(violation, f.check(nc, leaf, &.{ try b.dns(a, "h.good.test"), try b.ip(a, &.{ 192, 0, 2, 1 }) }, "h.good.test"));
}

test "RFC 5280 §4.2.1.10: an address given as a DNS name or CN is still constrained" {
    // It never authenticates an address; without a host name (mTLS) the
    // constraint itself has to refuse it.
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const nc = try b.constraints(a, &.{}, &.{try b.ip(a, &net10)});
    try std.testing.expectError(violation, f.check(nc, try b.cn(a, "10.1.2.3"), &.{}, ""));
    try std.testing.expectError(violation, f.check(nc, try b.cn(a, "leaf"), &.{try b.dns(a, "10.1.2.3")}, ""));
}

test "RFC 5280 §4.2.1.10: constraints past the 32nd subtree are enforced" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    var trees: [40][]const u8 = undefined;
    for (&trees, 0..) |*t, i| t.* = try b.dns(a, try std.fmt.allocPrint(a, "d{d}.test", .{i}));
    const leaf = try b.cn(a, "leaf");
    const san = [_][]const u8{try b.dns(a, "h.d39.test")};
    try std.testing.expectError(violation, f.check(try b.constraints(a, &.{}, &trees), leaf, &san, "h.d39.test"));
    try f.check(try b.constraints(a, &trees, &.{}), leaf, &san, "h.d39.test");
}

test "RFC 5280 §4.2.1.10: names past the 32nd SAN entry are constrained" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    var san: [40][]const u8 = undefined;
    for (&san, 0..) |*n, i| n.* = try b.dns(a, try std.fmt.allocPrint(a, "h{d}.good.test", .{i}));
    const nc = try b.constraints(a, &.{try b.dns(a, "good.test")}, &.{});
    const leaf = try b.cn(a, "leaf");
    try f.check(nc, leaf, &san, "h0.good.test");
    san[39] = try b.dns(a, "h.bad.test");
    try std.testing.expectError(violation, f.check(nc, leaf, &san, "h0.good.test"));
}

test "RFC 5280 §6.1.4(g): an intermediate cannot widen its issuer's permitted names" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const root_nc = try b.constraints(a, &.{try b.dns(a, "good.test")}, &.{});
    const inter_nc = try b.constraints(a, &.{try b.dns(a, "bad.test")}, &.{});
    try std.testing.expectError(violation, f.checkThree("ca.good.test", inter_nc, root_nc, "h.bad.test"));
    // Narrowing within the issuer's names is fine.
    try f.checkThree("ca.good.test", try b.constraints(a, &.{try b.dns(a, "h.good.test")}, &.{}), root_nc, "h.good.test");
}

test "RFC 5280 §4.2.1.10: a CA's common name is not a DNS name" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const nc = try b.constraints(a, &.{try b.dns(a, "good.test")}, &.{});
    try f.checkThree("Intermediate", null, nc, "h.good.test");
}

test "RFC 5280 §4.2.1.10: directoryName constraints apply to the subject" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const org = try b.name(a, &.{try b.orgAttr(a, b.utf8, "Org")});
    const cn_attr = try b.cnAttr(a, b.utf8, "leaf");
    const inside = try b.name(a, &.{ try b.orgAttr(a, b.printable, "ORG"), cn_attr });
    const outside = try b.name(a, &.{ try b.orgAttr(a, b.utf8, "Other"), cn_attr });
    const empty = try b.name(a, &.{});
    const san = [_][]const u8{try b.dns(a, "h.test")};

    const permit = try b.constraints(a, &.{try b.dirName(a, org)}, &.{});
    try f.check(permit, inside, &san, "h.test");
    try f.check(permit, empty, &san, "h.test");
    try std.testing.expectError(violation, f.check(permit, outside, &san, "h.test"));
    try std.testing.expectError(violation, f.check(permit, inside, &.{ san[0], try b.dirName(a, outside) }, "h.test"));

    const exclude = try b.constraints(a, &.{}, &.{try b.dirName(a, org)});
    try std.testing.expectError(violation, f.check(exclude, inside, &san, "h.test"));
    try f.check(exclude, outside, &san, "h.test");
}

test "RFC 5280 §6.1.3(b): a self-issued intermediate is exempt, its leaf is not" {
    // CA key rollover: the new key's certificate carries the CA's own name.
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const org = try b.name(a, &.{try b.orgAttr(a, b.utf8, "Org")});
    const nc = try b.constraints(a, &.{try b.dirName(a, org)}, &.{});
    const ca = try b.cn(a, "CA");
    const san = [_][]const u8{try b.dns(a, "h.test")};
    const new_key = try b.cert(a, .{ .subject = ca, .issuer = ca, .key = 2, .signer = 3, .ca = true });
    const root = try b.cert(a, .{ .subject = ca, .issuer = ca, .key = 3, .signer = 3, .ca = true, .name_constraints = nc });
    const good = try b.cert(a, .{ .subject = org, .issuer = ca, .key = 1, .signer = 2, .san = &san });
    const bad = try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = ca, .key = 1, .signer = 2, .san = &san });
    try b.validate(&.{ good, new_key, root }, "h.test");
    try std.testing.expectError(violation, b.validate(&.{ bad, new_key, root }, "h.test"));
}

test "RFC 5280 §4.2.1.10: a name of a constrained but unsupported form is rejected" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const nc = try b.constraints(a, &.{try b.email(a, "good.test")}, &.{});
    const leaf = try b.cn(a, "leaf");
    const host = try b.dns(a, "h.test");
    // The constraint does not touch certificates without such a name.
    try f.check(nc, leaf, &.{host}, "h.test");
    try std.testing.expectError(error.UnsupportedNameConstraint, f.check(nc, leaf, &.{ host, try b.email(a, "x@good.test") }, "h.test"));
    // emailAddress in the subject counts when the SAN has no rfc822Name.
    const subject = try b.name(a, &.{try b.attr(a, "\x2A\x86\x48\x86\xF7\x0D\x01\x09\x01", 0x16, "x@bad.test")});
    try std.testing.expectError(error.UnsupportedNameConstraint, f.check(nc, subject, &.{host}, "h.test"));
}

test "RFC 5280 §4.2.1.10: malformed constraints are rejected" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const leaf = try b.cn(a, "leaf");
    const san = [_][]const u8{try b.dns(a, "h.test")};
    const host = try b.dns(a, "h.test");
    const bad = [_][]const u8{
        // iPAddress without a mask.
        try b.constraints(a, &.{}, &.{try b.ip(a, &.{ 10, 0, 0, 0 })}),
        // minimum = 1.
        try b.tlv(a, 0x30, &.{try b.tlv(a, 0xA0, &.{try b.tlv(a, 0x30, &.{ host, "\x80\x01\x01" })})}),
        // maximum present.
        try b.tlv(a, 0x30, &.{try b.tlv(a, 0xA0, &.{try b.tlv(a, 0x30, &.{ host, "\x81\x01\x05" })})}),
        // GeneralSubtree is not a SEQUENCE.
        try b.tlv(a, 0x30, &.{try b.tlv(a, 0xA0, &.{host})}),
        // Truncated subtree list.
        "\x30\x04\xA0\x05\x30\x03",
        // Not a SEQUENCE.
        "\x04\x00",
    };
    for (bad) |nc| {
        try std.testing.expectError(error.InvalidNameConstraints, f.check(nc, leaf, &san, "h.test"));
    }
    // An explicit minimum of 0 is the default value.
    try f.check(try b.tlv(a, 0x30, &.{try b.tlv(a, 0xA0, &.{try b.tlv(a, 0x30, &.{ host, "\x80\x01\x00" })})}), leaf, &san, "h.test");
}

test "RFC 5280 §4.2.1.10: the work of checking many names is bounded" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    var names: [600][]const u8 = undefined;
    for (&names, 0..) |*n, i| n.* = try b.dns(a, try std.fmt.allocPrint(a, "h{d}.good.test", .{i}));
    var trees: [600][]const u8 = undefined;
    for (&trees, 0..) |*t, i| t.* = try b.dns(a, try std.fmt.allocPrint(a, "d{d}.test", .{i}));
    try std.testing.expectError(
        error.NameConstraintsTooComplex,
        f.check(try b.constraints(a, &.{}, &trees), try b.cn(a, "leaf"), &names, "h0.good.test"),
    );
}

test "PERF-266: a name costs work even if no constraint has its form" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const leaf = try b.cn(a, "leaf");
    const nc = try b.constraints(a, &.{}, &.{try b.ip(a, &net10)});
    const too_complex = error.NameConstraintsTooComplex;
    // 16 for each: 4,000,000 allows a quarter of a million in one chain.
    for ([_][]const u8{ "\x82\x01a", "\x86\x01a", "\x88\x01\x01" }) |name| {
        const many = try a.alloc([]const u8, 250_001);
        @memset(many, name);
        try std.testing.expectError(too_complex, f.check(nc, leaf, many, ""));
        try f.check(nc, leaf, many[0..200_000], "");
    }
}

// SEC-160. All of these stay far below the number of comparisons that used to
// be the only limit, so they fail only if the length of the names counts too.
test "SEC-160: the work of checking names is bounded by their length" {
    const too_complex = error.NameConstraintsTooComplex;
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const leaf = try b.cn(a, "leaf");
    const long_name = ("a" ** 60 ++ ".") ** 4 ++ "test"; // 248 bytes

    // Long names against short constraints: 60,000 comparisons.
    var names: [200][]const u8 = undefined;
    for (&names) |*n| n.* = try b.dns(a, long_name);
    var trees: [300][]const u8 = undefined;
    for (&trees, 0..) |*t, i| t.* = try b.dns(a, try std.fmt.allocPrint(a, "d{d}.example", .{i}));
    const many = try b.constraints(a, &.{}, &trees);
    try std.testing.expectError(too_complex, f.check(many, leaf, &names, ""));

    // Short names against one long constraint: 200 comparisons.
    var short: [200][]const u8 = undefined;
    for (&short, 0..) |*n, i| n.* = try b.dns(a, try std.fmt.allocPrint(a, "h{d}.good.test", .{i}));
    const dots = try b.constraints(a, &.{}, &.{ try b.dns(a, "x" ++ "." ** 30_000), try b.dns(a, "y" ++ "." ** 30_000) });
    try std.testing.expectError(too_complex, f.check(dots, leaf, &short, ""));

    // A long directory name, which is folded for every constraint: 300.
    var dirs: [300][]const u8 = undefined;
    for (&dirs, 0..) |*t, i| t.* = try b.dirName(a, try b.cn(a, try std.fmt.allocPrint(a, "d{d}", .{i})));
    const spaces = try b.cn(a, " " ** 30_000 ++ "leaf");
    try std.testing.expectError(too_complex, f.check(try b.constraints(a, &.{}, &dirs), spaces, &.{}, ""));

    // Ordinary names in such numbers stay valid.
    try f.check(many, leaf, short[0..100], "h0.good.test");
}

test "SEC-160: a dNSName longer than any host name does not pass name constraints" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const leaf = try b.cn(a, "leaf");
    const nc = try b.constraints(a, &.{}, &.{try b.dns(a, "bad.test")});
    const longest = "a." ** 124 ++ "abcde"; // 253 bytes
    try f.check(nc, leaf, &.{try b.dns(a, longest)}, "");
    try f.check(nc, leaf, &.{try b.dns(a, longest ++ ".")}, "");
    for ([_][]const u8{ longest ++ "f", longest ++ "..", "." ** 32_000 }) |name| {
        try std.testing.expectError(violation, f.check(nc, leaf, &.{try b.dns(a, name)}, ""));
    }
}

test "SEC-160: names of unusual size match only byte for byte" {
    const x509 = @import("x509");
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const short = try b.cn(a, "Example  CA");
    try std.testing.expect(x509.namesMatch(short, try b.cn(a, "example CA")));
    const long = try b.cn(a, "Example" ++ " " ** 5_000 ++ "CA");
    try std.testing.expect(x509.namesMatch(long, long));
    try std.testing.expect(!x509.namesMatch(long, short));
}

test "RFC 5280 §4.2.1.10: a dNSName or iPAddress with a constructed tag is constrained" {
    // The SAN parser goes by tag number, so such names do authenticate a host.
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const nc = try b.constraints(a, &.{}, &.{ try b.dns(a, "bad.test"), try b.ip(a, &net10) });
    const leaf = try b.cn(a, "leaf");
    try std.testing.expectError(violation, f.check(nc, leaf, &.{try b.tlv(a, 0xA2, &.{"h.bad.test"})}, "h.bad.test"));
    try std.testing.expectError(violation, f.check(nc, leaf, &.{try b.tlv(a, 0xA7, &.{&.{ 10, 1, 2, 3 }})}, "10.1.2.3"));
}

test "RFC 5280 §4.2.1.10: a wildcard that covers an excluded host is rejected" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const nc = try b.constraints(a, &.{}, &.{try b.dns(a, "host.good.test")});
    const leaf = try b.cn(a, "leaf");
    try std.testing.expectError(violation, f.check(nc, leaf, &.{try b.dns(a, "*.good.test")}, "host.good.test"));
    try f.check(nc, leaf, &.{try b.dns(a, "*.sub.good.test")}, "h.sub.good.test");
}

test "RFC 5280 §4.2.1.10: a trailing dot does not escape a constraint" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const leaf = try b.cn(a, "leaf");
    // No server name, as for a client certificate, so only constraints decide.
    for ([_][]const u8{ "bad.test", "bad.test.", ".bad.test", "x.bad.test" }) |excluded| {
        const nc = try b.constraints(a, &.{}, &.{try b.dns(a, excluded)});
        for ([_][]const u8{ "x.bad.test", "x.bad.test.", "x.bad.test..", "*.bad.test." }) |san| {
            try std.testing.expectError(violation, f.check(nc, leaf, &.{try b.dns(a, san)}, ""));
        }
        try f.check(nc, leaf, &.{try b.dns(a, "good.test")}, "");
    }
    const no_v4 = try b.constraints(a, &.{}, &.{try b.ip(a, &net10)});
    try std.testing.expectError(violation, f.check(no_v4, leaf, &.{try b.dns(a, "10.0.0.1.")}, ""));
}

test "RFC 4291 §2.5.5.2: an IPv4-mapped address does not escape IPv4 constraints" {
    var f = Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const leaf = try b.cn(a, "leaf");
    const prefix = [_]u8{0} ** 10 ++ [_]u8{0xff} ** 2;
    const mapped = [_][]const u8{try b.ip(a, &(prefix ++ [_]u8{ 10, 0, 0, 1 }))};
    const mapped_other = [_][]const u8{try b.ip(a, &(prefix ++ [_]u8{ 192, 0, 2, 1 }))};
    const v4 = [_][]const u8{try b.ip(a, &.{ 10, 0, 0, 1 })};
    const all_v6 = try b.ip(a, &([_]u8{0} ** 32));

    const no_net10 = try b.constraints(a, &.{}, &.{try b.ip(a, &net10)});
    try std.testing.expectError(violation, f.check(no_net10, leaf, &mapped, "::ffff:10.0.0.1"));
    try f.check(no_net10, leaf, &mapped_other, "::ffff:192.0.2.1");

    // Permitting every IPv6 address does not widen the IPv4 ones.
    const some_v4 = try b.constraints(a, &.{ try b.ip(a, &net10), all_v6 }, &.{});
    try f.check(some_v4, leaf, &mapped, "::ffff:10.0.0.1");
    try std.testing.expectError(violation, f.check(some_v4, leaf, &mapped_other, "::ffff:192.0.2.1"));

    // The other way round: the subtree is written as mapped addresses.
    const mapped_net10 = prefix ++ [_]u8{ 10, 0, 0, 0 } ++ [_]u8{0xff} ** 13 ++ [_]u8{0} ** 3;
    const no_mapped = try b.constraints(a, &.{}, &.{try b.ip(a, &mapped_net10)});
    try std.testing.expectError(violation, f.check(no_mapped, leaf, &v4, "10.0.0.1"));
    try std.testing.expectError(violation, f.check(no_mapped, leaf, &mapped, "::ffff:10.0.0.1"));
    // Excluding all of IPv6 is common and says nothing about IPv4.
    try f.check(try b.constraints(a, &.{}, &.{all_v6}), leaf, &v4, "10.0.0.1");
}
