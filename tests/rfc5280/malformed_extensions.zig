//! RFC 5280 §4.2: an extension this library processes must be decoded in full.
//! A malformed one rejects the certificate; it must not read as "absent",
//! because an absent keyUsage or extKeyUsage restricts nothing.

const std = @import("std");
const x509 = @import("x509");
const asn1 = @import("asn1");
const b = @import("chain_builder.zig");

const alloc = std.testing.allocator;

fn certWith(a: std.mem.Allocator, extra: []const []const u8) ![]u8 {
    const n = try b.cn(a, "host.test");
    return b.cert(a, .{ .subject = n, .issuer = n, .key = 1, .signer = 1, .extra = extra });
}

fn expectRejected(der: []const u8) !void {
    const cert = x509.parseCert(alloc, der) catch |e| {
        try std.testing.expect(e != error.OutOfMemory);
        return;
    };
    cert.deinit(alloc);
    return error.MalformedCertificateAccepted;
}

/// Every value must reject the certificate; reports the first that does not.
fn expectValuesRejected(id: u8, values: []const []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    for (values, 0..) |v, i| {
        expectRejected(try certWith(a, &.{try b.extension(a, id, v)})) catch |e| {
            std.debug.print("extension 2.5.29.{d}, value #{d} accepted\n", .{ id, i });
            return e;
        };
    }
}

test "RFC 5280 §4.2.1.3: malformed keyUsage rejects the certificate" {
    try expectValuesRejected(0x0F, &.{ "\x04\x01\x80", "\x03\x00", "\x03\x05\x00", "\x03\x02\x08\x80", "\x03\x02\x07\x80\x00" });
    // Bits set in the padding (X.690 §11.2.1); 84 would read as keyCertSign.
    try expectValuesRejected(0x0F, &.{ "\x03\x02\x07\x84", "\x03\x02\x01\x07", "\x03\x01\x07" });
}

test "RFC 5280 §4.2.1.3: a CA with malformed keyUsage cannot issue" {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    const ca = try b.cn(a, "CA");
    const leaf_der = try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = ca, .key = 1, .signer = 2, .san = &.{try b.dns(a, "h.test")} });
    const ca_der = try b.cert(a, .{ .subject = ca, .issuer = ca, .key = 2, .signer = 2, .ca = true, .extra = &.{try b.extension(a, 0x0F, "\x04\x01\x80")} });
    if (b.validate(&.{ leaf_der, ca_der }, "h.test")) |_| return error.MalformedCertificateAccepted else |_| {}
}

test "RFC 5280 §4.2.1.12: malformed extKeyUsage rejects the certificate" {
    try expectValuesRejected(0x25, &.{ "\x04\x00", "\x30\x02\x05\x00", "\x30\x04\x06\x05\x2B\x06" });
}

test "RFC 5280 §4.2.1.6: malformed subjectAltName rejects the certificate" {
    // Read as absent, it would let the CN stand in as the host name.
    try expectValuesRejected(0x11, &.{ "\x04\x00", "\x30\x02\x82\x05", "\x30\x03\x87\x01\x0A", "\x30\x02\x0C\x00" });
}

test "RFC 5280 §4.2: malformed policy and access extensions reject the certificate" {
    try expectValuesRejected(0x20, &.{ "\x04\x00", "\x30\x02\x05\x00", "\x30\x02\x30\x00" }); // certificatePolicies
    try expectValuesRejected(0x21, &.{ "\x04\x00", "\x30\x02\x05\x00", "\x30\x05\x30\x03\x06\x01\x2A" }); // policyMappings
    try expectValuesRejected(0x24, &.{ "\x04\x00", "\x30\x03\x80\x01\xFF", "\x30\x02\x80\x00", "\x30\x02\x05\x00" }); // policyConstraints
    try expectValuesRejected(0x36, &.{ "\x04\x00", "\x02\x01\xFF", "\x02\x00" }); // inhibitAnyPolicy
    try expectValuesRejected(0x1F, &.{ "\x04\x00", "\x30\x02\x05\x00", "\x30\x04\x30\x02\xA0\x05" }); // cRLDistributionPoints

    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    const aia_oid = "\x06\x08\x2B\x06\x01\x05\x05\x07\x01\x01";
    for ([_][]const u8{ "\x04\x00", "\x30\x02\x05\x00", "\x30\x02\x30\x00" }) |v| {
        try expectRejected(try certWith(a, &.{try b.tlv(a, 0x30, &.{ aia_oid, try b.tlv(a, 0x04, &.{v}) })}));
    }
}

test "RFC 5280 §4.2.1.9: malformed basicConstraints rejects the certificate" {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    const n = try b.cn(a, "CA");
    const bad = [_][]const u8{
        "\x04\x00",
        "\x30\x03\x01\x01\x01", // BOOLEAN neither 00 nor FF
        "\x30\x06\x01\x01\xFF\x04\x01\x00", // pathLenConstraint not an INTEGER
        "\x30\x06\x01\x01\xFF\x02\x01\xFF", // negative
        "\x30\x05\x01\x01\xFF\x02\x00", // empty INTEGER
        "\x30\x09\x01\x01\xFF\x02\x01\x00\x02\x01\x00", // trailing element
        "\x30\x03\x01\x01\xFF\x05\x00", // trailing data
    };
    for (bad, 0..) |v, i| {
        expectRejected(try b.cert(a, .{ .subject = n, .issuer = n, .key = 1, .signer = 1, .basic = v })) catch |e| {
            std.debug.print("basicConstraints value #{d} accepted\n", .{i});
            return e;
        };
    }
}

test "RFC 5280 §4.2.1.9: pathLenConstraint beyond 32 bits does not wrap" {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    const n = try b.cn(a, "CA");
    const der = try b.cert(a, .{ .subject = n, .issuer = n, .key = 1, .signer = 1, .basic = "\x30\x0A\x01\x01\xFF\x02\x05\x01\x00\x00\x00\x00" });
    const cert = try x509.parseCert(alloc, der);
    defer cert.deinit(alloc);
    try std.testing.expectEqual(@as(?u32, std.math.maxInt(u32)), cert.basic.?.path_len);
}

test "RFC 5280 §4.2: valid but unusual extension encodings are accepted" {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    const n = try b.cn(a, "host.test");
    // Explicit cA FALSE is not DER but common; a distribution point may name
    // only a CRL issuer; a SAN may hold only forms this library ignores.
    const cert = try x509.parseCert(alloc, try b.cert(a, .{
        .subject = n,
        .issuer = n,
        .key = 1,
        .signer = 1,
        .basic = "\x30\x03\x01\x01\x00",
        .san = &.{try b.email(a, "x@host.test")},
        .extra = &.{
            try b.extension(a, 0x0F, "\x03\x02\x07\x80"),
            try b.extension(a, 0x1F, "\x30\x07\x30\x05\xA2\x03\x82\x01a"),
        },
    }));
    defer cert.deinit(alloc);
    try std.testing.expect(!cert.basic.?.ca);
    try std.testing.expectEqual(@as(u16, 0x8000), cert.ku.?.bits);
    try std.testing.expectEqual(@as(usize, 0), cert.san.?.dns.len + cert.san.?.ip.len);
}

test "RFC 5280 §4.1: malformed Extension entries reject the certificate" {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    const ku_oid = "\x06\x03\x55\x1D\x0F";
    const bad = [_][]const u8{
        "\x05\x00", // not a SEQUENCE: used to hide every later extension
        "\x30\x02\x05\x00", // no OID
        try b.tlv(a, 0x30, &.{ku_oid}), // no value
        try b.tlv(a, 0x30, &.{ ku_oid, "\x03\x02\x07\x80" }), // value not in an OCTET STRING
        try b.tlv(a, 0x30, &.{ ku_oid, "\x04\x04\x03\x02\x07\x80", "\x05\x00" }), // trailing element
        try b.tlv(a, 0x30, &.{ ku_oid, "\x04\x06\x04\x04\x03\x02\x07\x80" }), // value wrapped twice
    };
    for (bad, 0..) |entry, i| {
        expectRejected(try certWith(a, &.{entry})) catch |e| {
            std.debug.print("extension entry #{d} accepted\n", .{i});
            return e;
        };
    }
}

test "RFC 5280 §4.1.1: a certificate without a readable signature is rejected when parsed" {
    // PERF-214: parseCert left the fields empty and validateChain parsed the
    // certificate a second time to find out why.
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    const good = try certWith(a, &.{});
    var outer = asn1.Decoder.init(good);
    var fields = asn1.Decoder.init(try outer.readSequence());
    const tbs = try b.tlv(a, 0x30, &.{try fields.readSequence()});
    const alg = try b.tlv(a, 0x30, &.{try fields.readSequence()});
    const sig = try b.tlv(a, 0x03, &.{(try fields.readTLV()).val});

    const rebuilt = try x509.parseCert(alloc, try b.tlv(a, 0x30, &.{ tbs, alg, sig }));
    defer rebuilt.deinit(alloc);
    try std.testing.expect(rebuilt.sig_algo_oid.len > 0 and rebuilt.sig_value.len > 0);

    const bad = [_][]const []const u8{
        &.{tbs},
        &.{ tbs, alg },
        &.{ tbs, sig },
        &.{ tbs, "\x30\x00", sig }, // AlgorithmIdentifier without an OID
        &.{ tbs, alg, "\x04\x01\x00" }, // signature not a BIT STRING
        &.{ tbs, alg, "\x03\x01\x00" }, // empty signature
    };
    for (bad, 0..) |parts, i| {
        expectRejected(try b.tlv(a, 0x30, parts)) catch |e| {
            std.debug.print("certificate shape #{d} accepted\n", .{i});
            return e;
        };
    }
}
