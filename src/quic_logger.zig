// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Structured logging interface for TLS 1.3 debugging.
//!
//! Provides a minimal, dependency-free logging abstraction for the TLS
//! implementation. This allows protocol events, errors, and state transitions
//! to be logged for debugging without coupling to a specific logging framework.
//!
//! ## Purpose
//!
//! This module serves as a logging facade between the TLS implementation and
//! the embedding QUIC stack. It enables:
//!
//! - **Protocol debugging**: Log handshake state transitions, message parsing,
//!   and cryptographic operations for troubleshooting interop issues
//! - **Security auditing**: Record certificate validation, signature verification,
//!   and alert conditions
//! - **Performance analysis**: Track timing of key derivation, AEAD operations,
//!   and handshake completion
//!
//! ## Integration with QUIC Implementations
//!
//! By default nothing is logged. To receive the messages, register a function
//! with `setTestSink`; it is the one hook there is:
//! ```zig
//! fn forward(level: quic_logger.Level, message: []const u8) void {
//!     quic_stack.logger.log(@tagName(level), message);
//! }
//!
//! quic_logger.setTestSink(forward); // before the first connection
//! ```
//!
//! ## Log Levels
//!
//! - **debug**: Verbose protocol details (message parsing, key derivation steps)
//! - **info**: High-level events (handshake start/complete, cipher suite selection)
//! - **warn**: Non-fatal issues (unknown extensions, optional validation failures)
//! - **err**: Fatal errors (handshake failure, invalid certificates, AEAD decrypt failure)
//!
//! ## Structured Logging
//!
//! While this module uses simple format strings, QUIC implementations often
//! prefer structured logging (key-value pairs, JSON). Consider wrapping these
//! calls to add context:
//! ```zig
//! logger.info("handshake_complete", .{
//!     .cipher_suite = "TLS_AES_128_GCM_SHA256",
//!     .alpn = "h3",
//!     .duration_ms = 42,
//! });
//! ```
//!
//! ## qlog Integration (RFC 9000 Appendix A)
//!
//! QUIC's standardized logging format (qlog) captures protocol events for
//! visualization and analysis. TLS events relevant to qlog include:
//! - `crypto:key_updated` - New encryption level keys installed
//! - `security:key_discarded` - Old keys retired
//! - `connectivity:connection_closed` - Alert-triggered closure
//!
//! See also:
//! - RFC 9000 Appendix A (qlog event logging)
//! - draft-ietf-quic-qlog (QUIC event logging schema)

const std = @import("std");

/// Log severity levels.
///
/// Ordered from most verbose (debug) to most critical (err). Loggers
/// typically filter messages by level to control output verbosity.
pub const Level = enum {
    /// Verbose debugging information.
    ///
    /// Examples:
    /// - "Parsing ClientHello extensions (143 bytes)"
    /// - "Derived handshake traffic secret (32 bytes)"
    /// - "AEAD encryption with sequence number 42"
    ///
    /// Use for detailed protocol tracing during development and troubleshooting.
    debug,

    /// Informational messages about normal operation.
    ///
    /// Examples:
    /// - "TLS handshake started (client role)"
    /// - "Selected cipher suite: TLS_AES_128_GCM_SHA256"
    /// - "Certificate validated: example.com"
    ///
    /// Use for high-level events that indicate progress through the protocol.
    info,

    /// Warnings about potentially problematic conditions.
    ///
    /// Examples:
    /// - "Unknown extension type 0x1234 ignored"
    /// - "Certificate chain incomplete, using provided trust anchor"
    /// - "Approaching AEAD usage limit (90% of 2^23 messages)"
    ///
    /// Use for non-fatal issues that may indicate misconfiguration or future problems.
    warn,

    /// Error conditions that prevent normal operation.
    ///
    /// Examples:
    /// - "Handshake failed: decode_error (invalid extension length)"
    /// - "Certificate validation failed: expired certificate"
    /// - "AEAD decryption failed: bad_record_mac"
    ///
    /// Use for fatal errors that will terminate the connection or handshake.
    err,
};

/// Receives the level and the formatted message, which is valid only during the
/// call. It runs on the thread that drives the connection.
pub const TestSink = *const fn (level: Level, message: []const u8) void;

/// The one sink of the process. Null: nothing is logged.
var test_sink: ?TestSink = null;

/// Register the function that receives all log messages, or null to log nothing
/// again. Despite its name this is the supported way to connect the library to an
/// application's logger, not only one for tests.
///
/// There is one sink for the whole process and no lock: set it before the first
/// connection, not while other threads use the library. A test pairs this with a
/// deferred `setTestSink(null)`.
pub fn setTestSink(sink: ?TestSink) void {
    test_sink = sink;
}

/// Log a message at the specified level. All level-specific functions (debug,
/// info, warn, err) call this one.
///
/// Parameters:
/// - `level`: Severity level of the message
/// - `format`: Format string (std.fmt compatible)
/// - `args`: Format arguments
///
/// The message goes to the function registered with `setTestSink`, and nowhere if
/// there is none. One that is longer than 1024 bytes is dropped.
pub fn log(comptime level: Level, comptime format: []const u8, args: anytype) void {
    // One comparison when no sink is registered.
    const sink = test_sink orelse return;
    var buf: [1024]u8 = undefined;
    const formatted = std.fmt.bufPrint(&buf, format, args) catch return;
    sink(level, formatted);
}

/// Log a debug-level message.
///
/// Use for verbose protocol details during development and troubleshooting.
/// A sink that does not want them ignores this level.
///
/// Parameters:
/// - `format`: Format string
/// - `args`: Format arguments
///
/// Example usage:
/// ```zig
/// logger.debug("Parsed extension type={x:0>4} length={}", .{ ext_type, ext_len });
/// ```
pub fn debug(comptime format: []const u8, args: anytype) void {
    log(.debug, format, args);
}

/// Log an info-level message.
///
/// Use for high-level events indicating normal protocol progress.
///
/// Parameters:
/// - `format`: Format string
/// - `args`: Format arguments
///
/// Example usage:
/// ```zig
/// logger.info("Handshake complete, cipher={s}", .{cipher_suite_name});
/// ```
pub fn info(comptime format: []const u8, args: anytype) void {
    log(.info, format, args);
}

/// Log a warning-level message.
///
/// Use for non-fatal issues that may indicate misconfiguration or
/// potential future problems.
///
/// Parameters:
/// - `format`: Format string
/// - `args`: Format arguments
///
/// Example usage:
/// ```zig
/// logger.warn("Unknown transport parameter ID 0x{x}, ignoring", .{param_id});
/// ```
pub fn warn(comptime format: []const u8, args: anytype) void {
    log(.warn, format, args);
}

/// Log an error-level message.
///
/// Use for fatal errors that will cause connection or handshake failure.
///
/// Parameters:
/// - `format`: Format string
/// - `args`: Format arguments
///
/// Example usage:
/// ```zig
/// logger.err("Certificate validation failed: {s}", .{@errorName(err)});
/// ```
pub fn err(comptime format: []const u8, args: anytype) void {
    log(.err, format, args);
}

// =============================================================================
// Debug Print Functions (No-op placeholders for compatibility)
// =============================================================================
// These functions match the interface expected by TLS modules that call
// logger.debugPrint() directly. They are no-ops to suppress debug output.

/// Debug print wrapper - no-op placeholder for compatibility.
/// TLS modules call this directly; keeping it as a no-op suppresses all output.
pub inline fn debugPrint(comptime fmt: []const u8, args: anytype) void {
    _ = fmt;
    _ = args;
    // No-op: compile-time eliminated for zero overhead
}

/// Debug print for hex bytes - no-op placeholder for compatibility.
pub inline fn debugPrintHex(comptime prefix: []const u8, bytes: []const u8) void {
    _ = prefix;
    _ = bytes;
    // No-op: compile-time eliminated for zero overhead
}
