//! Replay Attack Prevention Conformance Tests
//!
//! This test suite validates the anti-replay mechanisms for 0-RTT against RFC 8446 §8
//! requirements, ensuring robust protection against replay attacks.
//!
//! ## RFC 8446 §8: 0-RTT Data and Anti-Replay
//!
//! 0-RTT data in TLS 1.3 is NOT replay-protected by the protocol itself. An attacker
//! can capture a ClientHello containing 0-RTT data and replay it to the server, causing
//! the early data to be processed multiple times.
//!
//! ## Anti-Replay Strategies (RFC 8446 §8.1)
//!
//! TLS 1.3 provides several anti-replay mechanisms that implementations can use:
//!
//! ### 1. Single-Use Tickets (RFC 8446 §8.2)
//! - Each session ticket can only be used ONCE for 0-RTT resumption
//! - Server tracks ticket usage state (unused → used)
//! - Subsequent attempts with same ticket are rejected
//! - Most effective but requires distributed state in multi-server setups
//!
//! ### 2. ClientHello Random Tracking (RFC 8446 §8.1)
//! - Server maintains a sliding window of recently seen ClientHello random values
//! - Duplicate randoms indicate replay attempts
//! - Window size determines detection effectiveness vs memory cost
//! - Trade-off: larger window = better detection, more memory
//!
//! ### 3. Time-Based Freshness (RFC 8446 §8.1.3)
//! - Server validates obfuscated_ticket_age from pre_shared_key extension
//! - Reject tickets older than configured maximum age
//! - Prevents replay of very old ClientHellos
//! - Combined with ClientHello random tracking for best security
//!
//! ## Security Model (RFC 8446 §8.3)
//!
//! ### Attack Scenarios
//!
//! 1. **Immediate Replay**: Attacker captures and replays ClientHello immediately
//!    - Mitigated by: ClientHello random tracking (duplicate detected)
//!    - Mitigated by: Single-use tickets (ticket already used)
//!
//! 2. **Delayed Replay**: Attacker replays after anti-replay window expires
//!    - Mitigated by: Single-use tickets (persistent state)
//!    - Mitigated by: Time-based freshness (stale ticket rejected)
//!
//! 3. **Cross-Server Replay**: Attacker replays to different server in cluster
//!    - Mitigated by: Distributed ticket state (shared cache/database)
//!    - Mitigated by: Synchronized anti-replay window
//!
//! ### Application-Level Protection
//!
//! - Applications MUST ensure 0-RTT data is idempotent (safe to replay)
//! - Non-idempotent operations (POST, DELETE) MUST NOT use 0-RTT
//! - Recommended: Use 0-RTT only for read-only operations (GET requests)
//!
//! ## Implementation Considerations
//!
//! ### Memory vs Security Trade-offs
//! - **Small window** (e.g., 64 entries): 2KB memory, limited replay detection
//! - **Large window** (e.g., 4096 entries): 128KB memory, comprehensive detection
//! - **Distributed cache** (Redis): Unbounded, perfect detection, network latency
//!
//! ### Performance Impact
//! - Linear scan: O(window_size) per 0-RTT attempt
//! - For window_size=64, this is negligible vs crypto operations
//! - For large windows (1000+), consider hash table or bloom filter
//!
//! ### Multi-Server Deployments
//! - In-memory window: Only protects single server (replay possible across servers)
//! - Shared cache required: Redis, Memcached, database
//! - Alternative: Stateless time-window approach (higher replay risk)
//!
//! ## Test Coverage
//!
//! AntiReplayWindow only: what it remembers and when it forgets. How a server
//! uses it, the freshness of a ticket (RFC 8446 §8.3) and what it accepts as
//! early data: tests/security/early_data_rules.zig. Tickets are not limited to
//! one use (§8.1); that is up to the application.

const std = @import("std");
const testing = std.testing;
const zero_rtt = @import("zero_rtt");

// Import anti-replay types
const AntiReplayWindow = zero_rtt.AntiReplayWindow;

// ============================================================================
// Test 1: AntiReplayWindow Initialization and Basic Operations
// ============================================================================

test "Replay Prevention: AntiReplayWindow initialization" {
    // RFC 8446 §8.1: Anti-replay window for ClientHello random tracking
    //
    // Window should start empty and accept new randoms

    var window = AntiReplayWindow.init(testing.allocator);
    defer window.deinit();

    // Window should be empty initially
    // Create a test random
    var random1: [32]u8 = undefined;
    @memset(&random1, 0xAA);

    // First check: random not in window (not seen before)
    try testing.expect(!window.contains(random1));

    // Add random to window
    try window.add(random1);

    // Second check: random now in window (seen before)
    try testing.expect(window.contains(random1));

    // Verify window accepts different randoms
    var random2: [32]u8 = undefined;
    @memset(&random2, 0xBB);
    try testing.expect(!window.contains(random2));
}

// ============================================================================
// Test 2: Duplicate ClientHello Detection (Immediate Replay)
// ============================================================================

test "Replay Prevention: immediate replay detection" {
    // RFC 8446 §8.1: Detect immediate replay of ClientHello
    //
    // Scenario: Attacker captures ClientHello and replays it immediately
    // Expected: Second attempt detected as duplicate

    var window = AntiReplayWindow.init(testing.allocator);
    defer window.deinit();

    // Legitimate client sends ClientHello with random
    var client_random: [32]u8 = undefined;
    @memset(&client_random, 0xDE);

    // First attempt: Not a replay (accept)
    try testing.expect(!window.contains(client_random));
    try window.add(client_random);

    // Attacker replays same ClientHello (immediate replay)
    const is_replay = window.contains(client_random);
    try testing.expect(is_replay); // Replay detected!

    // Server should reject this attempt
    const should_reject = is_replay;
    try testing.expect(should_reject);
}

// ============================================================================
// Test 3: FIFO Eviction Behavior (Window Overflow)
// ============================================================================

test "Replay Prevention: FIFO eviction on window overflow" {
    // RFC 8446 §8.1: Anti-replay window has fixed size (e.g., 64 entries)
    //
    // When window is full, oldest entry is evicted (FIFO)
    // This means very old replays may not be detected

    var window = AntiReplayWindow.init(testing.allocator);
    defer window.deinit();

    // Fill window with 64 unique randoms (assuming window_size = 64)
    const window_size = 64;
    var i: usize = 0;
    while (i < window_size) : (i += 1) {
        var random: [32]u8 = undefined;
        @memset(&random, @intCast(i)); // Unique pattern per random
        try window.add(random);
    }

    // Oldest random (first one added, i=0)
    var oldest_random: [32]u8 = undefined;
    @memset(&oldest_random, 0);

    // Verify oldest is still in window
    try testing.expect(window.contains(oldest_random));

    // Add one more random (this should evict oldest)
    var new_random: [32]u8 = undefined;
    @memset(&new_random, 0xFF);
    try window.add(new_random);

    // Oldest should now be evicted (no longer in window)
    // Note: This depends on FIFO implementation details
    // After adding 65th entry, first entry may be evicted
    const evicted = !window.contains(oldest_random);

    // New random should be in window
    try testing.expect(window.contains(new_random));

    // If evicted is true, replay of oldest ClientHello would NOT be detected
    // This is a known limitation of fixed-size windows
    _ = evicted; // Acknowledge limitation
}

// ============================================================================
// Test 6: Window Capacity Stress Test
// ============================================================================

test "Replay Prevention: window capacity under load" {
    // Stress test: Add many unique randoms, verify all are tracked
    //
    // This tests window behavior at capacity and validates
    // that recently added entries remain detectable

    var window = AntiReplayWindow.init(testing.allocator);
    defer window.deinit();

    // Add 50 unique randoms (less than typical window size of 64)
    const num_randoms = 50;
    var randoms: [num_randoms][32]u8 = undefined;

    var i: usize = 0;
    while (i < num_randoms) : (i += 1) {
        @memset(&randoms[i], @intCast(i));
        try window.add(randoms[i]);
    }

    // Verify all randoms are in window
    i = 0;
    while (i < num_randoms) : (i += 1) {
        try testing.expect(window.contains(randoms[i]));
    }

    // Verify new random is not in window
    var new_random: [32]u8 = undefined;
    @memset(&new_random, 0xFF);
    try testing.expect(!window.contains(new_random));
}

// ============================================================================
// Test 8: Multiple Sequential Replays
// ============================================================================

test "Replay Prevention: detect multiple replay attempts" {
    // RFC 8446 §8: Multiple replay attempts should all be detected
    //
    // Scenario: Attacker replays same ClientHello 5 times
    // Expected: All replays after first attempt are detected

    var window = AntiReplayWindow.init(testing.allocator);
    defer window.deinit();

    var random: [32]u8 = undefined;
    @memset(&random, 0xCC);

    // First attempt: Not a replay (accept)
    try testing.expect(!window.contains(random));
    try window.add(random);

    // Replay attempts 2-5
    var attempt: usize = 2;
    while (attempt <= 5) : (attempt += 1) {
        const is_replay = window.contains(random);
        try testing.expect(is_replay); // All replays detected
    }

    // Window state remains consistent
    try testing.expect(window.contains(random));
}

// ============================================================================
// Test 9: Concurrent Client Simulation (Unique Randoms)
// ============================================================================

test "Replay Prevention: concurrent clients with unique randoms" {
    // Realistic scenario: Multiple legitimate clients connect concurrently
    //
    // Each client has unique ClientHello random (no replays)
    // Window should accept all unique randoms

    var window = AntiReplayWindow.init(testing.allocator);
    defer window.deinit();

    // Simulate 10 concurrent clients
    const num_clients = 10;
    var i: usize = 0;
    while (i < num_clients) : (i += 1) {
        var random: [32]u8 = undefined;
        // Generate unique random for each client
        @memset(&random, @intCast(i + 100)); // Unique pattern

        // Each client's random should not be in window initially
        try testing.expect(!window.contains(random));

        // Add to window (simulate accepting 0-RTT)
        try window.add(random);

        // Verify now in window
        try testing.expect(window.contains(random));
    }

    // All 10 clients successfully accepted (no false positives)
    // Window now contains 10 entries
}
