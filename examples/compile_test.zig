// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros
//
//! Compiles every example as part of `zig build test`, so that an API change
//! cannot leave one broken. The examples are not run.

test "examples compile" {
    _ = &@import("aead_encryption.zig").main;
    _ = &@import("basic_client.zig").main;
    _ = &@import("basic_server.zig").main;
    _ = &@import("certificate_validation.zig").main;
    _ = &@import("key_derivation.zig").main;
}
