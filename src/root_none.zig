//! ztls without TLS (`-Dimpl=none`), for programs where TLS is optional:
//! the engines' API, without AWS-LC. `client`, `server`,
//! `TrustStore.init` and the constructors of `CertKeyPair`, `Certificate`
//! and `PrivateKey` fail with `error.TlsNotEnabled`, so nothing else is
//! ever reached. Check `enabled` to leave TLS out at compile time instead.

const std = @import("std");
const none = @import("none.zig");

pub const protocol = @import("protocol.zig");
pub const config = @import("config.zig");

/// The parts of the engines' `crypto` that the rest of the API names.
pub const crypto = struct {
    pub const pem = @import("crypto/pem.zig");
    pub const sig = struct {
        pub const Algorithm = none.sig.Algorithm;
        pub const Curve = none.sig.Curve;
        pub const KeyType = none.sig.KeyType;
        pub const ParseError = none.sig.ParseError;
        pub const PrivateKey = none.PrivateKey;
    };
    pub const x509 = struct {
        pub const Certificate = none.Certificate;
        pub const TrustStore = none.TrustStore;
    };
};

/// For code written to tls.zig's API shape: check `@hasDecl(tls, "is_ztls")`.
pub const is_ztls = true;

/// Whether this build has TLS: false only under `-Dimpl=none`.
pub const enabled = false;

pub const Connection = none.Connection;
pub const TrustStore = none.TrustStore;
pub const CertKeyPair = config.CertKeyPair;
pub const Signer = config.Signer;
pub const Error = none.Error;

pub const input_buffer_len = @import("api.zig").input_buffer_len;
pub const output_buffer_len = @import("api.zig").output_buffer_len;

/// Fails with `error.TlsNotEnabled`.
pub const client = none.client;

/// Fails with `error.TlsNotEnabled`.
pub const server = none.server;

test {
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(config);
    std.testing.refAllDecls(Connection);
    std.testing.refAllDecls(Connection.Writer);
    std.testing.refAllDecls(Connection.Reader);
    comptime std.debug.assert(@FieldType(Connection.Reader, "err") == ?Connection.Reader.Error);
    comptime std.debug.assert(@FieldType(Connection.Writer, "err") == ?Connection.Writer.Error);
    std.testing.refAllDecls(TrustStore);
    std.testing.refAllDecls(CertKeyPair);
    std.testing.refAllDecls(crypto.sig.PrivateKey);
    std.testing.refAllDecls(crypto.x509.Certificate);
}

test "nothing connects or loads" {
    // api_test.zig compares this API with the engines', which pulls in
    // this test there too.
    if (@import("build_options").enabled) return error.SkipZigTest;
    const testing = std.testing;
    const io = testing.io;
    var in: std.Io.Reader = .fixed("");
    var out_buf: [16]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);

    try testing.expectError(error.TlsNotEnabled, client(&in, &out, .{ .io = io, .gpa = testing.allocator, .host = "example.com" }));
    try testing.expectError(error.TlsNotEnabled, server(&in, &out, .{ .io = io, .gpa = testing.allocator, .auth = null }));
    try testing.expectError(error.TlsNotEnabled, TrustStore.init());
    try testing.expectError(error.TlsNotEnabled, crypto.x509.Certificate.parseDer(""));
    try testing.expectError(error.TlsNotEnabled, crypto.sig.PrivateKey.parsePem(testing.allocator, ""));
    try testing.expectError(error.TlsNotEnabled, CertKeyPair.fromSlice(testing.allocator, "", ""));
    try testing.expectError(error.TlsNotEnabled, CertKeyPair.fromFilePath(testing.allocator, io, .cwd(), "missing.pem", "missing.key"));
}
