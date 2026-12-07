//! The types `-Dimpl=none` puts where the engines' are: what makes a
//! connection or loads a certificate fails with `error.TlsNotEnabled`, so
//! the rest is never reached. Their declarations follow the engines', and
//! a test in `api_test.zig` keeps them in step.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const api = @import("api.zig");
const proto = @import("protocol.zig");
const config = @import("config.zig");
const pem = @import("crypto/pem.zig");
const Bundle = std.crypto.Certificate.Bundle;

pub const NotEnabled = error{TlsNotEnabled};
const CryptoError = error{CryptoFailed};

/// The signature algorithms and key types, which the options name. Only
/// these enums and errors are used, which need no AWS-LC.
pub const sig = struct {
    const types = @import("crypto/sig_types.zig");
    pub const Algorithm = types.Algorithm;
    pub const Curve = types.Curve;
    pub const KeyType = types.KeyType;
    pub const ParseError = types.ParseError;
    pub const KeyFormat = types.KeyFormat;
};

pub const PrivateKey = struct {
    key_type: sig.KeyType,

    pub const Format = sig.KeyFormat;

    pub fn parsePem(gpa: Allocator, text: []const u8) (sig.ParseError || NotEnabled)!PrivateKey {
        _ = .{ gpa, text };
        return error.TlsNotEnabled;
    }

    pub fn parseDer(format: Format, der: []const u8) (sig.ParseError || NotEnabled)!PrivateKey {
        _ = .{ format, der };
        return error.TlsNotEnabled;
    }

    pub fn deinit(self: *PrivateKey) void {
        _ = self;
        unreachable; // no key is ever parsed
    }

    pub fn maxSignatureLength(self: *const PrivateKey) usize {
        _ = self;
        unreachable;
    }

    pub fn sign(self: *const PrivateKey, algorithm: sig.Algorithm, message: []const u8, out: []u8) error{ AlgorithmMismatch, CryptoFailed }![]u8 {
        _ = .{ self, algorithm, message, out };
        unreachable;
    }
};

/// The engines' `Certificate`, but for `publicKey`, whose key type is
/// AWS-LC's.
pub const Certificate = struct {
    pub fn parseDer(der: []const u8) error{ InvalidCertificate, TlsNotEnabled }!Certificate {
        _ = der;
        return error.TlsNotEnabled;
    }

    pub fn parsePem(gpa: Allocator, text: []const u8) (pem.Error || error{ InvalidCertificate, OutOfMemory, TlsNotEnabled })!Certificate {
        _ = .{ gpa, text };
        return error.TlsNotEnabled;
    }

    pub fn deinit(self: *Certificate) void {
        _ = self;
        unreachable; // no certificate is ever parsed
    }

    pub fn allowsDigitalSignature(self: *const Certificate) bool {
        _ = self;
        unreachable;
    }

    pub fn matchesHost(self: *const Certificate, host: []const u8) bool {
        _ = .{ self, host };
        unreachable;
    }

    pub fn matchesPrivateKey(self: *const Certificate, key: *const PrivateKey) bool {
        _ = .{ self, key };
        unreachable;
    }
};

pub const TrustStore = struct {
    pub fn init() (CryptoError || NotEnabled)!TrustStore {
        return error.TlsNotEnabled;
    }

    pub fn deinit(self: *TrustStore) void {
        _ = self;
        unreachable; // init never succeeds
    }

    pub fn addDer(self: *TrustStore, der: []const u8) error{ InvalidCertificate, CryptoFailed }!void {
        _ = .{ self, der };
        unreachable;
    }

    pub fn addCertificate(self: *TrustStore, cert: *const Certificate) CryptoError!void {
        _ = .{ self, cert };
        unreachable;
    }

    pub const AddPemError = pem.Error || error{ InvalidCertificate, CryptoFailed, OutOfMemory, NoCertificates };

    pub fn addPem(self: *TrustStore, gpa: Allocator, text: []const u8) AddPemError!void {
        _ = .{ self, gpa, text };
        unreachable;
    }

    pub fn count(self: *const TrustStore) usize {
        _ = self;
        unreachable;
    }

    pub const AddPemFileError = Io.Dir.ReadFileAllocError || AddPemError;

    pub fn addPemFile(self: *TrustStore, gpa: Allocator, io: Io, dir: Io.Dir, sub_path: []const u8) AddPemFileError!void {
        _ = .{ self, gpa, io, dir, sub_path };
        unreachable;
    }

    pub const AddPemDirError = Io.Dir.Iterator.Error || Io.Dir.ReadFileAllocError || AddPemError;

    pub fn addPemDir(self: *TrustStore, gpa: Allocator, io: Io, dir: Io.Dir) AddPemDirError!void {
        _ = .{ self, gpa, io, dir };
        unreachable;
    }

    pub fn addBundle(self: *TrustStore, bundle: *const Bundle) (CryptoError || error{NoCertificates})!void {
        _ = .{ self, bundle };
        unreachable;
    }

    pub const AddSystemBundleError = Bundle.RescanError || Io.Dir.Iterator.Error || error{ OutOfMemory, Canceled, CryptoFailed, NoSystemRoots };

    pub fn addSystemBundle(self: *TrustStore, gpa: Allocator, io: Io) AddSystemBundleError!void {
        _ = .{ self, gpa, io };
        unreachable;
    }
};

pub const Error = api.Error || NotEnabled;
pub const ReadError = api.ReadError;
pub const WriteError = api.WriteError;

/// Never made: `client` and `server` fail.
pub const Connection = struct {
    alpn_protocol: ?[]const u8 = null,
    version: ?proto.Version = null,
    suite: ?proto.CipherSuite = null,
    group: ?proto.NamedGroup = null,
    retried: bool = false,
    peer_key_type: ?sig.KeyType = null,
    peer_signature_scheme: ?proto.SignatureScheme = null,
    peer_certificates: []const []const u8 = &.{},

    pub fn deinit(c: *Connection) void {
        _ = c;
        unreachable;
    }

    pub fn serverName(c: *const Connection) ?[]const u8 {
        _ = c;
        unreachable;
    }

    pub fn keyUpdatesSent(c: *const Connection) u64 {
        _ = c;
        unreachable;
    }

    pub fn keyUpdatesReceived(c: *const Connection) u64 {
        _ = c;
        unreachable;
    }

    pub const Reader = struct {
        conn: *Connection,
        interface: Io.Reader,
        err: ?ReadError = null,

        pub const Error = ReadError;
    };

    pub fn reader(c: *Connection, buffer: []u8) Reader {
        _ = .{ c, buffer };
        unreachable;
    }

    pub const Writer = struct {
        conn: *Connection,
        interface: Io.Writer,
        err: ?WriteError = null,

        pub const Error = WriteError;

        pub fn requestKeyUpdate(self: *Writer) WriteError!void {
            _ = self;
            unreachable;
        }

        pub fn close(self: *Writer) WriteError!void {
            _ = self;
            unreachable;
        }
    };

    pub fn writer(c: *Connection, buffer: []u8) Writer {
        _ = .{ c, buffer };
        unreachable;
    }

    /// The native engine's; see its `writerInPlace`.
    pub fn writerInPlace(c: *Connection) Writer {
        _ = c;
        unreachable;
    }

    pub fn close(c: *Connection) WriteError!void {
        _ = c;
        unreachable;
    }
};

pub fn client(input: *Io.Reader, output: *Io.Writer, options: config.Client) Error!Connection {
    _ = .{ input, output, options };
    return error.TlsNotEnabled;
}

pub fn server(input: *Io.Reader, output: *Io.Writer, options: config.Server) Error!Connection {
    _ = .{ input, output, options };
    return error.TlsNotEnabled;
}
