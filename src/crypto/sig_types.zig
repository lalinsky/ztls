//! The signature algorithms and key types, apart from the AWS-LC code
//! that uses them, so that `-Dimpl=none` can name them in its options.

const std = @import("std");
const pem = @import("pem.zig");

/// What a handshake signature computes: the hash and the padding or curve
/// family, not the TLS protocol rules around it. Which TLS signature
/// scheme maps to which algorithm, and what curve a TLS 1.3 ECDSA scheme
/// binds the key to, is the handshake's business.
pub const Algorithm = enum {
    ecdsa_sha256,
    ecdsa_sha384,
    ecdsa_sha512,
    rsa_pss_sha256,
    rsa_pss_sha384,
    rsa_pss_sha512,
    rsa_pkcs1_sha256,
    rsa_pkcs1_sha384,
    rsa_pkcs1_sha512,
    ed25519,
    /// TLS 1.2's last resort, for peers that take nothing else.
    ecdsa_sha1,
    rsa_pkcs1_sha1,

    /// Whether a key of this kind may sign or verify with the algorithm.
    /// ECDSA takes a key on any curve here.
    pub fn suits(a: Algorithm, key_type: KeyType) bool {
        return switch (a) {
            .ecdsa_sha1, .ecdsa_sha256, .ecdsa_sha384, .ecdsa_sha512 => key_type == .ecdsa,
            .rsa_pss_sha256, .rsa_pss_sha384, .rsa_pss_sha512 => key_type == .rsa,
            .rsa_pkcs1_sha1, .rsa_pkcs1_sha256, .rsa_pkcs1_sha384, .rsa_pkcs1_sha512 => key_type == .rsa,
            .ed25519 => key_type == .ed25519,
        };
    }
};

pub const Curve = enum { p256, p384, p521 };

pub const KeyType = union(enum) {
    /// Modulus size in bits.
    rsa: u32,
    ecdsa: Curve,
    ed25519,
};

pub const ParseError = error{ InvalidKey, UnsupportedKey, CryptoFailed, OutOfMemory } || pem.Error;

/// How a private key is encoded.
pub const KeyFormat = enum {
    /// PKCS#8 PrivateKeyInfo, "BEGIN PRIVATE KEY".
    pkcs8,
    /// SEC 1 ECPrivateKey, "BEGIN EC PRIVATE KEY".
    sec1,
    /// PKCS#1 RSAPrivateKey, "BEGIN RSA PRIVATE KEY".
    pkcs1,

    pub fn fromLabel(label: []const u8) ?KeyFormat {
        if (std.mem.eql(u8, label, "PRIVATE KEY")) return .pkcs8;
        if (std.mem.eql(u8, label, "EC PRIVATE KEY")) return .sec1;
        if (std.mem.eql(u8, label, "RSA PRIVATE KEY")) return .pkcs1;
        return null;
    }
};
