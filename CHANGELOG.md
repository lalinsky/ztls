# Changelog

All notable changes to this project will be documented in this file.

## [0.3.3] - 2026-12-16

- Added `verify_host` to `config.Client`. If it is false, the server's certificate must still chain to `root_ca`, but it is not checked against `host`. This is the same as libpq's `sslmode=verify-ca` and MySQL's `VERIFY_CA`. In that case `host` can be empty, and it is only used for SNI.
- Fixed the buffered writer, in both engines, keeping stale bytes when the transport failed during a rebase (`writableSliceGreedyPreserve` and similar) with more than a record buffered. A retry would then send those bytes in place of the ones the rebase was meant to keep.
- The native client no longer sends an empty ALPN protocol name, which RFC 7301 forbids. Both engines now refuse an `alpn_protocols` name that is empty or longer than 255 bytes, in the client and the server config, with `error.TlsInternalError` before anything is sent or read. The libssl client already did.

## [0.3.2] - 2026-12-07

- Added `Connection.Reader.Error` and `Connection.Writer.Error`, the types of their `err` fields, like `std.Io.net.Stream.Reader.Error`.

## [0.3.1] - 2026-12-06

- Added `-Dimpl=none`, for programs where TLS is optional. It has the same API without AWS-LC, except `Certificate.publicKey`. `client`, `server`, `TrustStore.init` and the constructors of `CertKeyPair`, `Certificate` and `PrivateKey` fail with `error.TlsNotEnabled`. AWS-LC's sources are now a lazy dependency, so these builds don't fetch them.
- Added `ztls.enabled`, which is false under `-Dimpl=none`.

## [0.3.0] - 2026-11-25

- Fixed a panic in the native engine on a handshake message whose declared length is near 16 MiB. With `max_handshake_message_len` raised to 16 MiB or more, a peer could crash the process by sending a 4-byte Certificate header, even in ReleaseFast. The default limit of 64 KiB was not affected.
- The libssl server now offers secp521r1 by default, after the other groups. The native engine's defaults are unchanged.
- `output_buffer_len` is 49 bytes larger, 16,482 bytes, for both engines. A connection whose transport writer buffer is smaller panics when it is created, now in every build mode.
- Fixed the in-place writer losing buffered data when a flush failed during a rebase (`writableSliceGreedyPreserve` and similar). The data stays buffered, so a write that was cancelled can still be followed by `close`, which sends it with close_notify.
- Upgraded AWS-LC from 1.73.0 to 5.15.0, the current mainline release. AWS-LC 5.x is the continuation of the 1.x line under its new versioning scheme. It brings fixes to X.509 name constraints and libssl, and assembly for ML-DSA.

## [0.2.1] - 2026-11-14

- A certificate without DNS subject alternative names is now matched against the host by its subject common name, as OpenSSL and libpq do. Self-signed certificates made with only a common name, such as those in PostgreSQL's documentation, are accepted. A certificate that has DNS names is still matched against those only.

## [0.2.0] - 2026-11-14

This release adds an optional engine based on AWS-LC's libssl. Build with `-Dimpl=libssl` to use it with the same ztls API. It supports TLS 1.0 through 1.3 as both client and server, including CBC suites and RSA key exchange. The native engine remains the default and is faster; the libssl engine provides broader compatibility and requires a C++ runtime.

- `config.Client` and `config.Server` now require `io`. The libssl engine uses it to wait for its connection lock without blocking a thread. With this engine, reads, writes and handshakes can return `Canceled`.
- `now` is optional. When omitted, certificate verification reads the current time through `io`.
- Added `min_version` and `max_version` to the client and server options. These and `cipher_suites` can be left as null to use the engine's defaults. The native engine rejects unsupported cipher suites and version ranges.
- `verify_schemes` and `signing_schemes` are now optional and use the engine's defaults. Added the TLS 1.2 schemes `ecdsa_sha1` and `rsa_pkcs1_sha1`: libssl enables them by default, while the native engine requires them to be explicitly listed. `config.known_signature_schemes` lists all supported schemes.
- Added `Connection.keyUpdatesSent` and `Connection.keyUpdatesReceived` to count KeyUpdate messages.
- Removed the `tls12` build option. The native TLS 1.2 client is now always included.
- On x86_64 Windows, `asm` now defaults to false, so builds no longer need NASM. Use `-Dasm=true` to enable AWS-LC's assembly.
- Invalid configurations are rejected before the handshake starts, including group lists with no usable key exchange group and native server configurations with no TLS 1.3 cipher suite.
- Fixed the native client advertising secp521r1 for key exchange, which it does not implement. TLS 1.2 connections can still use P-521 certificates when secp521r1 is listed.
- The native engine now accepts empty handshake records after the handshake. It also handles `close_notify` or transport EOF during a post-handshake message as a clean shutdown, unless `strict_close_notify` requires a truncation error. NewSessionTicket messages larger than the greater of 16 KiB and `max_handshake_message_len` are rejected with `illegal_parameter`.
- Fixed KeyUpdate handling in the native engine. If a peer's update request is pending when `requestKeyUpdate` is called, both updates are sent as required by RFC 8446 §4.6.3. A transport failure during `requestKeyUpdate` no longer discards the pending request.

Interoperability tests, API tests and tlsfuzzer now run against both engines. BoGo and TLS-Anvil continue to test the native engine.

## [0.1.0] - 2026-11-11

The first release. ztls is a TLS library for Zig on AWS-LC's libcrypto, for clients and servers on `std.Io` readers and writers, with independent read and write directions for one task reading while another writes.

- TLS 1.3 client and server, and a TLS 1.2 client for servers that have nothing newer (ECDHE with AES-GCM or ChaCha20-Poly1305 and the extended master secret). The `tls12` build option leaves the TLS 1.2 client out.
- AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305; X25519MLKEM768, X25519, P-256 and P-384 key exchange, with HelloRetryRequest on both sides.
- ECDSA, RSA-PSS and Ed25519 signatures; certificate verification by AWS-LC's X.509 code against a trust store built from PEM or DER, from files, or from the system's roots.
- Server name indication, with the server's certificate picked by name or by a callback, ALPN, and client certificates, requested or required.
- KeyUpdate in both directions and close_notify. Writers have `requestKeyUpdate` and `close`.
- A cleartext reader and writer that are ordinary `std.Io.Reader` and `std.Io.Writer`, plus an in-place writer that encrypts inside the transport buffer. A transport failure, such as a cancelled read or write, does not end the connection: the operation may be retried, and a `defer` under cancel protection can still close cleanly.
- Session resumption, 0-RTT, a TLS 1.2 server, CBC suites and RSA key exchange are left out.

Tested with BoGo, tlsfuzzer and TLS-Anvil, against OpenSSL and Go's `crypto/tls`, and with a survey of real servers: the Chrome UX Report's top 10,000 sites and 5,000 more drawn at random from its list.
