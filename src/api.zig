//! What the public API of both implementations is made of, so that they
//! agree on it: the errors, the states of a connection's directions, and
//! the transport buffer sizes.

const std = @import("std");
const proto = @import("protocol.zig");

/// What a handshake can fail with. `EndOfStream` is the peer going away
/// before it was done; `ReadFailed`/`WriteFailed` are the transport's,
/// whose own error says why. `Canceled` is the task's cancellation while
/// it waited for the connection's lock, under `-Dimpl=libssl`.
pub const Error = proto.LocalError || proto.Alert.Error || error{
    ReadFailed,
    WriteFailed,
    EndOfStream,
    OutOfMemory,
    Canceled,
};

/// What a read or write can fail with: the transport's own failure,
/// something the record layer found, or an alert the peer sent.
pub const Failure = error{
    TlsConnectionTruncated,
    TlsConnectionFailed,
    TlsRecordOverflow,
    TlsBadRecordMac,
    TlsDecodeError,
    TlsUnexpectedMessage,
    TlsIllegalParameter,
    TlsInternalError,
    TlsNoRenegotiation,
    TlsProtocolVersion,
} || proto.Alert.Error;
/// What a read can fail with: the transport reader's failure or the
/// task's cancellation, neither of which ends the connection, or a
/// `Failure`, which does. `Canceled` comes only under `-Dimpl=libssl`, when
/// the task was canceled while it waited for the writing task's turn at
/// libssl; nothing was read, and the read may be retried.
pub const ReadError = error{ ReadFailed, Canceled } || Failure;
/// What a write can fail with: the transport writer's failure or the
/// task's cancellation, neither of which ends the connection, or a
/// `Failure`, the read side's included, since that is where its alert
/// goes out. `Canceled` is as in `ReadError`: what was not encrypted is
/// still in the writer, or was not taken from the caller.
pub const WriteError = error{ WriteFailed, Canceled } || Failure;

pub const State = enum(u8) {
    open,
    /// close_notify went this way, or the transport ended cleanly.
    closed,
    /// A failure ended this direction.
    failed,
};

const header_len = 5;
/// The most plaintext one record carries.
pub const max_plaintext_len = 1 << 14;

/// The transport reader's buffer must hold one whole record: the header
/// and the longest encrypted body a peer may send (RFC 9846 §5.2).
pub const input_buffer_len: usize = header_len + max_plaintext_len + 256;

/// The transport writer's buffer must hold one whole sealed record and, in
/// TLS 1.3, the KeyUpdate that may have to go out ahead of it. A TLS 1.3
/// record adds its content type and a 16-byte tag; the KeyUpdate is a
/// record of its own around a 5-byte message. TLS 1.2 adds less: an 8-byte
/// explicit nonce and the tag. On top of that, the native in-place writer
/// keeps room to move what it holds past a record it seals ahead of it,
/// even when the transport fails: that record's content type and tag, a
/// KeyUpdate, and the next record's header.
pub const output_buffer_len: usize = @max(
    (header_len + max_plaintext_len + 1 + 16) + (header_len + 5 + 1 + 16),
    header_len + max_plaintext_len + 8 + 16,
) + (1 + 16) + (header_len + 5 + 1 + 16) + header_len;

/// `rebase` for the buffered cleartext writers. Their drain may seal part
/// of the buffer, consume it, and then fail on the transport. Zig's
/// default rebase hides the bytes to keep from the drain and, if the drain
/// fails, puts them back without moving them down after what is left, so
/// the writer would hold stale bytes in their place. This moves them on
/// failure too.
pub fn rebase(w: *std.Io.Writer, preserve: usize, minimum_len: usize) std.Io.Writer.Error!void {
    while (w.buffer.len - w.end < minimum_len) {
        const keep = @min(preserve, w.end);
        const tail = w.end;
        const head = tail - keep;
        w.end = head;
        const drained = w.vtable.drain(w, &.{""}, 1);
        std.debug.assert(w.end <= head);
        @memmove(w.buffer[w.end..][0..keep], w.buffer[head..tail]);
        w.end += keep;
        std.debug.assert(0 == try drained);
        std.debug.assert(w.buffer.len - preserve >= minimum_len);
    }
}
