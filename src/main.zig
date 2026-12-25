const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const X25519 = std.crypto.dh.X25519;
const build_options = @import("build_options");

const token_len = 16;
const chunk_len = 64 * 1024;
const tag_len = Aead.tag_length;
const hash_len = 32;
const chunk_header_len = 8 + 4 + hash_len; // global chunk index, length, SHA-256
const max_manifest_len = 8 * 1024 * 1024;
const max_request_len = 1024 * 1024;
const max_connections: u8 = 32;
const default_connections: u8 = 4;
const default_port: u16 = 9348;
const end_marker: u8 = 'M';
const handshake_magic = "MWARP2\x00\x00";
const request_version: u8 = 2;
const work_batch_size = 16;
const max_work_batch = 64;
const stall_timeout_ms: u32 = 8_000;
const label_s2c = "mwarp-v2-data";
const label_c2s = "mwarp-v2-control";
const worker_stack_size = 1024 * 1024;
const watchdog_stack_size = 128 * 1024;

extern "kernel32" fn WriteFile(
    hFile: std.os.windows.HANDLE,
    lpBuffer: [*]const u8,
    nNumberOfBytesToWrite: u32,
    lpNumberOfBytesWritten: ?*u32,
    lpOverlapped: ?*anyopaque,
) callconv(.winapi) std.os.windows.BOOL;

extern "kernel32" fn SetConsoleCtrlHandler(
    handler: ?*const fn (u32) callconv(.winapi) std.os.windows.BOOL,
    add: std.os.windows.BOOL,
) callconv(.winapi) std.os.windows.BOOL;

const IfAddrs = extern struct {
    next: ?*IfAddrs,
    name: ?[*:0]u8,
    flags: c_uint,
    addr: ?*const anyopaque,
    netmask: ?*const anyopaque,
    dstaddr: ?*const anyopaque,
    data: ?*anyopaque,
};

extern "c" fn getifaddrs(ifap: *?*IfAddrs) c_int;
extern "c" fn freeifaddrs(ifa: ?*IfAddrs) void;

const WsaData = extern struct {
    w_version: u16,
    w_high_version: u16,
    description: [257]u8,
    system_status: [129]u8,
    max_sockets: u16,
    max_udp_dg: u16,
    vendor_info: ?*anyopaque,
};

const HostEnt = extern struct {
    name: [*:0]u8,
    aliases: ?*?[*:0]u8,
    addrtype: c_short,
    length: c_short,
    addr_list: ?[*]?[*]u8,
};

extern "ws2_32" fn WSAStartup(version: u16, data: *WsaData) callconv(.winapi) c_int;
extern "ws2_32" fn WSACleanup() callconv(.winapi) c_int;
extern "ws2_32" fn gethostname(name: [*]u8, namelen: c_int) callconv(.winapi) c_int;
extern "ws2_32" fn gethostbyname(name: [*:0]const u8) callconv(.winapi) ?*HostEnt;

fn winCtrlHandler(_: u32) callconv(.winapi) std.os.windows.BOOL {
    std.process.exit(130);
    return .TRUE;
}

fn installSignalHandlers() void {
    if (builtin.os.tag == .windows) {
        _ = SetConsoleCtrlHandler(winCtrlHandler, .TRUE);
    } else {
        const posix = std.posix;
        const Sig = @TypeOf(posix.SIG.INT);
        const handler = struct {
            fn onSignal(sig: Sig) callconv(.c) void {
                const code: i32 = if (sig == posix.SIG.INT) 130 else 143;
                if (builtin.os.tag == .linux) {
                    std.os.linux.exit_group(code);
                } else {
                    std.c._exit(code);
                }
            }
        }.onSignal;
        const act = posix.Sigaction{
            .handler = .{ .handler = handler },
            .mask = std.mem.zeroes(posix.sigset_t),
            .flags = 0,
        };
        posix.sigaction(posix.SIG.INT, &act, null);
        posix.sigaction(posix.SIG.TERM, &act, null);
    }
}

fn writeStdout(bytes: []const u8) void {
    if (builtin.os.tag == .windows) {
        const h = std.os.windows.peb().ProcessParameters.hStdOutput;
        var written: u32 = 0;
        _ = WriteFile(h, bytes.ptr, @intCast(bytes.len), &written, null);
    } else {
        _ = std.posix.system.write(std.posix.STDOUT_FILENO, bytes.ptr, bytes.len);
    }
}

fn warn(comptime fmt: []const u8, args: anytype) void {
    std.debug.print(fmt, args);
}

fn usage() void {
    const text =
        \\
        \\mwarp - direct encrypted file transfer over parallel TCP connections
        \\
        \\Usage:
        \\  mwarp --version
        \\  mwarp receive [--port N] [--connections N] [--out DIR] [--resume]
        \\                [--daemon] [--state FILE] [--reset]
        \\                [--host HOST] [--bind ADDR]
        \\  mwarp send <transfer-hash> <file-or-dir>...
        \\  mwarp send --id NAME <file-or-dir>...
        \\  mwarp s ...                  (alias for send)
        \\  mwarp r ...                  (alias for receive)
        \\  mwarp pin NAME <transfer-hash>
        \\  mwarp unpin NAME
        \\  mwarp pins
        \\
        \\The receiver detects its public address and prints a transfer hash.
        \\The sender dials out to the receiver. No IP addresses are required.
        \\--daemon keeps receiving with one stable persisted transfer hash.
        \\pin saves a receiver's hash under a name for send --id NAME.
        \\--host optionally overrides the public hostname or IP address.
        \\--connections is the number of parallel TCP streams (1-32, default 4).
        \\--resume continues interrupted files from .mwarp-part files.
        \\--out writes received files into an existing directory.
        \\--bind is the local listen address (default 0.0.0.0).
        \\
    ;
    warn("{s}", .{text});
}

// ---------------------------------------------------------------------------
// Transfer hash: m1_<base64url(version, host, port, token, connections)>
// ---------------------------------------------------------------------------

const ticket_payload_max = 1 + 1 + 255 + 2 + token_len + 1;

fn validateHost(host: []const u8) !void {
    if (host.len == 0 or host.len > 255) return error.InvalidHost;
    for (host) |c| {
        if (c <= 0x20 or c == 0x7f or c == '[' or c == ']') return error.InvalidHost;
    }
}

const Ticket = struct {
    host: []const u8,
    port: u16,
    token: [token_len]u8,
    connections: u8,
};

fn formatTicket(allocator: std.mem.Allocator, raw_host: []const u8, port: u16, token: [token_len]u8, connections: u8) ![]u8 {
    if (port == 0 or connections == 0 or connections > max_connections) return error.InvalidTicket;
    var host = raw_host;
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') host = host[1 .. host.len - 1];
    try validateHost(host);
    var payload: [ticket_payload_max]u8 = undefined;
    var p: usize = 0;
    payload[p] = 1;
    p += 1;
    payload[p] = @intCast(host.len);
    p += 1;
    @memcpy(payload[p..][0..host.len], host);
    p += host.len;
    std.mem.writeInt(u16, payload[p..][0..2], port, .big);
    p += 2;
    @memcpy(payload[p..][0..token_len], &token);
    p += token_len;
    payload[p] = connections;
    p += 1;
    const enc_len = std.base64.url_safe_no_pad.Encoder.calcSize(p);
    const out = try allocator.alloc(u8, 3 + enc_len);
    @memcpy(out[0..3], "m1_");
    _ = std.base64.url_safe_no_pad.Encoder.encode(out[3..], payload[0..p]);
    return out;
}

fn parseTicket(allocator: std.mem.Allocator, text: []const u8) !Ticket {
    if (!std.mem.startsWith(u8, text, "m1_")) return error.InvalidTicket;
    const src = text[3..];
    var decoded: [ticket_payload_max]u8 = undefined;
    const n = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(src) catch return error.InvalidTicket;
    if (n < 22 or n > decoded.len) return error.InvalidTicket;
    std.base64.url_safe_no_pad.Decoder.decode(decoded[0..n], src) catch return error.InvalidTicket;
    if (decoded[0] != 1) return error.InvalidTicket;
    const host_len: usize = decoded[1];
    if (n != 1 + 1 + host_len + 2 + token_len + 1) return error.InvalidTicket;
    const host_raw = decoded[2 .. 2 + host_len];
    try validateHost(host_raw);
    var pos: usize = 2 + host_len;
    const port = std.mem.readInt(u16, decoded[pos..][0..2], .big);
    pos += 2;
    var token: [token_len]u8 = undefined;
    @memcpy(&token, decoded[pos..][0..token_len]);
    pos += token_len;
    const connections = decoded[pos];
    if (connections == 0 or connections > max_connections) return error.InvalidTicket;
    if (port == 0) return error.InvalidTicket;
    const host = try allocator.dupe(u8, host_raw);
    return .{ .host = host, .port = port, .token = token, .connections = connections };
}

// ---------------------------------------------------------------------------
// Link: buffered TCP stream.
// ---------------------------------------------------------------------------

const Link = struct {
    io: Io,
    allocator: std.mem.Allocator,
    stream: Io.net.Stream,
    reader: ?Io.net.Stream.Reader = null,
    writer: ?Io.net.Stream.Writer = null,
    rbuf: [64 * 1024]u8 = undefined,
    wbuf: [64 * 1024]u8 = undefined,

    fn initTcp(allocator: std.mem.Allocator, io: Io, stream: Io.net.Stream) !*Link {
        const l = try allocator.create(Link);
        l.* = .{ .io = io, .allocator = allocator, .stream = stream };
        l.reader = l.stream.reader(io, &l.rbuf);
        l.writer = l.stream.writer(io, &l.wbuf);
        return l;
    }

    fn readAll(self: *Link, out: []u8) !void {
        try self.reader.?.interface.readSliceAll(out);
    }

    fn writeAll(self: *Link, data: []const u8) !void {
        try self.writer.?.interface.writeAll(data);
    }

    fn writeParts(self: *Link, parts: []const []const u8) !void {
        for (parts) |p| try self.writer.?.interface.writeAll(p);
    }

    fn flush(self: *Link) !void {
        try self.writer.?.interface.flush();
    }

    fn close(self: *Link) void {
        self.stream.close(self.io);
        self.allocator.destroy(self);
    }

    fn abandon(self: *Link) void {
        self.allocator.destroy(self);
    }
};

// ---------------------------------------------------------------------------
// Encrypted record stream: X25519 handshake bound to the token, then
// ChaCha20-Poly1305 with independent keys and nonce counters per direction.
// ---------------------------------------------------------------------------

fn deriveKey(token: [token_len]u8, shared: [X25519.shared_length]u8, label: []const u8) [Aead.key_length]u8 {
    const prk = Hkdf.extract(&token, &shared);
    var key: [Aead.key_length]u8 = undefined;
    Hkdf.expand(&key, label, prk);
    return key;
}

const Channel = struct {
    allocator: std.mem.Allocator,
    link: *Link,
    in_key: [Aead.key_length]u8,
    out_key: [Aead.key_length]u8,
    in_counter: u64 = 0,
    out_counter: u64 = 0,
    eof: bool = false,

    in_buf: [chunk_len]u8 = undefined,
    out_buf: [chunk_len]u8 = undefined,
    in_len: usize = 0,
    in_pos: usize = 0,
    out_len: usize = 0,

    fn initSender(allocator: std.mem.Allocator, link: *Link, token: [token_len]u8) !*Channel {
        const ch = try allocator.create(Channel);
        ch.* = .{ .allocator = allocator, .link = link, .in_key = undefined, .out_key = undefined };
        errdefer allocator.destroy(ch);

        var kp = X25519.KeyPair.generate(link.io);
        defer std.crypto.secureZero(u8, kp.secret_key[0..]);
        var hs: [8 + X25519.public_length]u8 = undefined;
        @memcpy(hs[0..8], handshake_magic);
        @memcpy(hs[8..], &kp.public_key);
        try link.writeAll(&hs);
        try link.flush();

        var peer_hs: [8 + X25519.public_length]u8 = undefined;
        try link.readAll(&peer_hs);
        if (!std.mem.eql(u8, peer_hs[0..8], handshake_magic)) return error.ProtocolMismatch;
        var shared = try X25519.scalarmult(kp.secret_key, peer_hs[8..][0..X25519.public_length].*);
        defer std.crypto.secureZero(u8, shared[0..]);
        ch.out_key = deriveKey(token, shared, label_s2c);
        ch.in_key = deriveKey(token, shared, label_c2s);
        return ch;
    }

    fn initReceiver(allocator: std.mem.Allocator, link: *Link, token: [token_len]u8) !*Channel {
        const ch = try allocator.create(Channel);
        ch.* = .{ .allocator = allocator, .link = link, .in_key = undefined, .out_key = undefined };
        errdefer allocator.destroy(ch);

        var peer_hs: [8 + X25519.public_length]u8 = undefined;
        try link.readAll(&peer_hs);
        if (!std.mem.eql(u8, peer_hs[0..8], handshake_magic)) return error.ProtocolMismatch;
        const peer_pk: [X25519.public_length]u8 = peer_hs[8..][0..X25519.public_length].*;

        var kp = X25519.KeyPair.generate(link.io);
        defer std.crypto.secureZero(u8, kp.secret_key[0..]);
        var hs: [8 + X25519.public_length]u8 = undefined;
        @memcpy(hs[0..8], handshake_magic);
        @memcpy(hs[8..], &kp.public_key);
        try link.writeAll(&hs);
        try link.flush();

        var shared = try X25519.scalarmult(kp.secret_key, peer_pk);
        defer std.crypto.secureZero(u8, shared[0..]);
        ch.out_key = deriveKey(token, shared, label_c2s);
        ch.in_key = deriveKey(token, shared, label_s2c);
        return ch;
    }

    fn deinit(ch: *Channel) void {
        std.crypto.secureZero(u8, ch.in_key[0..]);
        std.crypto.secureZero(u8, ch.out_key[0..]);
        ch.allocator.destroy(ch);
    }

    fn nextNonce(counter: *u64) [Aead.nonce_length]u8 {
        var nonce: [Aead.nonce_length]u8 = @splat(0);
        std.mem.writeInt(u64, nonce[4..], counter.*, .big);
        counter.* += 1;
        return nonce;
    }

    fn flushFrame(ch: *Channel) !void {
        if (ch.out_len == 0) return;
        const n = ch.out_len;
        ch.out_len = 0;
        var tag: [tag_len]u8 = undefined;
        Aead.encrypt(ch.out_buf[0..n], &tag, ch.out_buf[0..n], &.{}, nextNonce(&ch.out_counter), ch.out_key);
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(n), .big);
        try ch.link.writeParts(&.{ &len_buf, ch.out_buf[0..n], &tag });
    }

    fn writeAll(ch: *Channel, data: []const u8) !void {
        var rest = data;
        while (rest.len > 0) {
            const n = @min(chunk_len - ch.out_len, rest.len);
            @memcpy(ch.out_buf[ch.out_len..][0..n], rest[0..n]);
            ch.out_len += n;
            rest = rest[n..];
            if (ch.out_len == chunk_len) try ch.flushFrame();
        }
    }

    fn flush(ch: *Channel) !void {
        try ch.flushFrame();
        try ch.link.flush();
    }

    fn finish(ch: *Channel) !void {
        try ch.flushFrame();
        var len_buf: [4]u8 = @splat(0);
        var tag: [tag_len]u8 = undefined;
        Aead.encrypt(&.{}, &tag, &.{}, &.{}, nextNonce(&ch.out_counter), ch.out_key);
        try ch.link.writeParts(&.{ &len_buf, &tag });
        try ch.link.flush();
    }

    fn readFrame(ch: *Channel) !void {
        if (ch.eof) return error.EndOfStream;
        var len_buf: [4]u8 = undefined;
        try ch.link.readAll(&len_buf);
        const n = std.mem.readInt(u32, &len_buf, .big);
        if (n > chunk_len) return error.FrameTooLarge;
        if (n > 0) try ch.link.readAll(ch.in_buf[0..n]);
        var tag: [tag_len]u8 = undefined;
        try ch.link.readAll(&tag);
        const nonce = nextNonce(&ch.in_counter);
        if (n == 0) {
            Aead.decrypt(&.{}, &.{}, tag, &.{}, nonce, ch.in_key) catch return error.AuthenticationFailed;
            ch.eof = true;
            return error.EndOfStream;
        }
        Aead.decrypt(ch.in_buf[0..n], ch.in_buf[0..n], tag, &.{}, nonce, ch.in_key) catch return error.AuthenticationFailed;
        ch.in_len = n;
        ch.in_pos = 0;
    }
};

fn readAll(ch: *Channel, out: []u8) !void {
    var rest = out;
    while (rest.len > 0) {
        if (ch.in_pos == ch.in_len) try ch.readFrame();
        const n = @min(rest.len, ch.in_len - ch.in_pos);
        @memcpy(rest[0..n], ch.in_buf[ch.in_pos..][0..n]);
        ch.in_pos += n;
        rest = rest[n..];
    }
}

// ---------------------------------------------------------------------------
// Manifest, chunk mapping, and request encoding
// ---------------------------------------------------------------------------

const FileEntry = struct { rel: []const u8, path: []const u8, size: u64 };
const ManifestFile = struct { rel: []const u8, size: u64 };
const ChunkRef = struct { file_idx: u32, offset: u64, len: u32 };
const ChunkRequest = struct {
    manifest_only: bool,
    peer_idx: u32,
    peer_count: u32,
    skip_bits: []const u8,
};

fn appendInt(list: *std.ArrayList(u8), allocator: std.mem.Allocator, comptime T: type, value: T) !void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buf, value, .big);
    try list.appendSlice(allocator, &buf);
}

fn takeInt(comptime T: type, data: []const u8, pos: *usize) !T {
    if (pos.* + @sizeOf(T) > data.len) return error.InvalidManifest;
    const value = std.mem.readInt(T, data[pos.*..][0..@sizeOf(T)], .big);
    pos.* += @sizeOf(T);
    return value;
}

fn buildManifest(allocator: std.mem.Allocator, files: []const ManifestFile) ![]u8 {
    if (files.len > std.math.maxInt(u32)) return error.ManifestTooLarge;
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try appendInt(&list, allocator, u32, @intCast(files.len));
    for (files) |f| {
        if (f.rel.len > std.math.maxInt(u32)) return error.ManifestTooLarge;
        try appendInt(&list, allocator, u32, @intCast(f.rel.len));
        try list.appendSlice(allocator, f.rel);
        try appendInt(&list, allocator, u64, f.size);
        if (list.items.len > max_manifest_len) return error.ManifestTooLarge;
    }
    return list.toOwnedSlice(allocator);
}

fn parseManifest(allocator: std.mem.Allocator, data: []const u8) ![]ManifestFile {
    var pos: usize = 0;
    const count = try takeInt(u32, data, &pos);
    if (count > 1_000_000 or count > data.len / 12 + 1) return error.ManifestTooLarge;
    const files = try allocator.alloc(ManifestFile, count);
    var filled: usize = 0;
    errdefer {
        for (files[0..filled]) |f| allocator.free(f.rel);
        allocator.free(files);
    }
    var seen = std.StringHashMap(void).init(allocator);
    defer seen.deinit();
    var total: u64 = 0;
    for (files) |*f| {
        const path_len = try takeInt(u32, data, &pos);
        if (pos + path_len > data.len) return error.InvalidManifest;
        f.rel = try allocator.dupe(u8, data[pos .. pos + path_len]);
        filled += 1;
        pos += path_len;
        f.size = try takeInt(u64, data, &pos);
        total = std.math.add(u64, total, f.size) catch return error.ManifestTooLarge;
        if (!safeRelPath(f.rel)) return error.InvalidManifest;
        if (seen.contains(f.rel)) return error.InvalidManifest;
        try seen.put(f.rel, {});
    }
    if (pos != data.len) return error.InvalidManifest;
    return files;
}

fn freeManifestFiles(allocator: std.mem.Allocator, files: []ManifestFile) void {
    for (files) |f| allocator.free(f.rel);
    allocator.free(files);
}

fn fileChunks(size: u64) u64 {
    return size / chunk_len + @intFromBool(size % chunk_len != 0);
}

fn totalChunks(files: []const ManifestFile) u64 {
    var n: u64 = 0;
    for (files) |f| n += fileChunks(f.size);
    return n;
}

fn chunkAt(files: []const ManifestFile, global: u64) !ChunkRef {
    var g = global;
    for (files, 0..) |f, i| {
        const n = fileChunks(f.size);
        if (g < n) {
            const offset = g * chunk_len;
            return .{ .file_idx = @intCast(i), .offset = offset, .len = @intCast(@min(chunk_len, f.size - offset)) };
        }
        g -= n;
    }
    return error.InvalidChunk;
}

fn encodeRequest(allocator: std.mem.Allocator, req: ChunkRequest) ![]u8 {
    if (req.skip_bits.len > max_request_len - 14) return error.InvalidRequest;
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try list.appendSlice(allocator, &.{ request_version, if (req.manifest_only) 1 else 0 });
    try appendInt(&list, allocator, u32, req.peer_idx);
    try appendInt(&list, allocator, u32, req.peer_count);
    try appendInt(&list, allocator, u32, @intCast(req.skip_bits.len));
    try list.appendSlice(allocator, req.skip_bits);
    return list.toOwnedSlice(allocator);
}

fn readRequest(ch: *Channel, allocator: std.mem.Allocator) !ChunkRequest {
    var head: [2]u8 = undefined;
    try readAll(ch, &head);
    if (head[0] != request_version or (head[1] != 0 and head[1] != 1)) return error.InvalidRequest;
    const manifest_only = head[1] == 1;
    var buf: [12]u8 = undefined;
    try readAll(ch, &buf);
    const peer_idx = std.mem.readInt(u32, buf[0..4], .big);
    const peer_count = std.mem.readInt(u32, buf[4..8], .big);
    const bitmap_len = std.mem.readInt(u32, buf[8..12], .big);
    if (peer_count == 0 or peer_count > max_connections or peer_idx >= peer_count) return error.InvalidRequest;
    if (manifest_only and bitmap_len != 0) return error.InvalidRequest;
    if (bitmap_len > max_request_len - 14) return error.InvalidRequest;
    const skip = try allocator.alloc(u8, bitmap_len);
    errdefer allocator.free(skip);
    if (bitmap_len > 0) try readAll(ch, skip);
    return .{ .manifest_only = manifest_only, .peer_idx = peer_idx, .peer_count = peer_count, .skip_bits = skip };
}

const request_kind_manifest: u8 = 1;
const request_kind_work: u8 = 2;
const request_kind_end: u8 = 3;

fn encodeWorkBatch(allocator: std.mem.Allocator, chunks: []const u64) ![]u8 {
    if (chunks.len == 0 or chunks.len > max_work_batch) return error.InvalidRequest;
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try list.appendSlice(allocator, &.{ request_version, request_kind_work });
    try appendInt(&list, allocator, u32, @intCast(chunks.len));
    for (chunks) |g| try appendInt(&list, allocator, u64, g);
    return list.toOwnedSlice(allocator);
}

fn sendWorkBatch(ch: *Channel, allocator: std.mem.Allocator, chunks: []const u64) !void {
    const bytes = try encodeWorkBatch(allocator, chunks);
    defer allocator.free(bytes);
    try ch.writeAll(bytes);
    try ch.flush();
}

fn sendEndMessage(ch: *Channel) !void {
    try ch.writeAll(&.{ request_version, request_kind_end });
    try ch.flush();
}

fn isSkipped(bits: []const u8, g: u64) bool {
    const byte = g / 8;
    if (byte >= bits.len) return false;
    const shift: u3 = @intCast(g % 8);
    return (bits[@intCast(byte)] & (@as(u8, 1) << shift)) != 0;
}

// ---------------------------------------------------------------------------
// Files, resume state, and chunk storage
// ---------------------------------------------------------------------------

fn safeRelPath(rel: []const u8) bool {
    if (rel.len == 0 or rel[0] == '/' or
        std.mem.indexOfScalar(u8, rel, '\\') != null or
        std.mem.indexOfScalar(u8, rel, 0) != null or
        std.mem.indexOfScalar(u8, rel, ':') != null) return false;
    var it = std.mem.splitScalar(u8, rel, '/');
    while (it.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

fn posixRel(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    const out = try allocator.dupe(u8, path);
    for (out) |*c| {
        if (c.* == '\\') c.* = '/';
    }
    return out;
}

fn nativeRel(allocator: std.mem.Allocator, rel: []const u8) ![]u8 {
    const out = try allocator.dupe(u8, rel);
    for (out) |*c| {
        if (c.* == '/') c.* = std.fs.path.sep;
    }
    return out;
}

fn trimTrailingSep(path: []const u8) []const u8 {
    var end = path.len;
    while (end > 0 and (path[end - 1] == '/' or path[end - 1] == '\\')) end -= 1;
    return path[0..end];
}

/// Relative arguments keep their normalized path below the sender's working
/// directory, so `sub/file.txt` arrives as `sub/file.txt`. Absolute arguments
/// contribute only their basename. `.` (directory) means "contents only".
fn sendRelPath(allocator: std.mem.Allocator, clean: []const u8, allow_dot: bool) ![]u8 {
    if (std.fs.path.isAbsolute(clean)) {
        const base = std.fs.path.basename(clean);
        if (base.len == 0) return error.InvalidPath;
        return try posixRel(allocator, base);
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var parts = std.mem.tokenizeAny(u8, clean, "/\\");
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..") or std.mem.indexOfScalar(u8, part, ':') != null) return error.InvalidPath;
        if (out.items.len > 0) try out.append(allocator, '/');
        try out.appendSlice(allocator, part);
    }
    if (out.items.len == 0) {
        if (!allow_dot) return error.InvalidPath;
        return try allocator.dupe(u8, "");
    }
    return try out.toOwnedSlice(allocator);
}

fn collectFiles(allocator: std.mem.Allocator, io: Io, args: []const []const u8) !struct { files: []FileEntry, total: u64 } {
    var files: std.ArrayList(FileEntry) = .empty;
    var total: u64 = 0;
    for (args) |arg| {
        const clean = trimTrailingSep(arg);
        if (clean.len == 0) return error.InvalidPath;
        const st = try Io.Dir.cwd().statFile(io, clean, .{});
        switch (st.kind) {
            .file => {
                try files.append(allocator, .{
                    .rel = try sendRelPath(allocator, clean, false),
                    .path = clean,
                    .size = st.size,
                });
                total = std.math.add(u64, total, st.size) catch return error.TransferTooLarge;
            },
            .directory => {
                const rel = try sendRelPath(allocator, clean, true);
                const prefix: ?[]const u8 = if (rel.len == 0) null else rel;
                const got = try walkDir(allocator, io, clean, prefix);
                try files.appendSlice(allocator, got.files);
                total = std.math.add(u64, total, got.total) catch return error.TransferTooLarge;
            },
            else => return error.UnsupportedFileType,
        }
    }
    if (files.items.len == 0) return error.NoFiles;
    std.mem.sort(FileEntry, files.items, {}, struct {
        fn lessThan(_: void, a: FileEntry, b: FileEntry) bool {
            return std.mem.lessThan(u8, a.rel, b.rel);
        }
    }.lessThan);
    for (files.items[1..], 1..) |f, i| {
        if (std.mem.eql(u8, files.items[i - 1].rel, f.rel)) return error.DuplicatePath;
    }
    return .{ .files = try files.toOwnedSlice(allocator), .total = total };
}

fn walkDir(allocator: std.mem.Allocator, io: Io, dir_path: []const u8, prefix: ?[]const u8) !struct { files: []FileEntry, total: u64 } {
    const clean = trimTrailingSep(dir_path);
    const base = if (clean.len == 0) "." else clean;
    var dir = try Io.Dir.cwd().openDir(io, base, .{ .iterate = true });
    defer dir.close(io);
    var files: std.ArrayList(FileEntry) = .empty;
    var walker = try dir.walk(allocator);
    defer walker.deinit();
    var total: u64 = 0;
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        const st = try entry.dir.statFile(io, entry.basename, .{});
        const rel_raw = if (prefix) |p|
            try std.fmt.allocPrint(allocator, "{s}/{s}", .{ p, entry.path })
        else
            try allocator.dupe(u8, entry.path);
        const path = if (std.mem.eql(u8, base, "."))
            try allocator.dupe(u8, entry.path)
        else
            try std.fmt.allocPrint(allocator, "{s}/{s}", .{ base, entry.path });
        try files.append(allocator, .{
            .rel = try posixRel(allocator, rel_raw),
            .path = path,
            .size = st.size,
        });
        total = std.math.add(u64, total, st.size) catch return error.TransferTooLarge;
    }
    return .{ .files = try files.toOwnedSlice(allocator), .total = total };
}

/// Verifies each full 64 KiB chunk of a `.mwarp-part` against its `.sha`
/// sidecar, truncates both to the last verified chunk, and returns that size.
fn verifiedPartSize(allocator: std.mem.Allocator, io: Io, dir: Io.Dir, basename: []const u8) !u64 {
    const hash_name = try std.fmt.allocPrint(allocator, "{s}.sha", .{basename});
    defer allocator.free(hash_name);
    const file = dir.openFile(io, basename, .{ .mode = .read_write }) catch |err| switch (err) {
        error.FileNotFound => {
            if (dir.openFile(io, hash_name, .{ .mode = .read_write })) |h| {
                h.setLength(io, 0) catch {};
                h.close(io);
            } else |_| {}
            return 0;
        },
        else => return err,
    };
    defer file.close(io);
    const hashes = dir.openFile(io, hash_name, .{ .mode = .read_write }) catch |err| switch (err) {
        error.FileNotFound => {
            try file.setLength(io, 0);
            return 0;
        },
        else => return err,
    };
    defer hashes.close(io);

    var buf: [chunk_len]u8 = undefined;
    var hash_buf: [hash_len]u8 = undefined;
    var chunks: u64 = 0;
    while (true) {
        const n = try file.readPositionalAll(io, &buf, chunks * chunk_len);
        if (n < chunk_len) break;
        const hn = try hashes.readPositionalAll(io, &hash_buf, chunks * hash_len);
        if (hn != hash_len) break;
        var digest: [hash_len]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(buf[0..chunk_len], &digest, .{});
        if (!std.mem.eql(u8, &digest, &hash_buf)) break;
        chunks += 1;
    }
    const size = chunks * chunk_len;
    try file.setLength(io, size);
    try hashes.setLength(io, chunks * hash_len);
    return size;
}

fn verifiedChunks(allocator: std.mem.Allocator, io: Io, out_dir: Io.Dir, files: []const ManifestFile, do_resume: bool) ![]std.atomic.Value(bool) {
    const nchunks = std.math.cast(usize, totalChunks(files)) orelse return error.TooManyChunks;
    const done = try allocator.alloc(std.atomic.Value(bool), nchunks);
    for (done) |*d| d.* = .init(false);
    if (!do_resume) return done;
    var base: u64 = 0;
    for (files) |f| {
        const n_file_chunks = fileChunks(f.size);
        const native = try nativeRel(allocator, f.rel);
        defer allocator.free(native);
        const part_name = try std.fmt.allocPrint(allocator, "{s}.mwarp-part", .{native});
        defer allocator.free(part_name);
        const size = try verifiedPartSize(allocator, io, out_dir, part_name);
        const n: u64 = @min(n_file_chunks, size / chunk_len);
        var k: u64 = 0;
        while (k < n) : (k += 1) {
            done[@intCast(base + k)].store(true, .release);
        }
        base += n_file_chunks;
    }
    return done;
}

fn buildSkipBitmap(allocator: std.mem.Allocator, done: []const std.atomic.Value(bool)) ![]u8 {
    const len = (done.len + 7) / 8;
    const bits = try allocator.alloc(u8, len);
    @memset(bits, 0);
    for (done, 0..) |d, i| {
        if (d.load(.acquire)) bits[i / 8] |= @as(u8, 1) << @intCast(i % 8);
    }
    return bits;
}

const ChunkWriter = struct {
    allocator: std.mem.Allocator,
    io: Io,
    out_dir: Io.Dir,
    files: []const ManifestFile,
    open_idx: usize = std.math.maxInt(usize),
    part: Io.File = undefined,
    sha: Io.File = undefined,

    fn write(self: *ChunkWriter, c: ChunkRef, data: []const u8, digest: *const [hash_len]u8) !void {
        if (c.file_idx != self.open_idx) {
            if (self.open_idx != std.math.maxInt(usize)) {
                self.part.close(self.io);
                self.sha.close(self.io);
                self.open_idx = std.math.maxInt(usize);
            }
            const native = try nativeRel(self.allocator, self.files[c.file_idx].rel);
            defer self.allocator.free(native);
            const part_name = try std.fmt.allocPrint(self.allocator, "{s}.mwarp-part", .{native});
            defer self.allocator.free(part_name);
            const sha_name = try std.fmt.allocPrint(self.allocator, "{s}.sha", .{part_name});
            defer self.allocator.free(sha_name);
            const part = try self.out_dir.openFile(self.io, part_name, .{ .mode = .read_write });
            errdefer part.close(self.io);
            const sha = try self.out_dir.openFile(self.io, sha_name, .{ .mode = .read_write });
            self.part = part;
            self.sha = sha;
            self.open_idx = c.file_idx;
        }
        try self.part.writePositionalAll(self.io, data, c.offset);
        try self.sha.writePositionalAll(self.io, digest, (c.offset / chunk_len) * hash_len);
    }

    fn deinit(self: *ChunkWriter) void {
        if (self.open_idx != std.math.maxInt(usize)) {
            self.part.close(self.io);
            self.sha.close(self.io);
            self.open_idx = std.math.maxInt(usize);
        }
    }
};

fn prepareParts(allocator: std.mem.Allocator, io: Io, out_dir: Io.Dir, files: []const ManifestFile, keep: bool) !void {
    for (files) |f| {
        const native = try nativeRel(allocator, f.rel);
        defer allocator.free(native);
        if (std.fs.path.dirname(native)) |dir| {
            if (dir.len > 0) try out_dir.createDirPath(io, dir);
        }
        const part_name = try std.fmt.allocPrint(allocator, "{s}.mwarp-part", .{native});
        defer allocator.free(part_name);
        const sha_name = try std.fmt.allocPrint(allocator, "{s}.sha", .{part_name});
        defer allocator.free(sha_name);
        const part = if (keep)
            out_dir.openFile(io, part_name, .{ .mode = .read_write }) catch try out_dir.createFile(io, part_name, .{})
        else
            try out_dir.createFile(io, part_name, .{});
        part.close(io);
        const sha = if (keep)
            out_dir.openFile(io, sha_name, .{ .mode = .read_write }) catch try out_dir.createFile(io, sha_name, .{})
        else
            try out_dir.createFile(io, sha_name, .{});
        sha.close(io);
    }
}

fn finalizeParts(allocator: std.mem.Allocator, io: Io, out_dir: Io.Dir, files: []const ManifestFile, done: []const std.atomic.Value(bool)) !void {
    for (done) |d| {
        if (!d.load(.acquire)) return error.IncompleteTransfer;
    }
    for (files) |f| {
        const native = try nativeRel(allocator, f.rel);
        defer allocator.free(native);
        const part_name = try std.fmt.allocPrint(allocator, "{s}.mwarp-part", .{native});
        defer allocator.free(part_name);
        const sha_name = try std.fmt.allocPrint(allocator, "{s}.sha", .{part_name});
        defer allocator.free(sha_name);
        const st = try out_dir.statFile(io, part_name, .{});
        if (st.size != f.size) return error.IncompleteTransfer;
        try out_dir.rename(part_name, out_dir, native, io);
        out_dir.deleteFile(io, sha_name) catch {};
        warn("received {s} ({d} bytes)\n", .{ native, f.size });
    }
}

// ---------------------------------------------------------------------------
// Protocol: request, manifest, chunk stream
// ---------------------------------------------------------------------------

fn sendRequest(ch: *Channel, allocator: std.mem.Allocator, req: ChunkRequest) !void {
    const bytes = try encodeRequest(allocator, req);
    defer allocator.free(bytes);
    try ch.writeAll(bytes);
    try ch.flush();
}

fn readManifestFromChannel(allocator: std.mem.Allocator, ch: *Channel) ![]ManifestFile {
    var hdr: [4]u8 = undefined;
    try readAll(ch, &hdr);
    const mlen = std.mem.readInt(u32, &hdr, .big);
    if (mlen > max_manifest_len) return error.ManifestTooLarge;
    const mdata = try allocator.alloc(u8, mlen);
    defer allocator.free(mdata);
    try readAll(ch, mdata);
    return try parseManifest(allocator, mdata);
}

fn fetchManifest(allocator: std.mem.Allocator, ch: *Channel) ![]ManifestFile {
    try sendRequest(ch, allocator, .{
        .manifest_only = true,
        .peer_idx = 0,
        .peer_count = 1,
        .skip_bits = &.{},
    });
    const files = try readManifestFromChannel(allocator, ch);
    errdefer freeManifestFiles(allocator, files);
    var marker: [1]u8 = undefined;
    try readAll(ch, &marker);
    if (marker[0] != end_marker) return error.TruncatedTransfer;
    return files;
}

fn manifestsEqual(a: []const ManifestFile, b: []const ManifestFile) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (x.size != y.size or !std.mem.eql(u8, x.rel, y.rel)) return false;
    }
    return true;
}

const SendState = struct {
    receiver_finished: std.atomic.Value(bool) = .init(false),
};

const WorkerWatch = struct {
    io: Io,
    stream: Io.net.Stream,
    active: std.atomic.Value(bool) = .init(false),
    last_progress: std.atomic.Value(u32) = .init(0),
    done: std.atomic.Value(bool) = .init(false),
    expired: bool = false,
    closed: bool = false,
};

fn watchWorker(w: *WorkerWatch) void {
    while (true) {
        if (w.done.load(.acquire)) return;
        std.Io.sleep(w.io, .{ .nanoseconds = 100 * std.time.ns_per_ms }, .awake) catch return;
        if (w.done.load(.acquire)) return;
        if (!w.active.load(.acquire)) continue;
        const last = w.last_progress.load(.acquire);
        if (nowMsU32(w.io) -% last <= stall_timeout_ms) continue;
        w.expired = true;
        if (builtin.os.tag == .windows) {
            w.stream.close(w.io);
            w.closed = true;
        } else {
            w.stream.shutdown(w.io, .both) catch {};
        }
        return;
    }
}

fn releaseWorkerLink(link: *Link, watch: *WorkerWatch) void {
    if (watch.expired and watch.closed) link.abandon() else link.close();
}

const WorkQueue = struct {
    allocator: std.mem.Allocator,
    done: []std.atomic.Value(bool),
    completed: std.atomic.Value(u32),
    nchunks: u64,
    next: u64 = 0,
    retry: std.ArrayList(u64) = .empty,
    lock: SpinLock = .{},

    fn init(allocator: std.mem.Allocator, done: []std.atomic.Value(bool)) !WorkQueue {
        if (done.len > std.math.maxInt(u32)) return error.TransferTooLarge;
        var initial: u32 = 0;
        for (done) |d| {
            if (d.load(.acquire)) initial += 1;
        }
        var queue: WorkQueue = .{
            .allocator = allocator,
            .done = done,
            .completed = std.atomic.Value(u32).init(initial),
            .nchunks = @intCast(done.len),
        };
        try queue.retry.ensureTotalCapacity(allocator, work_batch_size * @as(usize, max_connections));
        return queue;
    }

    fn deinit(self: *WorkQueue) void {
        self.retry.deinit(self.allocator);
    }

    fn allDone(self: *const WorkQueue) bool {
        return @as(u64, self.completed.load(.acquire)) == self.nchunks;
    }

    fn takeBatch(self: *WorkQueue, out: *[work_batch_size]u64) usize {
        self.lock.lock();
        defer self.lock.unlock();
        var n: usize = 0;
        while (n < work_batch_size) {
            var g: u64 = undefined;
            if (self.retry.items.len > 0) {
                g = self.retry.pop().?;
                if (self.done[@intCast(g)].load(.acquire)) continue;
            } else if (self.next < self.nchunks) {
                g = self.next;
                self.next += 1;
                if (self.done[@intCast(g)].load(.acquire)) continue;
            } else break;
            out[n] = g;
            n += 1;
        }
        return n;
    }

    fn requeue(self: *WorkQueue, chunks: []const u64) void {
        self.lock.lock();
        defer self.lock.unlock();
        for (chunks) |g| {
            if (!self.done[@intCast(g)].load(.acquire)) {
                self.retry.appendAssumeCapacity(g);
            }
        }
    }
};

fn serveOne(
    allocator: std.mem.Allocator,
    link: *Link,
    token: [token_len]u8,
    files: []const FileEntry,
    state: *SendState,
    watch: *WorkerWatch,
) !void {
    const ch = try Channel.initSender(allocator, link, token);
    defer ch.deinit();
    watch.last_progress.store(nowMsU32(link.io), .release);
    watch.active.store(false, .release);

    const manifest_files = try allocator.alloc(ManifestFile, files.len);
    defer allocator.free(manifest_files);
    for (files, manifest_files) |f, *m| m.* = .{ .rel = f.rel, .size = f.size };
    const manifest = try buildManifest(allocator, manifest_files);
    defer allocator.free(manifest);

    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, @intCast(manifest.len), .big);
    var file_buf: [chunk_len]u8 = undefined;
    var open_idx: usize = std.math.maxInt(usize);
    var file: Io.File = undefined;
    defer if (open_idx != std.math.maxInt(usize)) file.close(link.io);
    const nchunks = totalChunks(manifest_files);

    while (true) {
        var head: [2]u8 = undefined;
        try readAll(ch, &head);
        watch.last_progress.store(nowMsU32(link.io), .release);
        watch.active.store(true, .release);
        if (head[0] != request_version) return error.InvalidRequest;
        switch (head[1]) {
            request_kind_manifest => {
                var buf: [12]u8 = undefined;
                try readAll(ch, &buf);
                const peer_idx = std.mem.readInt(u32, buf[0..4], .big);
                const peer_count = std.mem.readInt(u32, buf[4..8], .big);
                const bitmap_len = std.mem.readInt(u32, buf[8..12], .big);
                if (peer_idx != 0 or peer_count != 1 or bitmap_len != 0) return error.InvalidRequest;
                try ch.writeAll(&hdr);
                try ch.writeAll(manifest);
                try ch.writeAll(&.{end_marker});
                try ch.flush();
                watch.last_progress.store(nowMsU32(link.io), .release);
                watch.active.store(false, .release);
            },
            request_kind_work => {
                var cbuf: [4]u8 = undefined;
                try readAll(ch, &cbuf);
                const count = std.mem.readInt(u32, &cbuf, .big);
                if (count == 0 or count > max_work_batch) return error.InvalidRequest;
                var gbuf: [max_work_batch * 8]u8 = undefined;
                try readAll(ch, gbuf[0 .. @as(usize, count) * 8]);
                var idx: usize = 0;
                while (idx < count) : (idx += 1) {
                    const g = std.mem.readInt(u64, gbuf[idx * 8 ..][0..8], .big);
                    if (g >= nchunks) return error.InvalidChunk;
                    const c = try chunkAt(manifest_files, g);
                    if (c.file_idx != open_idx) {
                        if (open_idx != std.math.maxInt(usize)) file.close(link.io);
                        file = try Io.Dir.cwd().openFile(link.io, files[c.file_idx].path, .{});
                        open_idx = c.file_idx;
                    }
                    const n = try file.readPositionalAll(link.io, file_buf[0..c.len], c.offset);
                    if (n != c.len) return error.UnexpectedEndOfFile;
                    var digest: [hash_len]u8 = undefined;
                    std.crypto.hash.sha2.Sha256.hash(file_buf[0..c.len], &digest, .{});
                    var cheader: [chunk_header_len]u8 = undefined;
                    std.mem.writeInt(u64, cheader[0..8], g, .big);
                    std.mem.writeInt(u32, cheader[8..12], c.len, .big);
                    @memcpy(cheader[12..chunk_header_len], &digest);
                    try ch.writeAll(&cheader);
                    try ch.writeAll(file_buf[0..c.len]);
                    watch.last_progress.store(nowMsU32(link.io), .release);
                }
                try ch.flush();
                watch.last_progress.store(nowMsU32(link.io), .release);
                watch.active.store(false, .release);
            },
            request_kind_end => {
                state.receiver_finished.store(true, .release);
                return;
            },
            else => return error.InvalidRequest,
        }
    }
}

fn removePending(pending: []u64, pending_count: *usize, g: u64) void {
    var i: usize = 0;
    while (i < pending_count.*) : (i += 1) {
        if (pending[i] == g) {
            pending[i] = pending[pending_count.* - 1];
            pending_count.* -= 1;
            return;
        }
    }
}

fn receiveWorkSession(
    allocator: std.mem.Allocator,
    ch: *Channel,
    writer: *ChunkWriter,
    expected: []const ManifestFile,
    queue: *WorkQueue,
    progress: *Progress,
    watch: *WorkerWatch,
    pending: []u64,
    pending_count: *usize,
) !void {
    const io = ch.link.io;
    var batch: [work_batch_size]u64 = undefined;
    var buf: [chunk_len]u8 = undefined;
    while (!queue.allDone()) {
        const count = queue.takeBatch(&batch);
        if (count == 0) {
            try std.Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake);
            continue;
        }
        @memcpy(pending[0..count], batch[0..count]);
        pending_count.* = count;
        watch.last_progress.store(nowMsU32(io), .release);
        watch.active.store(true, .release);
        try sendWorkBatch(ch, allocator, batch[0..count]);
        for (batch[0..count]) |g| {
            var cheader: [chunk_header_len]u8 = undefined;
            try readAll(ch, &cheader);
            const hg = std.mem.readInt(u64, cheader[0..8], .big);
            const len = std.mem.readInt(u32, cheader[8..12], .big);
            if (hg != g) return error.InvalidChunk;
            const c = try chunkAt(expected, g);
            if (len != c.len or len == 0 or len > chunk_len) return error.InvalidChunk;
            var digest: [hash_len]u8 = undefined;
            @memcpy(&digest, cheader[12..chunk_header_len]);
            try readAll(ch, buf[0..len]);
            var actual: [hash_len]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(buf[0..len], &actual, .{});
            if (!std.mem.eql(u8, &digest, &actual)) return error.ChunkHashMismatch;
            if (!queue.done[@intCast(g)].load(.acquire)) {
                try writer.write(c, buf[0..len], &digest);
                if (!queue.done[@intCast(g)].swap(true, .acq_rel)) {
                    _ = queue.completed.fetchAdd(1, .acq_rel);
                    progress.add(len);
                }
            }
            removePending(pending, pending_count, g);
            watch.last_progress.store(nowMsU32(io), .release);
        }
        watch.active.store(false, .release);
    }
    watch.active.store(false, .release);
    try sendEndMessage(ch);
}

// ---------------------------------------------------------------------------
// Shared receive progress
// ---------------------------------------------------------------------------

const SpinLock = struct {
    state: std.atomic.Value(bool) = .init(false),

    fn lock(self: *SpinLock) void {
        while (self.state.swap(true, .acquire)) std.atomic.spinLoopHint();
    }

    fn unlock(self: *SpinLock) void {
        self.state.store(false, .release);
    }
};

const Progress = struct {
    io: Io,
    lock_state: SpinLock = .{},
    received: u64,
    total: u64,
    last_ms: i64,
    last_bytes: u64,
    line_len: usize = 0,

    fn init(io: Io, total: u64, initial: u64) Progress {
        const now = nowMs(io);
        return .{ .io = io, .received = initial, .total = total, .last_ms = now, .last_bytes = initial };
    }

    fn add(self: *Progress, n: u64) void {
        self.lock_state.lock();
        defer self.lock_state.unlock();
        self.received += n;
        const now = nowMs(self.io);
        if (now - self.last_ms < 1000) return;
        const dt: f64 = @floatFromInt(@max(@as(i64, 1), now - self.last_ms));
        const total_f: f64 = @floatFromInt(@max(@as(u64, 1), self.total));
        const recv_f: f64 = @floatFromInt(self.received);
        const speed_mib = @as(f64, @floatFromInt(self.received - self.last_bytes)) / (dt / 1000.0) / (1024.0 * 1024.0);
        var pad_buf: [256]u8 = undefined;
        const line = std.fmt.bufPrint(&pad_buf, "\rprogress: {d:.1}/{d:.1} MiB ({d:.1}%) {d:.2} MiB/s", .{ recv_f / (1024.0 * 1024.0), total_f / (1024.0 * 1024.0), recv_f * 100.0 / total_f, speed_mib }) catch "";
        if (line.len < self.line_len) {
            @memset(pad_buf[line.len..self.line_len], ' ');
            warn("{s}", .{pad_buf[0..self.line_len]});
        } else {
            warn("{s}", .{line});
            self.line_len = line.len;
        }
        self.last_ms = now;
        self.last_bytes = self.received;
    }

    fn finish(self: *Progress) void {
        self.lock_state.lock();
        defer self.lock_state.unlock();
        if (self.line_len > 0) {
            warn("\n", .{});
            self.line_len = 0;
        }
    }
};

fn nowMs(io: Io) i64 {
    return Io.Timestamp.now(io, .real).toMilliseconds();
}

fn nowMsU32(io: Io) u32 {
    const ms = nowMs(io);
    return @truncate(@as(u64, @intCast(@max(ms, 0))));
}

// ---------------------------------------------------------------------------
// Reverse TCP receiver (listener)
// ---------------------------------------------------------------------------

const ReceiveOpts = struct {
    host: ?[]const u8,
    bind: []const u8,
    port: u16,
    port_set: bool = false,
    connections: u8,
    connections_set: bool = false,
    out: []const u8,
    do_resume: bool,
    daemon: bool = false,
    state_path: ?[]const u8 = null,
    reset: bool = false,
};

const ReceivedSession = struct { link: *Link, ch: *Channel };

fn closeSession(s: *ReceivedSession) void {
    s.ch.deinit();
    s.link.close();
}

const ReceiverWorkerCtx = struct {
    allocator: std.mem.Allocator,
    session: ReceivedSession,
    out_dir: Io.Dir,
    manifest: []const ManifestFile,
    queue: *WorkQueue,
    progress: *Progress,
    result: ?anyerror = null,
};

fn receiverWorker(ctx: *ReceiverWorkerCtx) void {
    var writer = ChunkWriter{ .allocator = ctx.allocator, .io = ctx.session.link.io, .out_dir = ctx.out_dir, .files = ctx.manifest };
    defer writer.deinit();
    var watch = WorkerWatch{ .io = ctx.session.link.io, .stream = ctx.session.link.stream };
    watch.last_progress.store(nowMsU32(ctx.session.link.io), .release);
    var watch_thread: ?std.Thread = null;
    if (std.Thread.spawn(.{ .stack_size = watchdog_stack_size }, watchWorker, .{&watch})) |t| {
        watch_thread = t;
    } else |_| {}
    var pending: [work_batch_size]u64 = undefined;
    var pending_count: usize = 0;
    receiveWorkSession(ctx.allocator, ctx.session.ch, &writer, ctx.manifest, ctx.queue, ctx.progress, &watch, pending[0..], &pending_count) catch |err| {
        if (pending_count > 0) ctx.queue.requeue(pending[0..pending_count]);
        ctx.result = err;
    };
    watch.done.store(true, .release);
    if (watch_thread) |t| t.join();
    ctx.session.ch.deinit();
    releaseWorkerLink(ctx.session.link, &watch);
}

const handshake_timeout_ms: u64 = 15_000;

const HandshakeWatch = struct {
    io: Io,
    stream: Io.net.Stream,
    done: std.atomic.Value(bool) = .init(false),
    expired: bool = false,
    closed: bool = false,
};

fn watchHandshake(w: *HandshakeWatch) void {
    const tick_ms: u64 = 5;
    var slept: u64 = 0;
    while (slept < handshake_timeout_ms) {
        if (w.done.load(.acquire)) return;
        std.Io.sleep(w.io, .{ .nanoseconds = tick_ms * std.time.ns_per_ms }, .awake) catch return;
        slept += tick_ms;
        if (w.done.load(.acquire)) return;
    }
    if (!w.done.swap(true, .acq_rel)) {
        w.expired = true;
        if (builtin.os.tag == .windows) {
            // Zig's Windows AFD shutdown can leave a pending read blocked;
            // closing the handle cancels it.
            w.stream.close(w.io);
            w.closed = true;
        } else {
            w.stream.shutdown(w.io, .both) catch {};
        }
    }
}

fn receiveBatch(allocator: std.mem.Allocator, io: Io, server: *Io.net.Server, token: [token_len]u8, opts: ReceiveOpts, out_dir: Io.Dir) !void {
    const n: usize = opts.connections;
    const sessions = try allocator.alloc(ReceivedSession, n);
    defer allocator.free(sessions);
    var ready: usize = 0;
    defer {
        var k = ready;
        while (k > 0) {
            k -= 1;
            closeSession(&sessions[k]);
        }
    }
    var manifest_opt: ?[]ManifestFile = null;
    defer if (manifest_opt) |mf| freeManifestFiles(allocator, mf);
    var done_opt: ?[]std.atomic.Value(bool) = null;
    defer if (done_opt) |d| allocator.free(d);
    var progress_opt: ?*Progress = null;
    defer if (progress_opt) |p| {
        p.finish();
        allocator.destroy(p);
    };

    var i: usize = 0;
    while (i < n) {
        const stream = try server.accept(io);
        var watch = HandshakeWatch{ .io = io, .stream = stream };
        var watch_thread: ?std.Thread = null;
        if (std.Thread.spawn(.{ .stack_size = watchdog_stack_size }, watchHandshake, .{&watch})) |t| {
            watch_thread = t;
        } else |_| {}
        var link_opt: ?*Link = null;
        var ch_opt: ?*Channel = null;
        var ok = false;
        var first_set = false;
        auth: {
            link_opt = Link.initTcp(allocator, io, stream) catch break :auth;
            ch_opt = Channel.initReceiver(allocator, link_opt.?, token) catch break :auth;
            if (i == 0) {
                const mf = fetchManifest(allocator, ch_opt.?) catch break :auth;
                const d = verifiedChunks(allocator, io, out_dir, mf, opts.do_resume) catch {
                    freeManifestFiles(allocator, mf);
                    break :auth;
                };
                prepareParts(allocator, io, out_dir, mf, opts.do_resume) catch {
                    allocator.free(d);
                    freeManifestFiles(allocator, mf);
                    break :auth;
                };
                manifest_opt = mf;
                done_opt = d;
                first_set = true;
            } else {
                const mf = fetchManifest(allocator, ch_opt.?) catch break :auth;
                const same = manifestsEqual(manifest_opt.?, mf);
                freeManifestFiles(allocator, mf);
                if (!same) break :auth;
            }
            ok = true;
        }
        watch.done.store(true, .release);
        if (watch_thread) |t| t.join();
        if (ok and !watch.expired) {
            sessions[i] = .{ .link = link_opt.?, .ch = ch_opt.? };
            ready = i + 1;
            i += 1;
        } else {
            if (ch_opt) |ch| ch.deinit();
            if (watch.expired and watch.closed) {
                if (link_opt) |link| link.abandon();
            } else {
                if (link_opt) |link| link.close() else stream.close(io);
            }
            if (first_set) {
                if (manifest_opt) |mf| freeManifestFiles(allocator, mf);
                manifest_opt = null;
                if (done_opt) |d| allocator.free(d);
                done_opt = null;
            }
            warn("ignored failed connection ({s})\n", .{if (watch.expired) "timeout" else "handshake failed"});
        }
    }

    const mf = manifest_opt.?;
    const done = done_opt.?;
    var queue = try WorkQueue.init(allocator, done);
    defer queue.deinit();

    var total_bytes: u64 = 0;
    for (mf) |f| total_bytes += f.size;
    var initial_bytes: u64 = 0;
    {
        var base: u64 = 0;
        for (mf) |f| {
            const nchunks = fileChunks(f.size);
            var k: u64 = 0;
            while (k < nchunks) : (k += 1) {
                if (done[@intCast(base + k)].load(.acquire)) {
                    initial_bytes += @min(@as(u64, chunk_len), f.size - k * chunk_len);
                }
            }
            base += nchunks;
        }
    }
    const progress = try allocator.create(Progress);
    progress.* = Progress.init(io, total_bytes, initial_bytes);
    progress_opt = progress;

    const ctxs = try allocator.alloc(ReceiverWorkerCtx, n);
    defer allocator.free(ctxs);
    const threads = try allocator.alloc(?std.Thread, n);
    defer allocator.free(threads);
    for (ctxs, 0..) |*ctx, idx| {
        threads[idx] = null;
        ctx.* = .{
            .allocator = allocator,
            .session = sessions[idx],
            .out_dir = out_dir,
            .manifest = mf,
            .queue = &queue,
            .progress = progress,
            .result = null,
        };
    }
    ready = 0; // worker contexts now own the sessions
    for (ctxs, 0..) |*ctx, idx| {
        if (std.Thread.spawn(.{ .stack_size = worker_stack_size }, receiverWorker, .{ctx})) |t| {
            threads[idx] = t;
        } else |_| {
            receiverWorker(ctx);
        }
    }
    for (threads) |maybe| {
        if (maybe) |t| t.join();
    }
    progress.finish();
    var first_err: ?anyerror = null;
    for (ctxs) |ctx| {
        if (ctx.result) |err| {
            warn("receiver connection failed: {s}\n", .{@errorName(err)});
            if (first_err == null) first_err = err;
        }
    }
    if (!queue.allDone()) {
        if (first_err) |err| return err;
        return error.IncompleteTransfer;
    }
    try finalizeParts(allocator, io, out_dir, mf, done);
}

fn resolveBind(io: Io, bind: []const u8, port: u16) !Io.net.IpAddress {
    if (Io.net.IpAddress.parseIp4(bind, port)) |a| return a else |_| {}
    if (Io.net.IpAddress.resolve(io, bind, port)) |a| return a else |_| {}
    return error.InvalidBindAddress;
}

const public_ip_urls = [_][]const u8{
    "https://api.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://ifconfig.me/ip",
};

fn fetchPublicIpText(allocator: std.mem.Allocator, io: Io, url: []const u8) ![]u8 {
    var buf: [128]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    var client = std.http.Client{ .allocator = allocator, .io = io };
    defer client.deinit();
    const result = try client.fetch(.{
        .location = .{ .url = url },
        .response_writer = &writer,
    });
    if (result.status != .ok) return error.PublicAddressUnavailable;
    const text = std.mem.trim(u8, buf[0..writer.end], " \t\r\n");
    if (text.len == 0 or text.len > 64) return error.PublicAddressUnavailable;
    return try allocator.dupe(u8, text);
}

fn ipv4Score(ip: [4]u8, allow_private: bool) u8 {
    if (ip[0] == 0 or ip[0] == 127) return 0;
    if (ip[0] == 169 and ip[1] == 254) return 0;
    const private = ip[0] == 10 or
        (ip[0] == 172 and ip[1] >= 16 and ip[1] <= 31) or
        (ip[0] == 192 and ip[1] == 168) or
        (ip[0] == 100 and ip[1] >= 64 and ip[1] <= 127);
    if (private) return if (allow_private) 1 else 0;
    return 4;
}

/// Finds a usable local IPv4 address without contacting any external service.
/// On a VPS the public interface address is found directly.
fn detectLocalHost(allocator: std.mem.Allocator, io: Io, allow_private: bool) ![]const u8 {
    if (builtin.os.tag == .windows) return detectLocalHostWindows(allocator, allow_private);
    if (builtin.os.tag == .linux) return detectLocalHostLinux(allocator, io, allow_private);
    var list: ?*IfAddrs = null;
    if (getifaddrs(&list) != 0) return error.NoLocalAddress;
    defer freeifaddrs(list);
    var best_ip: [4]u8 = undefined;
    var best_score: u8 = 0;
    var cur = list;
    while (cur) |ifa| : (cur = ifa.next) {
        if ((ifa.flags & 0x1) == 0 or (ifa.flags & 0x8) != 0) continue; // UP, not LOOPBACK
        const addr = ifa.addr orelse continue;
        const raw: [*]const u8 = @ptrCast(addr);
        const family: u16 = if (builtin.os.tag == .macos)
            raw[1]
        else
            std.mem.readInt(u16, raw[0..2], .native);
        if (family != 2) continue; // AF_INET
        const ip = [4]u8{ raw[4], raw[5], raw[6], raw[7] };
        const score = ipv4Score(ip, allow_private);
        if (score > best_score) {
            best_score = score;
            best_ip = ip;
        }
    }
    if (best_score == 0) return error.NoLocalAddress;
    return try std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{ best_ip[0], best_ip[1], best_ip[2], best_ip[3] });
}

fn detectLocalHostLinux(allocator: std.mem.Allocator, io: Io, allow_private: bool) ![]const u8 {
    const file = try Io.Dir.openFileAbsolute(io, "/proc/net/fib_trie", .{});
    defer file.close(io);
    var buf: [128 * 1024]u8 = undefined;
    const n = try file.readStreaming(io, &.{&buf});
    const data = buf[0..n];
    var best_ip: [4]u8 = undefined;
    var best_score: u8 = 0;
    var pending_ip: ?[4]u8 = null;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (std.mem.indexOf(u8, line, "|-- ")) |marker| {
            const rest = line[marker + 4 ..];
            const end = std.mem.indexOfAny(u8, rest, " \t\r") orelse rest.len;
            if (Io.net.IpAddress.parseIp4(rest[0..end], 0)) |ip_addr| {
                pending_ip = ip_addr.ip4.bytes;
            } else |_| {
                pending_ip = null;
            }
            continue;
        }
        if (std.mem.indexOf(u8, line, "/32 host LOCAL") != null) {
            if (pending_ip) |ip| {
                const score = ipv4Score(ip, allow_private);
                if (score > best_score) {
                    best_score = score;
                    best_ip = ip;
                }
            }
            pending_ip = null;
        }
    }
    if (best_score == 0) return error.NoLocalAddress;
    return try std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{ best_ip[0], best_ip[1], best_ip[2], best_ip[3] });
}

fn detectLocalHostWindows(allocator: std.mem.Allocator, allow_private: bool) ![]const u8 {
    var wsa: WsaData = undefined;
    if (WSAStartup(0x0202, &wsa) != 0) return error.NoLocalAddress;
    defer _ = WSACleanup();
    var name_buf: [256]u8 = undefined;
    if (gethostname(&name_buf, name_buf.len) != 0) return error.NoLocalAddress;
    const len = std.mem.indexOfScalar(u8, &name_buf, 0) orelse name_buf.len;
    if (len >= name_buf.len) return error.NoLocalAddress;
    name_buf[len] = 0;
    const ent = gethostbyname(@ptrCast(&name_buf)) orelse return error.NoLocalAddress;
    if (ent.addrtype != 2 or ent.length != 4) return error.NoLocalAddress;
    const list = ent.addr_list orelse return error.NoLocalAddress;
    var best_ip: [4]u8 = undefined;
    var best_score: u8 = 0;
    var i: usize = 0;
    while (i < 64) : (i += 1) {
        const p = list[i] orelse break;
        const ip = [4]u8{ p[0], p[1], p[2], p[3] };
        const score = ipv4Score(ip, allow_private);
        if (score > best_score) {
            best_score = score;
            best_ip = ip;
        }
    }
    if (best_score == 0) return error.NoLocalAddress;
    return try std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{ best_ip[0], best_ip[1], best_ip[2], best_ip[3] });
}

/// Asks a public HTTPS echo service which IP address it sees for this host.
/// Only the receiver's public address is discovered; no file data or token is
/// sent to these services.
fn detectPublicHost(allocator: std.mem.Allocator, io: Io) ![]const u8 {
    if (detectLocalHost(allocator, io, false)) |host| return host else |_| {}
    var last_err: anyerror = error.PublicAddressUnavailable;
    for (public_ip_urls) |url| {
        const text = fetchPublicIpText(allocator, io, url) catch |err| {
            last_err = err;
            continue;
        };
        if (Io.net.IpAddress.parseIp4(text, 0)) |_| {
            return text;
        } else |_| {}
        if (Io.net.IpAddress.parseIp6(text, 0)) |_| {
            return text;
        } else |_| {}
        last_err = error.InvalidPublicAddress;
    }
    if (detectLocalHost(allocator, io, true)) |host| return host else |_| {}
    return last_err;
}

fn runListen(arena: std.mem.Allocator, allocator: std.mem.Allocator, io: Io, opts: ReceiveOpts) !void {
    var opened_out: ?Io.Dir = null;
    defer if (opened_out) |*d| d.close(io);
    const out_dir = if (std.mem.eql(u8, opts.out, "."))
        Io.Dir.cwd()
    else blk: {
        const d = try Io.Dir.cwd().openDir(io, opts.out, .{ .iterate = true });
        opened_out = d;
        break :blk d;
    };
    var token: [token_len]u8 = undefined;
    var host: []const u8 = undefined;
    var port = opts.port;
    var connections = opts.connections;
    var loaded = false;
    if (opts.state_path) |state_path| {
        if (!opts.reset) {
            if (try readFileMaybe(arena, io, state_path)) |data| {
                const line = std.mem.trim(u8, data, " \t\r\n");
                if (line.len == 0) return error.InvalidState;
                const saved = try parseTicket(arena, line);
                if (opts.host) |h| {
                    if (!std.mem.eql(u8, h, saved.host)) {
                        warn("state file {s} advertises host {s}, not {s}; use --reset to create a new transfer hash (existing pins must be updated)\n", .{ state_path, saved.host, h });
                        return error.StateMismatch;
                    }
                }
                if (opts.port_set and opts.port != saved.port) {
                    warn("state file {s} uses port {d}, not {d}; use --reset to create a new transfer hash (existing pins must be updated)\n", .{ state_path, saved.port, opts.port });
                    return error.StateMismatch;
                }
                if (opts.connections_set and opts.connections != saved.connections) {
                    warn("state file {s} uses {d} connection(s), not {d}; use --reset to create a new transfer hash (existing pins must be updated)\n", .{ state_path, saved.connections, opts.connections });
                    return error.StateMismatch;
                }
                loaded = true;
                token = saved.token;
                host = saved.host;
                port = saved.port;
                connections = saved.connections;
            }
        }
    }
    if (!loaded) {
        io.random(&token);
        if (opts.host) |h| {
            host = h;
        } else if (!std.mem.eql(u8, opts.bind, "0.0.0.0") and !std.mem.eql(u8, opts.bind, "::")) {
            host = opts.bind;
        } else {
            warn("detecting public address...\n", .{});
            host = detectPublicHost(arena, io) catch |err| {
                warn("could not detect public address ({s}); pass --host HOST to override\n", .{@errorName(err)});
                return err;
            };
        }
    }
    var bind_addr = try resolveBind(io, opts.bind, port);
    var server = try Io.net.IpAddress.listen(&bind_addr, io, .{ .reuse_address = true });
    defer server.deinit(io);
    const actual_port = server.socket.address.getPort();
    if (!loaded) port = actual_port;
    const ticket = try formatTicket(arena, host, port, token, connections);
    if (!loaded) {
        if (opts.state_path) |state_path| {
            const saved_text = try std.fmt.allocPrint(arena, "{s}\n", .{ticket});
            try writeFileAtomic(arena, io, state_path, saved_text);
        }
    }
    warn("listening on {f} with {d} TCP connection(s)\n", .{ server.socket.address, connections });
    var code_line: [700]u8 = undefined;
    writeStdout(try std.fmt.bufPrint(&code_line, "transfer hash: {s}\n", .{ticket}));
    warn("waiting for sender...\n", .{});
    var batch_opts = opts;
    batch_opts.connections = connections;
    while (true) {
        receiveBatch(allocator, io, &server, token, batch_opts, out_dir) catch |err| {
            if (!opts.daemon) return err;
            warn("transfer failed: {s}\n", .{@errorName(err)});
            warn("ready for next transfer\n", .{});
            continue;
        };
        if (!opts.daemon) break;
        warn("ready for next transfer\n", .{});
    }
}

// ---------------------------------------------------------------------------
// Reverse TCP sender (dialer)
// ---------------------------------------------------------------------------

const SenderWorkerCtx = struct {
    allocator: std.mem.Allocator,
    link: *Link,
    token: [token_len]u8,
    files: []const FileEntry,
    state: *SendState,
    result: ?anyerror = null,
};

fn senderWorker(ctx: *SenderWorkerCtx) void {
    var watch = WorkerWatch{ .io = ctx.link.io, .stream = ctx.link.stream };
    watch.last_progress.store(nowMsU32(ctx.link.io), .release);
    watch.active.store(true, .release);
    var watch_thread: ?std.Thread = null;
    if (std.Thread.spawn(.{ .stack_size = watchdog_stack_size }, watchWorker, .{&watch})) |t| {
        watch_thread = t;
    } else |_| {}
    serveOne(ctx.allocator, ctx.link, ctx.token, ctx.files, ctx.state, &watch) catch |err| {
        ctx.result = err;
    };
    watch.done.store(true, .release);
    if (watch_thread) |t| t.join();
    releaseWorkerLink(ctx.link, &watch);
}

fn connectHost(io: Io, host: []const u8, port: u16) !Io.net.Stream {
    if (Io.net.IpAddress.parseIp4(host, port)) |a| {
        return try Io.net.IpAddress.connect(&a, io, .{ .mode = .stream });
    } else |_| {}
    if (Io.net.IpAddress.resolve(io, host, port)) |a| {
        return try Io.net.IpAddress.connect(&a, io, .{ .mode = .stream });
    } else |_| {}
    const hn = try Io.net.HostName.init(host);
    return try hn.connect(io, port, .{ .mode = .stream });
}

fn runSend(arena: std.mem.Allocator, allocator: std.mem.Allocator, io: Io, ticket_text: []const u8, paths: []const []const u8) !void {
    const ticket = try parseTicket(arena, ticket_text);
    const got = try collectFiles(arena, io, paths);
    const n: usize = ticket.connections;
    warn("connecting to {s}:{d} with {d} TCP connection(s), {d} file(s), {d} bytes\n", .{ ticket.host, ticket.port, n, got.files.len, got.total });

    const streams = try allocator.alloc(?Io.net.Stream, n);
    defer allocator.free(streams);
    for (streams) |*s| s.* = null;
    defer {
        for (streams) |maybe| {
            if (maybe) |s| s.close(io);
        }
    }
    var i: usize = 0;
    while (i < n) : (i += 1) {
        streams[i] = try connectHost(io, ticket.host, ticket.port);
    }

    var send_state = SendState{};
    const ctxs = try allocator.alloc(SenderWorkerCtx, n);
    defer allocator.free(ctxs);
    const threads = try allocator.alloc(?std.Thread, n);
    defer allocator.free(threads);
    const links = try allocator.alloc(*Link, n);
    defer allocator.free(links);
    var made: usize = 0;
    for (ctxs, 0..) |*ctx, idx| {
        const stream = streams[idx].?;
        const link = Link.initTcp(allocator, io, stream) catch |err| {
            for (links[0..made]) |l| l.close();
            return err;
        };
        links[idx] = link;
        streams[idx] = null;
        made = idx + 1;
        threads[idx] = null;
        ctx.* = .{ .allocator = allocator, .link = link, .token = ticket.token, .files = got.files, .state = &send_state, .result = null };
    }
    // From here every link is owned by its context/worker.
    for (ctxs, 0..) |*ctx, idx| {
        if (std.Thread.spawn(.{ .stack_size = worker_stack_size }, senderWorker, .{ctx})) |t| {
            threads[idx] = t;
        } else |_| {
            senderWorker(ctx);
        }
    }
    for (threads) |maybe| {
        if (maybe) |t| t.join();
    }
    if (send_state.receiver_finished.load(.acquire)) {
        for (ctxs) |ctx| {
            if (ctx.result) |err| warn("released slow connection: {s}\n", .{@errorName(err)});
        }
        warn("transfer complete\n", .{});
        return;
    }
    var first_err: ?anyerror = null;
    for (ctxs) |ctx| {
        if (ctx.result) |err| {
            warn("sender connection failed: {s}\n", .{@errorName(err)});
            if (first_err == null) first_err = err;
        }
    }
    if (first_err) |err| return err;
    warn("transfer complete\n", .{});
}

// ---------------------------------------------------------------------------
// Persistent pins (sender) and daemon state (receiver)
// ---------------------------------------------------------------------------

fn configDir(allocator: std.mem.Allocator, env: *std.process.Environ.Map) ![]const u8 {
    if (env.get("MWARP_CONFIG_DIR")) |v| {
        if (v.len > 0) return try allocator.dupe(u8, v);
    }
    if (builtin.os.tag == .windows) {
        if (env.get("APPDATA")) |v| {
            if (v.len > 0) return try std.fmt.allocPrint(allocator, "{s}\\mwarp", .{v});
        }
        if (env.get("USERPROFILE")) |v| {
            if (v.len > 0) return try std.fmt.allocPrint(allocator, "{s}\\.mwarp", .{v});
        }
    } else {
        if (env.get("XDG_CONFIG_HOME")) |v| {
            if (v.len > 0) return try std.fmt.allocPrint(allocator, "{s}/mwarp", .{v});
        }
        if (env.get("HOME")) |v| {
            if (v.len > 0) return try std.fmt.allocPrint(allocator, "{s}/.config/mwarp", .{v});
        }
    }
    return error.ConfigDirUnavailable;
}

fn pinFilePath(allocator: std.mem.Allocator, env: *std.process.Environ.Map) ![]const u8 {
    const dir = try configDir(allocator, env);
    return try std.fmt.allocPrint(allocator, "{s}{c}ids", .{ dir, std.fs.path.sep });
}

fn defaultStatePath(allocator: std.mem.Allocator, env: *std.process.Environ.Map) ![]const u8 {
    const dir = try configDir(allocator, env);
    return try std.fmt.allocPrint(allocator, "{s}{c}receive.state", .{ dir, std.fs.path.sep });
}

fn ensureParentDir(io: Io, path: []const u8) !void {
    if (std.fs.path.dirname(path)) |dir| {
        if (dir.len > 0) try Io.Dir.cwd().createDirPath(io, dir);
    }
}

fn writeFileAtomic(allocator: std.mem.Allocator, io: Io, path: []const u8, data: []const u8) !void {
    try ensureParentDir(io, path);
    const tmp_path = try std.fmt.allocPrint(allocator, "{s}.tmp", .{path});
    defer allocator.free(tmp_path);
    const file = try Io.Dir.createFileAbsolute(io, tmp_path, .{});
    errdefer file.close(io);
    try file.writePositionalAll(io, data, 0);
    if (builtin.os.tag != .windows) {
        try file.setPermissions(io, Io.File.Permissions.fromMode(0o600));
    }
    file.close(io);
    try Io.Dir.renameAbsolute(tmp_path, path, io);
}

fn readFileMaybe(allocator: std.mem.Allocator, io: Io, path: []const u8) !?[]u8 {
    const file = Io.Dir.openFileAbsolute(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return null,
        else => return err,
    };
    defer file.close(io);
    var stack: [64 * 1024 + 1]u8 = undefined;
    var total: usize = 0;
    while (total < stack.len) {
        const n = try file.readPositionalAll(io, stack[total..], total);
        if (n == 0) break;
        total += n;
    }
    if (total > 64 * 1024) return error.ConfigTooLarge;
    return try allocator.dupe(u8, stack[0..total]);
}

const Pin = struct { id: []const u8, hash: []const u8 };

fn validPinId(id: []const u8) bool {
    if (id.len == 0 or id.len > 64) return false;
    for (id) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-';
        if (!ok) return false;
    }
    return true;
}

fn loadPins(allocator: std.mem.Allocator, io: Io, path: []const u8) !std.ArrayList(Pin) {
    var pins: std.ArrayList(Pin) = .empty;
    const data = try readFileMaybe(allocator, io, path) orelse return pins;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const id = fields.next() orelse return error.InvalidConfig;
        const hash = fields.next() orelse return error.InvalidConfig;
        if (fields.next() != null or !validPinId(id)) return error.InvalidConfig;
        try pins.append(allocator, .{ .id = try allocator.dupe(u8, id), .hash = try allocator.dupe(u8, hash) });
    }
    return pins;
}

fn savePins(allocator: std.mem.Allocator, io: Io, path: []const u8, pins: []const Pin) !void {
    var out: std.ArrayList(u8) = .empty;
    for (pins) |p| {
        try out.appendSlice(allocator, p.id);
        try out.append(allocator, ' ');
        try out.appendSlice(allocator, p.hash);
        try out.append(allocator, '\n');
    }
    try writeFileAtomic(allocator, io, path, out.items);
}

fn resolvePin(allocator: std.mem.Allocator, io: Io, env: *std.process.Environ.Map, id: []const u8) ![]const u8 {
    if (!validPinId(id)) return error.InvalidId;
    const path = try pinFilePath(allocator, env);
    const pins = try loadPins(allocator, io, path);
    for (pins.items) |p| {
        if (std.mem.eql(u8, p.id, id)) return p.hash;
    }
    return error.UnknownId;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

pub fn main(init: std.process.Init) !void {
    installSignalHandlers();
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const env = init.environ_map;

    var it = try std.process.Args.Iterator.initAllocator(init.minimal.args, gpa);
    defer it.deinit();
    _ = it.next();
    var args: std.ArrayList([]const u8) = .empty;
    while (it.next()) |arg| try args.append(arena, arg);
    const argv = args.items;
    if (argv.len == 0) {
        usage();
        return error.InvalidArguments;
    }
    const cmd = argv[0];
    if (std.mem.eql(u8, cmd, "--version") or std.mem.eql(u8, cmd, "-V")) {
        var line: [64]u8 = undefined;
        writeStdout(try std.fmt.bufPrint(&line, "mwarp {s}\n", .{build_options.version}));
        return;
    }
    if (std.mem.eql(u8, cmd, "send") or std.mem.eql(u8, cmd, "s")) {
        var code: ?[]const u8 = null;
        var id: ?[]const u8 = null;
        var paths: std.ArrayList([]const u8) = .empty;
        var i: usize = 1;
        while (i < argv.len) : (i += 1) {
            const a = argv[i];
            if (std.mem.eql(u8, a, "--id")) {
                if (i + 1 >= argv.len) {
                    usage();
                    return error.InvalidArguments;
                }
                i += 1;
                id = argv[i];
            } else if (std.mem.startsWith(u8, a, "--")) {
                usage();
                return error.InvalidArguments;
            } else if (id == null and code == null) {
                code = a;
            } else {
                try paths.append(arena, a);
            }
        }
        if (id) |pin_id| {
            if (code != null or paths.items.len == 0) {
                usage();
                return error.InvalidArguments;
            }
            const pinned_hash = try resolvePin(arena, io, env, pin_id);
            try runSend(arena, gpa, io, pinned_hash, paths.items);
        } else {
            if (code == null or paths.items.len == 0) {
                usage();
                return error.InvalidArguments;
            }
            try runSend(arena, gpa, io, code.?, paths.items);
        }
    } else if (std.mem.eql(u8, cmd, "receive") or std.mem.eql(u8, cmd, "r")) {
        var host: ?[]const u8 = null;
        var bind: []const u8 = "0.0.0.0";
        var port: u16 = default_port;
        var port_set = false;
        var connections: u8 = default_connections;
        var connections_set = false;
        var out: []const u8 = ".";
        var do_resume = false;
        var daemon = false;
        var state_path: ?[]const u8 = null;
        var reset = false;
        var i: usize = 1;
        while (i < argv.len) : (i += 1) {
            const a = argv[i];
            if (std.mem.eql(u8, a, "--resume")) {
                do_resume = true;
            } else if (std.mem.eql(u8, a, "--daemon")) {
                daemon = true;
            } else if (std.mem.eql(u8, a, "--reset")) {
                reset = true;
            } else if (std.mem.eql(u8, a, "--state") and i + 1 < argv.len) {
                i += 1;
                state_path = argv[i];
            } else if (std.mem.eql(u8, a, "--host") and i + 1 < argv.len) {
                i += 1;
                host = argv[i];
            } else if (std.mem.eql(u8, a, "--bind") and i + 1 < argv.len) {
                i += 1;
                bind = argv[i];
            } else if (std.mem.eql(u8, a, "--port") and i + 1 < argv.len) {
                i += 1;
                port = std.fmt.parseInt(u16, argv[i], 10) catch return error.InvalidPort;
                port_set = true;
            } else if (std.mem.eql(u8, a, "--connections") and i + 1 < argv.len) {
                i += 1;
                connections = std.fmt.parseInt(u8, argv[i], 10) catch return error.InvalidConnections;
                connections_set = true;
            } else if (std.mem.eql(u8, a, "--out") and i + 1 < argv.len) {
                i += 1;
                out = argv[i];
            } else {
                usage();
                return error.InvalidArguments;
            }
        }
        if (connections == 0 or connections > max_connections) {
            usage();
            return error.InvalidArguments;
        }
        if (daemon and state_path == null) {
            state_path = try defaultStatePath(arena, env);
        }
        if (reset and state_path == null) {
            usage();
            return error.InvalidArguments;
        }
        try runListen(arena, gpa, io, .{
            .host = host,
            .bind = bind,
            .port = port,
            .port_set = port_set,
            .connections = connections,
            .connections_set = connections_set,
            .out = out,
            .do_resume = do_resume,
            .daemon = daemon,
            .state_path = state_path,
            .reset = reset,
        });
    } else if (std.mem.eql(u8, cmd, "pin")) {
        if (argv.len != 3) {
            usage();
            return error.InvalidArguments;
        }
        const id = argv[1];
        const hash = argv[2];
        if (!validPinId(id)) return error.InvalidId;
        _ = try parseTicket(arena, hash);
        const path = try pinFilePath(arena, env);
        var pins = try loadPins(arena, io, path);
        var found = false;
        for (pins.items) |*p| {
            if (std.mem.eql(u8, p.id, id)) {
                p.hash = try arena.dupe(u8, hash);
                found = true;
                break;
            }
        }
        if (!found) {
            try pins.append(arena, .{
                .id = try arena.dupe(u8, id),
                .hash = try arena.dupe(u8, hash),
            });
        }
        try savePins(arena, io, path, pins.items);
        var line: [160]u8 = undefined;
        writeStdout(try std.fmt.bufPrint(&line, "pinned {s}\n", .{id}));
    } else if (std.mem.eql(u8, cmd, "unpin")) {
        if (argv.len != 2) {
            usage();
            return error.InvalidArguments;
        }
        const id = argv[1];
        if (!validPinId(id)) return error.InvalidId;
        const path = try pinFilePath(arena, env);
        const pins = try loadPins(arena, io, path);
        var kept: std.ArrayList(Pin) = .empty;
        for (pins.items) |p| {
            if (!std.mem.eql(u8, p.id, id)) try kept.append(arena, p);
        }
        if (kept.items.len == pins.items.len) return error.UnknownId;
        try savePins(arena, io, path, kept.items);
        var line: [160]u8 = undefined;
        writeStdout(try std.fmt.bufPrint(&line, "unpinned {s}\n", .{id}));
    } else if (std.mem.eql(u8, cmd, "pins")) {
        if (argv.len != 1) {
            usage();
            return error.InvalidArguments;
        }
        const path = try pinFilePath(arena, env);
        const pins = try loadPins(arena, io, path);
        for (pins.items) |p| {
            const line = try std.fmt.allocPrint(arena, "{s}\t{s}\n", .{ p.id, p.hash });
            writeStdout(line);
        }
    } else {
        usage();
        return error.InvalidArguments;
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

test "opaque transfer hash round trip" {
    const token = [_]u8{0xde} ** token_len;
    const a = std.testing.allocator;
    const ticket_text = try formatTicket(a, "185.44.65.192", 9348, token, 8);
    defer a.free(ticket_text);
    try std.testing.expect(std.mem.startsWith(u8, ticket_text, "m1_"));
    try std.testing.expect(std.mem.indexOf(u8, ticket_text, "185.44") == null);
    const ticket = try parseTicket(a, ticket_text);
    defer a.free(ticket.host);
    try std.testing.expectEqualStrings("185.44.65.192", ticket.host);
    try std.testing.expectEqual(@as(u16, 9348), ticket.port);
    try std.testing.expectEqual(token, ticket.token);
    try std.testing.expectEqual(@as(u8, 8), ticket.connections);

    const v6 = try formatTicket(a, "::1", 9443, token, 2);
    defer a.free(v6);
    const parsed_v6 = try parseTicket(a, v6);
    defer a.free(parsed_v6.host);
    try std.testing.expectEqualStrings("::1", parsed_v6.host);
    try std.testing.expectError(error.InvalidTicket, formatTicket(a, "host", 0, token, 8));
    try std.testing.expectError(error.InvalidTicket, formatTicket(a, "host", 9348, token, 33));
    try std.testing.expectError(error.InvalidTicket, parseTicket(a, "mwarp:host:9348:bad:8"));
    try std.testing.expectError(error.InvalidTicket, parseTicket(a, "m1_"));
    try std.testing.expectError(error.InvalidTicket, parseTicket(a, "m1_AAAA"));
}

test "safe relative paths" {
    try std.testing.expect(safeRelPath("a/b.txt"));
    try std.testing.expect(!safeRelPath("../escape"));
    try std.testing.expect(!safeRelPath("..\\escape"));
    try std.testing.expect(!safeRelPath("/abs"));
    try std.testing.expect(!safeRelPath("a\x00b"));
}

test "sender relative paths are normalized and preserved" {
    const a = std.testing.allocator;
    const p1 = try sendRelPath(a, "foo/bar.txt", false);
    defer a.free(p1);
    try std.testing.expectEqualStrings("foo/bar.txt", p1);
    const p2 = try sendRelPath(a, "./foo/./bar.txt", false);
    defer a.free(p2);
    try std.testing.expectEqualStrings("foo/bar.txt", p2);
    const p3 = try sendRelPath(a, "sub\\dir\\file.bin", false);
    defer a.free(p3);
    try std.testing.expectEqualStrings("sub/dir/file.bin", p3);
    const p4 = try sendRelPath(a, ".", true);
    defer a.free(p4);
    try std.testing.expectEqualStrings("", p4);
    try std.testing.expectError(error.InvalidPath, sendRelPath(a, ".", false));
    try std.testing.expectError(error.InvalidPath, sendRelPath(a, "../escape", false));
    try std.testing.expectError(error.InvalidPath, sendRelPath(a, "a/../b", false));
    try std.testing.expectError(error.InvalidPath, sendRelPath(a, "a:b", false));
}

test "pin ids and local address scoring" {
    try std.testing.expect(validPinId("vps"));
    try std.testing.expect(validPinId("my-vps_1.local"));
    try std.testing.expect(!validPinId(""));
    try std.testing.expect(!validPinId("bad name"));
    try std.testing.expect(!validPinId("a/b"));
    try std.testing.expectEqual(@as(u8, 4), ipv4Score(.{ 203, 0, 113, 5 }, false));
    try std.testing.expectEqual(@as(u8, 0), ipv4Score(.{ 192, 168, 1, 2 }, false));
    try std.testing.expectEqual(@as(u8, 1), ipv4Score(.{ 192, 168, 1, 2 }, true));
    try std.testing.expectEqual(@as(u8, 0), ipv4Score(.{ 127, 0, 0, 1 }, true));
}

test "work batches reenqueue unfinished chunks" {
    const a = std.testing.allocator;
    const msg = try encodeWorkBatch(a, &.{ 0, 42 });
    defer a.free(msg);
    try std.testing.expectEqual(@as(usize, 2 + 4 + 16), msg.len);
    try std.testing.expectEqual(request_version, msg[0]);
    try std.testing.expectEqual(request_kind_work, msg[1]);
    try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, msg[2..6], .big));
    try std.testing.expectEqual(@as(u64, 0), std.mem.readInt(u64, msg[6..14], .big));
    try std.testing.expectEqual(@as(u64, 42), std.mem.readInt(u64, msg[14..22], .big));
    try std.testing.expectError(error.InvalidRequest, encodeWorkBatch(a, &.{}));

    var done = [_]std.atomic.Value(bool){
        std.atomic.Value(bool).init(false),
        std.atomic.Value(bool).init(true),
        std.atomic.Value(bool).init(false),
        std.atomic.Value(bool).init(false),
    };
    var queue = try WorkQueue.init(a, done[0..]);
    defer queue.deinit();
    var batch: [work_batch_size]u64 = undefined;
    try std.testing.expectEqual(@as(usize, 3), queue.takeBatch(&batch));
    try std.testing.expectEqualSlices(u64, &.{ 0, 2, 3 }, batch[0..3]);
    try std.testing.expect(!queue.allDone());
    queue.requeue(&.{ 0, 3 });
    _ = done[0].swap(true, .acq_rel);
    _ = queue.completed.fetchAdd(1, .acq_rel);
    try std.testing.expectEqual(@as(usize, 1), queue.takeBatch(&batch));
    try std.testing.expectEqual(@as(u64, 3), batch[0]);
    _ = done[2].swap(true, .acq_rel);
    _ = queue.completed.fetchAdd(1, .acq_rel);
    _ = done[3].swap(true, .acq_rel);
    _ = queue.completed.fetchAdd(1, .acq_rel);
    try std.testing.expect(queue.allDone());
}

test "manifest, chunk mapping, and bitmap request round trip" {
    const a = std.testing.allocator;
    const files = [_]ManifestFile{
        .{ .rel = "a/b.txt", .size = 12345 },
        .{ .rel = "c.bin", .size = 200000 },
    };
    const m = try buildManifest(a, &files);
    defer a.free(m);
    const parsed = try parseManifest(a, m);
    defer freeManifestFiles(a, parsed);
    try std.testing.expectEqual(@as(usize, 2), parsed.len);
    try std.testing.expectEqualStrings("a/b.txt", parsed[0].rel);
    try std.testing.expectEqual(@as(u64, 5), totalChunks(parsed));
    const c = try chunkAt(parsed, 1);
    try std.testing.expectEqual(@as(u32, 1), c.file_idx);
    try std.testing.expectEqual(@as(u64, 0), c.offset);
    try std.testing.expectEqual(@as(u32, chunk_len), c.len);
    const c3 = try chunkAt(parsed, 3);
    try std.testing.expectEqual(@as(u32, 1), c3.file_idx);
    try std.testing.expectEqual(@as(u64, 2 * chunk_len), c3.offset);
    try std.testing.expectEqual(@as(u32, chunk_len), c3.len);
    const c4 = try chunkAt(parsed, 4);
    try std.testing.expectEqual(@as(u32, 1), c4.file_idx);
    try std.testing.expectEqual(@as(u64, 3 * chunk_len), c4.offset);
    try std.testing.expectEqual(@as(u32, 200000 - 3 * chunk_len), c4.len);
    try std.testing.expectError(error.InvalidChunk, chunkAt(parsed, 5));

    const bits = [_]u8{ 0b00000101, 0b00000001 };
    try std.testing.expect(isSkipped(&bits, 0));
    try std.testing.expect(!isSkipped(&bits, 1));
    try std.testing.expect(isSkipped(&bits, 2));
    try std.testing.expect(isSkipped(&bits, 8));

    const req_bytes = try encodeRequest(a, .{ .manifest_only = false, .peer_idx = 1, .peer_count = 4, .skip_bits = &bits });
    defer a.free(req_bytes);
    try std.testing.expectEqual(@as(u8, request_version), req_bytes[0]);
    try std.testing.expectEqual(@as(u8, 0), req_bytes[1]);
}

test "manifest rejects duplicate paths" {
    const a = std.testing.allocator;
    const files = [_]ManifestFile{
        .{ .rel = "dup.txt", .size = 1 },
        .{ .rel = "dup.txt", .size = 1 },
    };
    const m = try buildManifest(a, &files);
    defer a.free(m);
    try std.testing.expectError(error.InvalidManifest, parseManifest(a, m));
}

const ChannelTestCtx = struct {
    io: Io,
    allocator: std.mem.Allocator,
    server: *Io.net.Server,
    token: [token_len]u8,
    err: ?anyerror = null,
};

fn channelTestServer(ctx: *ChannelTestCtx) void {
    const stream = ctx.server.accept(ctx.io) catch |err| {
        ctx.err = err;
        return;
    };
    const link = Link.initTcp(ctx.allocator, ctx.io, stream) catch |err| {
        stream.close(ctx.io);
        ctx.err = err;
        return;
    };
    defer link.close();
    const ch = Channel.initReceiver(ctx.allocator, link, ctx.token) catch |err| {
        ctx.err = err;
        return;
    };
    defer ch.deinit();
    var got: [5]u8 = undefined;
    readAll(ch, &got) catch |err| {
        ctx.err = err;
        return;
    };
    if (!std.mem.eql(u8, &got, "hello")) {
        ctx.err = error.BadData;
        return;
    }
    ch.writeAll("world") catch |err| {
        ctx.err = err;
        return;
    };
    ch.flush() catch |err| {
        ctx.err = err;
        return;
    };
    ch.finish() catch |err| {
        ctx.err = err;
        return;
    };
}

test "encrypted channel works in both directions with separate direction keys" {
    const token = [_]u8{0xa5} ** token_len;
    const shared = [_]u8{0x42} ** X25519.shared_length;
    const client_to_server = deriveKey(token, shared, label_c2s);
    const server_to_client = deriveKey(token, shared, label_s2c);
    try std.testing.expect(!std.mem.eql(u8, &client_to_server, &server_to_client));

    const a = std.testing.allocator;
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var addr = try Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try Io.net.IpAddress.listen(&addr, io, .{});
    defer server.deinit(io);
    const port = server.socket.address.getPort();
    var ctx = ChannelTestCtx{ .io = io, .allocator = a, .server = &server, .token = token };
    const thread = try std.Thread.spawn(.{}, channelTestServer, .{&ctx});
    var peer = try Io.net.IpAddress.parseIp4("127.0.0.1", port);
    const stream = try Io.net.IpAddress.connect(&peer, io, .{ .mode = .stream });
    const link = try Link.initTcp(a, io, stream);
    defer link.close();
    const ch = try Channel.initSender(a, link, token);
    defer ch.deinit();
    try ch.writeAll("hello");
    try ch.flush();
    var got: [5]u8 = undefined;
    try readAll(ch, &got);
    try std.testing.expectEqualStrings("world", &got);
    try ch.finish();
    thread.join();
    try std.testing.expectEqual(@as(?anyerror, null), ctx.err);
}
