const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const X25519 = std.crypto.dh.X25519;
const nat = @import("nat.zig");
const dht = @import("dht.zig");
const ice = @import("ice.zig");
const udp = @import("udp.zig");
const relay = @import("relay.zig");
const build_options = @import("build_options");

const token_len = 16;
const chunk_len = 64 * 1024;
const tag_len = Aead.tag_length;
const max_manifest_len = 8 * 1024 * 1024;
const end_marker: u8 = 'M';
const default_tracker = "https://privtracker.com";
const default_stun_port: u16 = 19302;

var stop_requested = std.atomic.Value(bool).init(false);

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
                // Async-signal-safe immediate exit: blocking std.Io syscalls retry
                // on EINTR and never observe our atomic flag.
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
        \\mwarp - direct encrypted file transfer over BitTorrent rendezvous
        \\
        \\Usage:
        \\  mwarp --version
        \\  mwarp send [--seed] [--no-nat] [--no-dht] [--no-ice] [--port N]
        \\             [--tracker URL] [--stun HOST:PORT] [--relay HOST:PORT]
        \\             <file-or-dir>...
        \\  mwarp get  [--resume] [--seed] [--no-nat] [--no-dht] [--no-ice]
        \\             [--port N] [--out DIR] [--tracker URL]
        \\             [--stun HOST:PORT] [--relay HOST:PORT] <transfer-code>
        \\  mwarp relay [--port N]
        \\
        \\Default tracker: https://privtracker.com
        \\--seed keeps send or get alive for repeated downloads until killed.
        \\--resume continues interrupted files from .mwarp-part files.
        \\--relay uses a mwarp relay server for symmetric-NAT peers.
        \\
    ;
    warn("{s}", .{text});
}

// ---------------------------------------------------------------------------
// Transfer token: 128 bits of OS randomness, printed as 8-8-8-8 lowercase hex.
// ---------------------------------------------------------------------------

const ParsedToken = struct { token: [token_len]u8, ice: ?[6]u8 = null };

fn iceMask(token: [token_len]u8) [6]u8 {
    var digest: [32]u8 = undefined;
    const input = "mwarp-ice:" ++ token;
    std.crypto.hash.sha2.Sha256.hash(input[0..], &digest, .{});
    return digest[0..6].*;
}

fn formatToken(token: [token_len]u8, candidate: ?[6]u8, out: *[48]u8) []const u8 {
    const hex = "0123456789abcdef";
    const mask = iceMask(token);
    var p: usize = 0;
    for (token, 0..) |b, i| {
        if (i != 0 and i % 4 == 0) {
            out[p] = '-';
            p += 1;
        }
        out[p] = hex[b >> 4];
        out[p + 1] = hex[b & 0x0f];
        p += 2;
    }
    if (candidate) |c| {
        out[p] = '-';
        p += 1;
        for (c, 0..) |b, i| {
            const v = b ^ mask[i];
            out[p] = hex[v >> 4];
            out[p + 1] = hex[v & 0x0f];
            p += 2;
        }
    }
    return out[0..p];
}

fn parseToken(text: []const u8) !ParsedToken {
    var hex_buf: [(token_len + 6) * 2]u8 = undefined;
    var n: usize = 0;
    for (text) |c| {
        if (c == '-') continue;
        if (n >= hex_buf.len) return error.InvalidToken;
        hex_buf[n] = switch (c) {
            'A'...'F' => c + 32,
            else => c,
        };
        n += 1;
    }
    if (n != token_len * 2 and n != (token_len + 6) * 2) return error.InvalidToken;
    var token: [token_len]u8 = undefined;
    _ = try std.fmt.hexToBytes(&token, hex_buf[0 .. token_len * 2]);
    var out = ParsedToken{ .token = token };
    if (n == (token_len + 6) * 2) {
        var enc: [6]u8 = undefined;
        _ = try std.fmt.hexToBytes(&enc, hex_buf[token_len * 2 ..]);
        const mask = iceMask(token);
        var decoded: [6]u8 = undefined;
        for (enc, 0..) |b, i| decoded[i] = b ^ mask[i];
        out.ice = decoded;
    }
    return out;
}

fn infoHashBytes(token: [token_len]u8) [20]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&token, &digest, .{});
    return digest[0..20].*;
}

fn infoHashHex(token: [token_len]u8) [40]u8 {
    return std.fmt.bytesToHex(infoHashBytes(token), .lower);
}

fn roomFromToken(token: [token_len]u8) [token_len * 2]u8 {
    return std.fmt.bytesToHex(&token, .lower);
}

fn iceRoomFromRoom(room: []const u8, out: *[token_len * 2 + 4]u8) []const u8 {
    @memcpy(out[0..room.len], room);
    @memcpy(out[room.len..][0..4], "-ice");
    return out[0 .. room.len + 4];
}

// ---------------------------------------------------------------------------
// PrivTracker announce (HTTP GET, bencode compact peer response).
// ---------------------------------------------------------------------------

const Announce = struct {
    interval: u32 = 240,
    peers_buf: [2048]u8 = undefined,
    peers_len: usize = 0,
    peers6_buf: [2048]u8 = undefined,
    peers6_len: usize = 0,
    external_ip: ?[4]u8 = null,

    fn compactPeers(self: *const Announce, allocator: std.mem.Allocator) ![]Io.net.IpAddress {
        return try parseCompactPeers(self.peers_buf[0..self.peers_len], self.peers6_buf[0..self.peers6_len], allocator);
    }
};

fn announce(
    allocator: std.mem.Allocator,
    io: Io,
    tracker: []const u8,
    room: []const u8,
    hash_hex: []const u8,
    port: u16,
    left: u64,
    event: ?[]const u8,
) !Announce {
    var url_buf: [1024]u8 = undefined;
    const url = try std.fmt.bufPrint(
        &url_buf,
        "{s}/{s}/announce?info_hash={s}&peer_id=-MW1600-000000000000&port={d}&left={d}&numwant=30&compact=1{s}{s}",
        .{
            tracker,
            room,
            hash_hex,
            port,
            left,
            if (event != null) "&event=" else "",
            event orelse "",
        },
    );

    var client = std.http.Client{ .allocator = allocator, .io = io };
    defer client.deinit();

    var resp_buf: [4096]u8 = undefined;
    var resp_writer = std.Io.Writer.fixed(&resp_buf);
    const result = try client.fetch(.{
        .location = .{ .url = url },
        .response_writer = &resp_writer,
    });
    if (result.status != .ok) return error.TrackerRequestFailed;
    return parseAnnounce(resp_buf[0..resp_writer.end]);
}

fn parseAnnounce(data: []const u8) !Announce {
    var out = Announce{};
    if (dht.findDictValue(data, "interval")) |v| {
        if (v == .int and v.int >= 0) out.interval = @intCast(@min(v.int, std.math.maxInt(u32)));
    }
    if (dht.findDictValue(data, "peers")) |v| {
        if (v == .str and v.str.len <= out.peers_buf.len) {
            @memcpy(out.peers_buf[0..v.str.len], v.str);
            out.peers_len = v.str.len;
        }
    }
    if (dht.findDictValue(data, "peers6")) |v| {
        if (v == .str and v.str.len <= out.peers6_buf.len) {
            @memcpy(out.peers6_buf[0..v.str.len], v.str);
            out.peers6_len = v.str.len;
        }
    }
    if (dht.findDictValue(data, "external ip")) |v| {
        if (v == .str and v.str.len == 4) out.external_ip = v.str[0..4].*;
    }
    return out;
}

fn parseCompactPeers(data4: []const u8, data6: []const u8, allocator: std.mem.Allocator) ![]Io.net.IpAddress {
    if (data4.len % 6 != 0 or data6.len % 18 != 0) return error.InvalidPeers;
    var out: std.ArrayList(Io.net.IpAddress) = .empty;
    var pos: usize = 0;
    while (pos < data4.len) : (pos += 6) {
        try out.append(allocator, .{ .ip4 = .{
            .bytes = data4[pos..][0..4].*,
            .port = std.mem.readInt(u16, data4[pos + 4 ..][0..2], .big),
        } });
    }
    pos = 0;
    while (pos < data6.len) : (pos += 18) {
        try out.append(allocator, .{ .ip6 = .{
            .bytes = data6[pos..][0..16].*,
            .port = std.mem.readInt(u16, data6[pos + 16 ..][0..2], .big),
        } });
    }
    return out.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// Link: TCP stream or reliable UDP (ICE) session.
// ---------------------------------------------------------------------------

const Link = struct {
    io: Io,
    allocator: std.mem.Allocator,
    kind: enum { tcp, ice },
    reader: ?Io.net.Stream.Reader = null,
    writer: ?Io.net.Stream.Writer = null,
    session: ?*ice.Session = null,
    rbuf: [16 * 1024]u8 = undefined,
    wbuf: [16 * 1024]u8 = undefined,

    fn initTcp(allocator: std.mem.Allocator, io: Io, stream: Io.net.Stream) !*Link {
        const l = try allocator.create(Link);
        l.* = .{ .io = io, .allocator = allocator, .kind = .tcp };
        errdefer allocator.destroy(l);
        l.reader = stream.reader(io, &l.rbuf);
        l.writer = stream.writer(io, &l.wbuf);
        return l;
    }

    fn initIce(allocator: std.mem.Allocator, io: Io, session: *ice.Session) !*Link {
        const l = try allocator.create(Link);
        l.* = .{ .io = io, .allocator = allocator, .kind = .ice, .session = session };
        return l;
    }

    fn readAll(self: *Link, out: []u8) !void {
        switch (self.kind) {
            .tcp => try self.reader.?.interface.readSliceAll(out),
            .ice => try self.session.?.readAll(out),
        }
    }

    fn writeAll(self: *Link, data: []const u8) !void {
        switch (self.kind) {
            .tcp => try self.writer.?.interface.writeAll(data),
            .ice => try self.session.?.writeAll(data),
        }
    }

    fn writeParts(self: *Link, parts: []const []const u8) !void {
        switch (self.kind) {
            .tcp => for (parts) |p| try self.writer.?.interface.writeAll(p),
            .ice => try self.session.?.writeParts(parts),
        }
    }

    fn finish(self: *Link) !void {
        switch (self.kind) {
            .tcp => try self.writer.?.interface.flush(),
            .ice => try self.session.?.finish(),
        }
    }

    fn flush(self: *Link) !void {
        if (self.kind == .tcp) try self.writer.?.interface.flush();
    }

    fn close(self: *Link) void {
        switch (self.kind) {
            .tcp => self.reader.?.stream.close(self.io),
            .ice => self.session.?.deinit(),
        }
        self.allocator.destroy(self);
    }
};

// ---------------------------------------------------------------------------
// Encrypted record stream: X25519 handshake bound to the token, then
// ChaCha20-Poly1305 with a monotonic counter nonce over 64 KiB frames.
// ---------------------------------------------------------------------------

fn deriveKey(token: [token_len]u8, shared: [X25519.shared_length]u8) [Aead.key_length]u8 {
    const prk = Hkdf.extract(&token, &shared);
    var key: [Aead.key_length]u8 = undefined;
    Hkdf.expand(&key, "mwarp-v1-stream", prk);
    return key;
}

const Channel = struct {
    allocator: std.mem.Allocator,
    link: *Link,
    key: [Aead.key_length]u8,
    counter: u64 = 0,
    eof: bool = false,

    in_buf: [chunk_len]u8 = undefined,
    out_buf: [chunk_len]u8 = undefined,
    in_len: usize = 0,
    in_pos: usize = 0,
    out_len: usize = 0,

    fn initSender(allocator: std.mem.Allocator, link: *Link, token: [token_len]u8) !*Channel {
        const ch = try allocator.create(Channel);
        ch.* = .{ .allocator = allocator, .link = link, .key = undefined };
        errdefer allocator.destroy(ch);

        var kp = X25519.KeyPair.generate(link.io);
        defer std.crypto.secureZero(u8, kp.secret_key[0..]);
        try link.writeAll(&kp.public_key);
        try link.flush();

        var peer_pk: [X25519.public_length]u8 = undefined;
        try link.readAll(&peer_pk);
        var shared = try X25519.scalarmult(kp.secret_key, peer_pk);
        defer std.crypto.secureZero(u8, shared[0..]);
        ch.key = deriveKey(token, shared);
        return ch;
    }

    fn initReceiver(allocator: std.mem.Allocator, link: *Link, token: [token_len]u8) !*Channel {
        const ch = try allocator.create(Channel);
        ch.* = .{ .allocator = allocator, .link = link, .key = undefined };
        errdefer allocator.destroy(ch);

        var peer_pk: [X25519.public_length]u8 = undefined;
        try link.readAll(&peer_pk);

        var kp = X25519.KeyPair.generate(link.io);
        defer std.crypto.secureZero(u8, kp.secret_key[0..]);
        try link.writeAll(&kp.public_key);
        try link.flush();

        var shared = try X25519.scalarmult(kp.secret_key, peer_pk);
        defer std.crypto.secureZero(u8, shared[0..]);
        ch.key = deriveKey(token, shared);
        return ch;
    }

    fn deinit(ch: *Channel) void {
        std.crypto.secureZero(u8, ch.key[0..]);
        ch.allocator.destroy(ch);
    }

    fn nextNonce(ch: *Channel) [Aead.nonce_length]u8 {
        var nonce: [Aead.nonce_length]u8 = @splat(0);
        std.mem.writeInt(u64, nonce[4..], ch.counter, .big);
        ch.counter += 1;
        return nonce;
    }

    fn flushFrame(ch: *Channel) !void {
        if (ch.out_len == 0) return;
        const n = ch.out_len;
        ch.out_len = 0;
        var tag: [tag_len]u8 = undefined;
        Aead.encrypt(ch.out_buf[0..n], &tag, ch.out_buf[0..n], &.{}, ch.nextNonce(), ch.key);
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
        if (ch.link.kind == .tcp) {
            var len_buf: [4]u8 = @splat(0);
            var tag: [tag_len]u8 = undefined;
            Aead.encrypt(&.{}, &tag, &.{}, &.{}, ch.nextNonce(), ch.key);
            try ch.link.writeAll(&len_buf);
            try ch.link.writeAll(&tag);
        }
        try ch.link.finish();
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
        const nonce = ch.nextNonce();
        if (n == 0) {
            Aead.decrypt(&.{}, &.{}, tag, &.{}, nonce, ch.key) catch return error.AuthenticationFailed;
            ch.eof = true;
            return error.EndOfStream;
        }
        Aead.decrypt(ch.in_buf[0..n], ch.in_buf[0..n], tag, &.{}, nonce, ch.key) catch return error.AuthenticationFailed;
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
// Manifest + resume state
// ---------------------------------------------------------------------------

const FileEntry = struct { rel: []const u8, path: []const u8, size: u64 };
const ManifestFile = struct { rel: []const u8, size: u64 };
const ChunkRef = struct { file_idx: u32, offset: u64, len: u32 };
const ChunkRequest = struct { manifest_only: bool, peer_idx: u32, peer_count: u32, skip: []const u64 };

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
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try appendInt(&list, allocator, u32, @intCast(files.len));
    for (files) |f| {
        try appendInt(&list, allocator, u32, @intCast(f.rel.len));
        try list.appendSlice(allocator, f.rel);
        try appendInt(&list, allocator, u64, f.size);
    }
    if (list.items.len > max_manifest_len) return error.ManifestTooLarge;
    return list.toOwnedSlice(allocator);
}

fn parseManifest(allocator: std.mem.Allocator, data: []const u8) ![]ManifestFile {
    var pos: usize = 0;
    const count = try takeInt(u32, data, &pos);
    if (count > 1_000_000) return error.ManifestTooLarge;
    const files = try allocator.alloc(ManifestFile, count);
    var filled: usize = 0;
    errdefer {
        for (files[0..filled]) |f| allocator.free(f.rel);
        allocator.free(files);
    }
    for (files) |*f| {
        const path_len = try takeInt(u32, data, &pos);
        if (pos + path_len > data.len) return error.InvalidManifest;
        f.rel = try allocator.dupe(u8, data[pos .. pos + path_len]);
        filled += 1;
        pos += path_len;
        f.size = try takeInt(u64, data, &pos);
        if (!safeRelPath(f.rel)) return error.InvalidManifest;
    }
    if (pos != data.len) return error.InvalidManifest;
    return files;
}

fn freeManifestFiles(allocator: std.mem.Allocator, files: []ManifestFile) void {
    for (files) |f| allocator.free(f.rel);
    allocator.free(files);
}

fn fileChunks(size: u64) u64 {
    return (size + chunk_len - 1) / chunk_len;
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

fn globalChunkIndex(files: []const ManifestFile, file_idx: usize, local_chunk: u64) u64 {
    var g: u64 = 0;
    for (files[0..file_idx]) |f| g += fileChunks(f.size);
    return g + local_chunk;
}

fn encodeRequest(allocator: std.mem.Allocator, req: ChunkRequest) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try list.appendSlice(allocator, if (req.manifest_only) &.{ 3, 1 } else &.{ 3, 0 });
    try appendInt(&list, allocator, u32, req.peer_idx);
    try appendInt(&list, allocator, u32, req.peer_count);
    try appendInt(&list, allocator, u32, @intCast(req.skip.len));
    for (req.skip) |g| try appendInt(&list, allocator, u64, g);
    if (list.items.len > 2 * 1024 * 1024) return error.InvalidRequest;
    return list.toOwnedSlice(allocator);
}

fn readRequest(ch: *Channel, allocator: std.mem.Allocator) !ChunkRequest {
    var head: [2]u8 = undefined;
    try readAll(ch, &head);
    if (head[0] != 3 or (head[1] != 0 and head[1] != 1)) return error.InvalidRequest;
    var buf: [12]u8 = undefined;
    try readAll(ch, &buf);
    const peer_idx = std.mem.readInt(u32, buf[0..4], .big);
    const peer_count = std.mem.readInt(u32, buf[4..8], .big);
    const skip_count = std.mem.readInt(u32, buf[8..12], .big);
    if (peer_count == 0 or peer_idx >= peer_count or skip_count > 200_000) return error.InvalidRequest;
    const data = try allocator.alloc(u8, @as(usize, skip_count) * 8);
    errdefer allocator.free(data);
    try readAll(ch, data);
    const skip = try allocator.alloc(u64, skip_count);
    errdefer allocator.free(skip);
    for (skip, 0..) |*g, i| {
        g.* = std.mem.readInt(u64, data[i * 8 ..][0..8], .big);
    }
    allocator.free(data);
    return .{ .manifest_only = head[1] == 1, .peer_idx = peer_idx, .peer_count = peer_count, .skip = skip };
}

fn isSkipped(skip: []const u64, g: u64) bool {
    var lo: usize = 0;
    var hi: usize = skip.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (skip[mid] < g) lo = mid + 1 else hi = mid;
    }
    return lo < skip.len and skip[lo] == g;
}

/// Verifies each full 64 KiB chunk of a `.mwarp-part` against its `.sha`
/// sidecar, truncates both to the last verified chunk, and returns that size.
fn verifiedPartSize(allocator: std.mem.Allocator, io: Io, dir: Io.Dir, basename: []const u8) !u64 {
    const file = try dir.openFile(io, basename, .{ .mode = .read_write });
    defer file.close(io);
    const hash_name = try std.fmt.allocPrint(allocator, "{s}.sha", .{basename});
    defer allocator.free(hash_name);
    const hashes = dir.openFile(io, hash_name, .{ .mode = .read_write }) catch return 0;
    defer hashes.close(io);

    var buf: [chunk_len]u8 = undefined;
    var expected: [32]u8 = undefined;
    var hr = hashes.reader(io, &expected);
    var chunks: u64 = 0;
    while (true) {
        const n = try file.readStreaming(io, &.{&buf});
        if (n < chunk_len) break;
        if ((hr.interface.readSliceShort(&expected) catch 0) != 32) break;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(buf[0..chunk_len], &digest, .{});
        if (!std.mem.eql(u8, &digest, &expected)) break;
        chunks += 1;
    }
    const size = chunks * chunk_len;
    try file.setLength(io, size);
    try hashes.setLength(io, chunks * 32);
    return size;
}

fn verifiedChunks(allocator: std.mem.Allocator, io: Io, out_dir: Io.Dir, files: []const ManifestFile, do_resume: bool) ![]bool {
    const nchunks = std.math.cast(usize, totalChunks(files)) orelse return error.TooManyChunks;
    const done = try allocator.alloc(bool, nchunks);
    @memset(done, false);
    if (!do_resume) return done;
    for (files, 0..) |f, i| {
        const native = try nativeRel(allocator, f.rel);
        defer allocator.free(native);
        const part_name = try std.fmt.allocPrint(allocator, "{s}.mwarp-part", .{native});
        defer allocator.free(part_name);
        const size = verifiedPartSize(allocator, io, out_dir, part_name) catch continue;
        const n: usize = @intCast(@min(fileChunks(f.size), size / chunk_len));
        for (0..n) |k| {
            const g = globalChunkIndex(files, i, k);
            if (g < done.len) done[@intCast(g)] = true;
        }
    }
    return done;
}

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

// ---------------------------------------------------------------------------
// Sender / receiver
// ---------------------------------------------------------------------------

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
                    .rel = try posixRel(allocator, std.fs.path.basename(clean)),
                    .path = clean,
                    .size = st.size,
                });
                total += st.size;
            },
            .directory => {
                const prefix = if (std.mem.eql(u8, clean, ".")) null else std.fs.path.basename(clean);
                const got = try walkDir(allocator, io, clean, prefix);
                try files.appendSlice(allocator, got.files);
                total += got.total;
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
        total += st.size;
    }
    return .{ .files = try files.toOwnedSlice(allocator), .total = total };
}

fn trimTrailingSep(path: []const u8) []const u8 {
    var end = path.len;
    while (end > 0 and (path[end - 1] == '/' or path[end - 1] == '\\')) end -= 1;
    return path[0..end];
}

fn serveOne(allocator: std.mem.Allocator, link: *Link, token: [token_len]u8, files: []const FileEntry) !void {
    defer link.close();
    const ch = try Channel.initSender(allocator, link, token);
    defer ch.deinit();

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
        const req = readRequest(ch, allocator) catch |err| switch (err) {
            error.EndOfStream => return, // receiver closed after manifest
            else => return err,
        };
        defer allocator.free(req.skip);
        try ch.writeAll(&hdr);
        try ch.writeAll(manifest);
        try ch.flush();
        if (req.manifest_only) {
            try ch.writeAll(&.{end_marker});
            try ch.flush();
            continue;
        }
        var g: u64 = 0;
        while (g < nchunks) : (g += 1) {
            if (g % req.peer_count != req.peer_idx or isSkipped(req.skip, g)) continue;
            const c = try chunkAt(manifest_files, g);
            if (c.file_idx != open_idx) {
                if (open_idx != std.math.maxInt(usize)) file.close(link.io);
                file = try Io.Dir.cwd().openFile(link.io, files[c.file_idx].path, .{});
                open_idx = c.file_idx;
            }
            const n = try file.readPositionalAll(link.io, file_buf[0..c.len], c.offset);
            if (n != c.len) return error.UnexpectedEndOfFile;
            var cheader: [16]u8 = undefined;
            std.mem.writeInt(u32, cheader[0..4], c.file_idx, .big);
            std.mem.writeInt(u64, cheader[4..12], c.offset, .big);
            std.mem.writeInt(u32, cheader[12..16], c.len, .big);
            try ch.writeAll(&cheader);
            try ch.writeAll(file_buf[0..c.len]);
        }
        try ch.writeAll(&.{end_marker});
        try ch.finish();
        return;
    }
}

fn manifestsEqual(a: []const ManifestFile, b: []const ManifestFile) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (x.size != y.size or !std.mem.eql(u8, x.rel, y.rel)) return false;
    }
    return true;
}

fn writeChunk(allocator: std.mem.Allocator, io: Io, out_dir: Io.Dir, files: []const ManifestFile, c: ChunkRef, data: []const u8) !void {
    const native = try nativeRel(allocator, files[c.file_idx].rel);
    defer allocator.free(native);
    const part_name = try std.fmt.allocPrint(allocator, "{s}.mwarp-part", .{native});
    defer allocator.free(part_name);
    const sha_name = try std.fmt.allocPrint(allocator, "{s}.sha", .{part_name});
    defer allocator.free(sha_name);

    const part = try out_dir.openFile(io, part_name, .{ .mode = .read_write });
    defer part.close(io);
    try part.writePositionalAll(io, data, c.offset);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    const sha = try out_dir.openFile(io, sha_name, .{ .mode = .read_write });
    defer sha.close(io);
    try sha.writePositionalAll(io, &digest, (c.offset / chunk_len) * 32);
}

fn receiveSession(
    allocator: std.mem.Allocator,
    ch: *Channel,
    out_dir: Io.Dir,
    req: ChunkRequest,
    manifest_out: *?[]ManifestFile,
    done: ?[]bool,
) !void {
    const req_bytes = try encodeRequest(allocator, req);
    defer allocator.free(req_bytes);
    try ch.writeAll(req_bytes);
    try ch.flush();

    var hdr: [4]u8 = undefined;
    try readAll(ch, &hdr);
    const mlen = std.mem.readInt(u32, &hdr, .big);
    if (mlen > max_manifest_len) return error.ManifestTooLarge;
    const mdata = try allocator.alloc(u8, mlen);
    defer allocator.free(mdata);
    try readAll(ch, mdata);
    const files = try parseManifest(allocator, mdata);
    if (manifest_out.*) |existing| {
        if (!manifestsEqual(existing, files)) {
            freeManifestFiles(allocator, files);
            return error.ManifestMismatch;
        }
        freeManifestFiles(allocator, files);
    } else {
        manifest_out.* = files;
    }
    const manifest = manifest_out.*.?;
    if (req.manifest_only) {
        var marker: [1]u8 = undefined;
        try readAll(ch, &marker);
        if (marker[0] != end_marker) return error.TruncatedTransfer;
        return;
    }

    var buf: [chunk_len]u8 = undefined;
    const nchunks = totalChunks(manifest);
    var total_bytes: u64 = 0;
    for (manifest) |f| total_bytes += f.size;
    var received_bytes: u64 = 0;
    if (done) |d| {
        for (manifest, 0..) |f, i| {
            const n: usize = @intCast(fileChunks(f.size));
            for (0..n) |k| {
                const g = globalChunkIndex(manifest, i, k);
                if (g < d.len and d[@intCast(g)]) {
                    received_bytes += @min(@as(u64, chunk_len), f.size - @as(u64, k) * chunk_len);
                }
            }
        }
    }
    var last_report = udp.nowMs(ch.link.io);
    var last_bytes = received_bytes;
    var progress_len: usize = 0;
    defer if (progress_len > 0) warn("\n", .{});
    var g: u64 = 0;
    while (g < nchunks) : (g += 1) {
        if (g % req.peer_count != req.peer_idx or isSkipped(req.skip, g)) continue;
        var cheader: [16]u8 = undefined;
        try readAll(ch, &cheader);
        const fidx = std.mem.readInt(u32, cheader[0..4], .big);
        const off = std.mem.readInt(u64, cheader[4..12], .big);
        const len = std.mem.readInt(u32, cheader[12..16], .big);
        if (fidx >= manifest.len or len == 0 or len > chunk_len) return error.InvalidChunk;
        try readAll(ch, buf[0..len]);
        try writeChunk(allocator, ch.link.io, out_dir, manifest, .{
            .file_idx = fidx,
            .offset = off,
            .len = len,
        }, buf[0..len]);
        if (done) |d| {
            if (g >= d.len) return error.InvalidChunk;
            d[@intCast(g)] = true;
        }
        received_bytes += len;
        const now = udp.nowMs(ch.link.io);
        if (now - last_report >= 1000) {
            const dt: f64 = @floatFromInt(@max(@as(i64, 1), now - last_report));
            const total_f: f64 = @floatFromInt(@max(@as(u64, 1), total_bytes));
            const recv_f: f64 = @floatFromInt(received_bytes);
            const speed_mib = @as(f64, @floatFromInt(received_bytes - last_bytes)) / (dt / 1000.0) / (1024.0 * 1024.0);
            var pad_buf: [256]u8 = undefined;
            const line = std.fmt.bufPrint(&pad_buf, "\rprogress: {d:.1}/{d:.1} MiB ({d:.1}%) {d:.2} MiB/s", .{ recv_f / (1024.0 * 1024.0), total_f / (1024.0 * 1024.0), recv_f * 100.0 / total_f, speed_mib }) catch "";
            if (line.len < progress_len) {
                @memset(pad_buf[line.len..progress_len], ' ');
                warn("{s}", .{pad_buf[0..progress_len]});
            } else {
                warn("{s}", .{line});
                progress_len = line.len;
            }
            last_report = now;
            last_bytes = received_bytes;
        }
    }
    var marker: [1]u8 = undefined;
    try readAll(ch, &marker);
    if (marker[0] != end_marker) return error.TruncatedTransfer;
}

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

fn finalizeParts(allocator: std.mem.Allocator, io: Io, out_dir: Io.Dir, files: []const ManifestFile, done: []const bool) !void {
    for (done) |ok| {
        if (!ok) return error.IncompleteTransfer;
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

fn buildSkipList(allocator: std.mem.Allocator, done: []const bool) ![]u64 {
    var out: std.ArrayList(u64) = .empty;
    errdefer out.deinit(allocator);
    for (done, 0..) |ok, g| {
        if (ok) try out.append(allocator, g);
    }
    return out.toOwnedSlice(allocator);
}

const PeerTaskCtx = struct {
    allocator: std.mem.Allocator,
    ch: *Channel,
    out_dir: Io.Dir,
    manifest: []const ManifestFile,
    skip: []const u64,
    peer_idx: u32,
    peer_count: u32,
    done: []bool,
};

fn peerTask(ctx: PeerTaskCtx) void {
    var manifest: ?[]ManifestFile = null;
    receiveSession(ctx.allocator, ctx.ch, ctx.out_dir, .{
        .manifest_only = false,
        .peer_idx = ctx.peer_idx,
        .peer_count = ctx.peer_count,
        .skip = ctx.skip,
    }, &manifest, ctx.done) catch |err| {
        warn("swarm peer: {s}\n", .{@errorName(err)});
    };
}

/// Downloads the manifest from one peer, then distributes all missing chunks
/// across every peer in the swarm in parallel.
fn downloadSwarm(
    allocator: std.mem.Allocator,
    io: Io,
    peers: []const Io.net.IpAddress,
    token: [token_len]u8,
    out_dir: Io.Dir,
    do_resume: bool,
) !?[]ManifestFile {
    // Connect sequentially: Windows 0.16 AFD rejects concurrent connects.
    const SwarmPeer = struct { link: *Link, ch: *Channel };
    var live: std.ArrayList(SwarmPeer) = .empty;
    var manifest: ?[]ManifestFile = null;
    defer {
        for (live.items) |p| {
            p.ch.deinit();
            p.link.close();
        }
        live.deinit(allocator);
    }
    for (peers[0..@min(peers.len, 32)]) |addr| {
        warn("connecting to peer {f}...\n", .{addr});
        var stream: ?Io.net.Stream = null;
        for (0..2) |_| {
            if (connectTcp(io, addr, 5000) catch null) |s| {
                stream = s;
                break;
            }
        }
        if (stream == null) warn("peer {f}: unreachable\n", .{addr});
        const s = stream orelse continue;
        if (manifest == null) {
            const link = try Link.initTcp(allocator, io, s);
            const ch = try Channel.initReceiver(allocator, link, token);
            if (receiveSession(allocator, ch, out_dir, .{
                .manifest_only = true,
                .peer_idx = 0,
                .peer_count = 1,
                .skip = &.{},
            }, &manifest, null)) |_| {
                errdefer ch.deinit();
                try live.append(allocator, .{ .link = link, .ch = ch });
            } else |err| {
                warn("peer {f}: {s}\n", .{ addr, @errorName(err) });
                ch.deinit();
                link.close();
            }
        } else {
            const link = try Link.initTcp(allocator, io, s);
            const ch = try Channel.initReceiver(allocator, link, token);
            try live.append(allocator, .{ .link = link, .ch = ch });
        }
        if (manifest != null and live.items.len >= 8) break;
    }
    if (live.items.len == 0) return null;

    const files = manifest orelse return null;
    const done = try verifiedChunks(allocator, io, out_dir, files, do_resume);
    defer allocator.free(done);
    try prepareParts(allocator, io, out_dir, files, do_resume);

    var round: usize = 0;
    while (round < 3) : (round += 1) {
        var missing: usize = 0;
        for (done) |ok| {
            if (!ok) missing += 1;
        }
        if (missing == 0) break;
        const skip = try buildSkipList(allocator, done);
        defer allocator.free(skip);
        const count = @min(live.items.len, missing);
        var threads: std.ArrayList(std.Thread) = .empty;
        defer threads.deinit(allocator);
        for (live.items[0..count], 0..) |peer, p| {
            const ctx = PeerTaskCtx{
                .allocator = allocator,
                .ch = peer.ch,
                .out_dir = out_dir,
                .manifest = files,
                .skip = skip,
                .peer_idx = @intCast(p),
                .peer_count = @intCast(count),
                .done = done,
            };
            try threads.append(allocator, try std.Thread.spawn(.{}, peerTask, .{ctx}));
        }
        for (threads.items) |*t| t.join();
    }
    try finalizeParts(allocator, io, out_dir, files, done);
    return files;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

pub fn main(init: std.process.Init) !void {
    installSignalHandlers();
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();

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
    if (std.mem.eql(u8, cmd, "send")) {
        var seed = false;
        var do_nat = true;
        var do_dht = true;
        var do_ice = true;
        var port: u16 = 0;
        var tracker: []const u8 = default_tracker;
        var stun_host: ?[]const u8 = null;
        var stun_port: u16 = default_stun_port;
        var relay_addr: ?Io.net.IpAddress = null;
        var paths: std.ArrayList([]const u8) = .empty;
        var i: usize = 1;
        while (i < argv.len) : (i += 1) {
            const a = argv[i];
            if (std.mem.eql(u8, a, "--seed")) {
                seed = true;
            } else if (std.mem.eql(u8, a, "--no-nat")) {
                do_nat = false;
            } else if (std.mem.eql(u8, a, "--no-dht")) {
                do_dht = false;
            } else if (std.mem.eql(u8, a, "--no-ice")) {
                do_ice = false;
            } else if (std.mem.eql(u8, a, "--port") and i + 1 < argv.len) {
                i += 1;
                port = std.fmt.parseInt(u16, argv[i], 10) catch return error.InvalidPort;
            } else if (std.mem.eql(u8, a, "--tracker") and i + 1 < argv.len) {
                i += 1;
                tracker = argv[i];
            } else if (std.mem.eql(u8, a, "--stun") and i + 1 < argv.len) {
                i += 1;
                const hp = parseHostPort(argv[i]) catch return error.InvalidStun;
                stun_host = hp.host;
                stun_port = hp.port;
            } else if (std.mem.eql(u8, a, "--relay") and i + 1 < argv.len) {
                i += 1;
                relay_addr = try parseRelayAddr(io, argv[i]);
            } else if (std.mem.startsWith(u8, a, "--")) {
                usage();
                return error.InvalidArguments;
            } else {
                try paths.append(arena, a);
            }
        }
        if (paths.items.len == 0) {
            usage();
            return error.InvalidArguments;
        }
        const got = try collectFiles(arena, io, paths.items);
        var token: [token_len]u8 = undefined;
        io.random(&token);
        try serveLoop(.{
            .allocator = arena,
            .io = io,
            .tracker = tracker,
            .stun_host = stun_host,
            .stun_port = stun_port,
            .relay_addr = relay_addr,
            .port_req = port,
            .seed = seed,
            .do_nat = do_nat,
            .do_dht = do_dht,
            .do_ice = do_ice,
            .token = token,
            .files = got.files,
            .total = got.total,
            .print_code = true,
            .completed_event = false,
        });
    } else if (std.mem.eql(u8, cmd, "get")) {
        var out: []const u8 = ".";
        var tracker: []const u8 = default_tracker;
        var stun_host: ?[]const u8 = null;
        var stun_port: u16 = default_stun_port;
        var relay_addr: ?Io.net.IpAddress = null;
        var port: u16 = 0;
        var do_seed = false;
        var do_nat = true;
        var do_dht = true;
        var do_ice = true;
        var do_resume = false;
        var code: ?[]const u8 = null;
        var i: usize = 1;
        while (i < argv.len) : (i += 1) {
            const a = argv[i];
            if (std.mem.eql(u8, a, "--resume")) {
                do_resume = true;
            } else if (std.mem.eql(u8, a, "--seed")) {
                do_seed = true;
            } else if (std.mem.eql(u8, a, "--no-nat")) {
                do_nat = false;
            } else if (std.mem.eql(u8, a, "--no-dht")) {
                do_dht = false;
            } else if (std.mem.eql(u8, a, "--no-ice")) {
                do_ice = false;
            } else if (std.mem.eql(u8, a, "--port") and i + 1 < argv.len) {
                i += 1;
                port = std.fmt.parseInt(u16, argv[i], 10) catch return error.InvalidPort;
            } else if (std.mem.eql(u8, a, "--out") and i + 1 < argv.len) {
                i += 1;
                out = argv[i];
            } else if (std.mem.eql(u8, a, "--tracker") and i + 1 < argv.len) {
                i += 1;
                tracker = argv[i];
            } else if (std.mem.eql(u8, a, "--stun") and i + 1 < argv.len) {
                i += 1;
                const hp = parseHostPort(argv[i]) catch return error.InvalidStun;
                stun_host = hp.host;
                stun_port = hp.port;
            } else if (std.mem.eql(u8, a, "--relay") and i + 1 < argv.len) {
                i += 1;
                relay_addr = try parseRelayAddr(io, argv[i]);
            } else if (std.mem.startsWith(u8, a, "--")) {
                usage();
                return error.InvalidArguments;
            } else if (code == null) {
                code = a;
            } else {
                usage();
                return error.InvalidArguments;
            }
        }
        const parsed = parseToken(code orelse {
            usage();
            return error.InvalidArguments;
        }) catch |err| {
            warn("invalid transfer code: {s}\n", .{@errorName(err)});
            return err;
        };
        try runGet(arena, io, .{
            .tracker = tracker,
            .stun_host = stun_host,
            .stun_port = stun_port,
            .relay_addr = relay_addr,
            .out = out,
            .port_req = port,
            .do_seed = do_seed,
            .do_nat = do_nat,
            .do_dht = do_dht,
            .do_ice = do_ice,
            .do_resume = do_resume,
            .token = parsed.token,
            .ice_candidate = parsed.ice,
        });
    } else if (std.mem.eql(u8, cmd, "relay")) {
        var port: u16 = relay.default_port;
        var i: usize = 1;
        while (i < argv.len) : (i += 1) {
            if (std.mem.eql(u8, argv[i], "--port") and i + 1 < argv.len) {
                i += 1;
                port = std.fmt.parseInt(u16, argv[i], 10) catch return error.InvalidPort;
            } else {
                usage();
                return error.InvalidArguments;
            }
        }
        try relay.run(io, arena, port);
    } else {
        usage();
        return error.InvalidArguments;
    }
}

fn parseHostPort(text: []const u8) !struct { host: []const u8, port: u16 } {
    const idx = std.mem.lastIndexOfScalar(u8, text, ':') orelse return error.InvalidStun;
    const p = std.fmt.parseInt(u16, text[idx + 1 ..], 10) catch return error.InvalidStun;
    if (idx == 0) return error.InvalidStun;
    return .{ .host = text[0..idx], .port = p };
}

fn parseRelayAddr(io: Io, text: []const u8) !Io.net.IpAddress {
    const hp = try parseHostPort(text);
    return try Io.net.IpAddress.resolve(io, hp.host, hp.port);
}

fn resolveStun(io: Io, host: ?[]const u8, port: u16) !ice.StunResult {
    if (host) |h| return try ice.stunReflexive(io, h, port);
    return try ice.stunReflexiveDefault(io);
}

/// TCP connect with a short deadline on Linux; other platforms use the OS
/// default (Zig 0.16 panics if a connect timeout is passed to std.Io).
fn connectTcp(io: Io, addr: Io.net.IpAddress, timeout_ms: u32) !?Io.net.Stream {
    if (builtin.os.tag != .linux) {
        return try Io.net.IpAddress.connect(&addr, io, .{ .mode = .stream });
    }
    const linux = std.os.linux;
    const family: i32 = if (addr == .ip4) linux.AF.INET else linux.AF.INET6;
    const sock_res = linux.socket(@intCast(family), linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(sock_res) != .SUCCESS) return null;
    const fd: i32 = @intCast(sock_res);
    errdefer _ = linux.close(fd);

    var sa: [28]u8 = @splat(0);
    const sa_len: linux.socklen_t = switch (addr) {
        .ip4 => |a| blk: {
            std.mem.writeInt(u16, sa[0..2], @intCast(family), .native);
            std.mem.writeInt(u16, sa[2..4], @byteSwap(a.port), .native);
            @memcpy(sa[4..8], &a.bytes);
            break :blk 16;
        },
        .ip6 => |a| blk: {
            std.mem.writeInt(u16, sa[0..2], @intCast(family), .native);
            std.mem.writeInt(u16, sa[2..4], @byteSwap(a.port), .native);
            @memcpy(sa[8..24], &a.bytes);
            break :blk 28;
        },
    };
    const rc = linux.connect(fd, &sa, sa_len);
    if (rc != 0 and rc != @intFromEnum(linux.E.INPROGRESS)) return null;

    var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.OUT, .revents = 0 }};
    const n = try std.posix.poll(&fds, @intCast(timeout_ms));
    if (n == 0) return null;
    var err_code: i32 = 0;
    var len: linux.socklen_t = @sizeOf(i32);
    _ = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&err_code), &len);
    if (err_code != 0) return null;
    // std.Io expects blocking fds; clear O_NONBLOCK after connect completes.
    const flags = linux.fcntl(fd, linux.F.GETFL, 0);
    const nb: u32 = @bitCast(linux.O{ .NONBLOCK = true });
    _ = linux.fcntl(fd, linux.F.SETFL, (@as(u32, @intCast(flags)) & ~nb));
    return .{ .socket = .{ .handle = @intCast(fd), .address = addr } };
}

const AnnouncerCtx = struct {
    io: Io,
    allocator: std.mem.Allocator,
    tracker: []const u8,
    room: [token_len * 2]u8,
    ice_room: [token_len * 2 + 4]u8,
    hash_hex: [40]u8,
    port: u16,
    ice_port: u16,
    total: u64,
    interval_ms: u64,
    mapping: ?*nat.Mapping = null,
};

const ServeCtx = struct {
    allocator: std.mem.Allocator,
    io: Io,
    tracker: []const u8,
    stun_host: ?[]const u8,
    stun_port: u16,
    relay_addr: ?Io.net.IpAddress,
    port_req: u16,
    seed: bool,
    do_nat: bool,
    do_dht: bool,
    do_ice: bool,
    token: [token_len]u8,
    files: []const FileEntry,
    total: u64,
    print_code: bool,
    completed_event: bool,
};

fn serveLoop(opts: ServeCtx) !void {
    const allocator = opts.allocator;
    const io = opts.io;
    const token_bytes = opts.token;
    const files = opts.files;
    const total = opts.total;
    var code_buf: [48]u8 = undefined;
    var ice_candidate: ?[6]u8 = null;
    const room = roomFromToken(token_bytes);
    var ice_room_buf: [token_len * 2 + 4]u8 = undefined;
    const ice_room = iceRoomFromRoom(&room, &ice_room_buf);
    const hash_hex = infoHashHex(token_bytes);
    const hash_bytes = infoHashBytes(token_bytes);

    var addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = opts.port_req } };
    var server = try Io.net.IpAddress.listen(&addr, io, .{});
    defer server.deinit(io);
    const port = server.socket.address.getPort();
    var addr6 = Io.net.IpAddress{ .ip6 = .unspecified(port) };
    var server6: ?Io.net.Server = Io.net.IpAddress.listen(&addr6, io, .{}) catch null;
    defer if (server6) |*s6| s6.deinit(io);

    var mapping: ?*nat.Mapping = null;
    defer if (mapping) |m| {
        m.unmap();
        m.deinit();
    };
    if (opts.do_nat) {
        if (nat.mapPort(io, allocator, port)) |m| {
            mapping = try allocator.create(nat.Mapping);
            mapping.?.* = m;
            warn("NAT mapped port {d} -> external {d} ({s})\n", .{ port, m.external_port, if (m.kind == .nat_pmp) "NAT-PMP" else "UPnP" });
        } else {
            warn("NAT port mapping failed (no UPnP/NAT-PMP): forward TCP port {d} or use --relay\n", .{port});
        }
    }

    // DHT announce uses the same port number on UDP as the TCP listener so
    // BEP 5 implied_port reports an endpoint that reaches the TCP listener.
    if (opts.do_dht) {
        const ctx = DhtCtx{ .io = io, .allocator = allocator, .hash = hash_bytes, .port = port };
        const t = try std.Thread.spawn(.{}, dhtAnnouncer, .{ctx});
        t.detach();
    }

    var ice_ice_port: u16 = 0;
    var ice_sock: ?udp.Udp = null;
    defer if (ice_sock) |*s| s.close();
    if (opts.do_ice) {
        if (resolveStun(io, opts.stun_host, opts.stun_port)) |r| {
            if (r.symmetric) {
                r.u.close();
                warn("Symmetric NAT detected: direct hole punching unavailable; use IPv6 or --port forward\n", .{});
            } else {
                ice_sock = null; // ownership moves to the ICE listener thread
                ice_ice_port = r.addr.getPort();
                warn("ICE candidate {f}\n", .{r.addr});
                ice_candidate = switch (r.addr) {
                    .ip4 => |a| blk: {
                        var c: [6]u8 = undefined;
                        c[0..4].* = a.bytes;
                        std.mem.writeInt(u16, c[4..6], a.port, .big);
                        break :blk c;
                    },
                    else => null,
                };
                const listener_ctx = IceListenerCtx{
                    .io = io,
                    .allocator = allocator,
                    .u = r.u,
                    .token = token_bytes,
                    .files = files,
                    .tracker = opts.tracker,
                    .ice_room = ice_room_buf,
                    .hash_hex = hash_hex,
                    .own_port = ice_ice_port,
                    .seed = opts.seed,
                    .room = room,
                    .port = port,
                    .total = total,
                };
                const lt = try std.Thread.spawn(.{}, iceListener, .{listener_ctx});
                lt.detach();
            }
        } else |err| {
            warn("STUN unavailable ({s}), ICE disabled\n", .{@errorName(err)});
        }
    }
    if (!opts.do_nat) {
        warn("NAT port mapping disabled: forward TCP port {d} or use --relay\n", .{port});
    }
    if (opts.relay_addr) |raddr| {
        const rctx = RelayListenerCtx{
            .io = io,
            .allocator = allocator,
            .relay_addr = raddr,
            .token = token_bytes,
            .files = files,
        };
        const rt = try std.Thread.spawn(.{}, relayListener, .{rctx});
        rt.detach();
    }

    const first = try announce(allocator, io, opts.tracker, &room, &hash_hex, port, total, if (opts.completed_event) "completed" else "started");
    if (first.external_ip) |ip| {
        warn("tracker sees you as {d}.{d}.{d}.{d}:{d}\n", .{ ip[0], ip[1], ip[2], ip[3], port });
    }
    defer if (!opts.seed) {
        _ = announce(allocator, io, opts.tracker, &room, &hash_hex, port, total, "stopped") catch {};
        if (ice_ice_port != 0) _ = announce(allocator, io, opts.tracker, ice_room, &hash_hex, ice_ice_port, total, "stopped") catch {};
    };

    if (ice_ice_port != 0) {
        _ = announce(allocator, io, opts.tracker, ice_room, &hash_hex, ice_ice_port, total, "started") catch {};
    }

    const ctx = AnnouncerCtx{
        .io = io,
        .allocator = allocator,
        .tracker = opts.tracker,
        .room = room,
        .ice_room = ice_room_buf,
        .hash_hex = hash_hex,
        .port = port,
        .ice_port = ice_ice_port,
        .total = total,
        .interval_ms = @max(@as(u64, 30), first.interval / 2) * 1000,
        .mapping = mapping,
    };
    const thread = try std.Thread.spawn(.{}, announcerLoop, .{ctx});
    thread.detach();

    if (server6) |s6| {
        const c6 = Accept6Ctx{
            .io = io,
            .allocator = allocator,
            .server = s6,
            .token = token_bytes,
            .files = files,
            .seed = opts.seed,
            .tracker = opts.tracker,
            .room = room,
            .hash_hex = hash_hex,
            .port = port,
            .total = total,
        };
        const t6 = try std.Thread.spawn(.{}, accept6Loop, .{c6});
        t6.detach();
        warn("IPv6 listener on port {d}\n", .{port});
    }

    var code_line: [80]u8 = undefined;
    const code = formatToken(token_bytes, ice_candidate, &code_buf);
    if (opts.print_code) writeStdout(try std.fmt.bufPrint(&code_line, "transfer code: {s}\n", .{code}));
    warn("sharing {d} file(s), {d} bytes on port {d}{s}\n", .{
        files.len, total, port, if (opts.seed) " (seeding)" else "",
    });

    while (true) {
        if (stop_requested.load(.seq_cst)) {
            if (opts.seed) {
                _ = announce(allocator, io, opts.tracker, &room, &hash_hex, port, total, "stopped") catch {};
                if (ice_ice_port != 0) _ = announce(allocator, io, opts.tracker, ice_room, &hash_hex, ice_ice_port, total, "stopped") catch {};
                if (mapping) |m| m.unmap();
            }
            return;
        }
        const stream = server.accept(io) catch |err| {
            warn("accept failed: {s}\n", .{@errorName(err)});
            if (opts.seed) continue;
            return err;
        };
        const link = try Link.initTcp(allocator, io, stream);
        if (serveOne(allocator, link, token_bytes, files)) |_| {
            warn("transfer complete\n", .{});
            if (!opts.seed) return;
        } else |err| {
            warn("transfer failed: {s}\n", .{@errorName(err)});
            if (!opts.seed) return err;
        }
    }
}

const Accept6Ctx = struct {
    io: Io,
    allocator: std.mem.Allocator,
    server: Io.net.Server,
    token: [token_len]u8,
    files: []const FileEntry,
    seed: bool,
    tracker: []const u8,
    room: [token_len * 2]u8,
    hash_hex: [40]u8,
    port: u16,
    total: u64,
};

fn accept6Loop(ctx: Accept6Ctx) void {
    var server = ctx.server;
    while (!stop_requested.load(.seq_cst)) {
        const stream = server.accept(ctx.io) catch |err| {
            warn("IPv6 accept failed: {s}\n", .{@errorName(err)});
            continue;
        };
        const link = Link.initTcp(ctx.allocator, ctx.io, stream) catch {
            stream.close(ctx.io);
            continue;
        };
        if (serveOne(ctx.allocator, link, ctx.token, ctx.files)) |_| {
            warn("IPv6 transfer complete\n", .{});
            if (!ctx.seed) {
                _ = announce(ctx.allocator, ctx.io, ctx.tracker, &ctx.room, &ctx.hash_hex, ctx.port, ctx.total, "stopped") catch {};
                std.process.exit(0);
            }
        } else |err| {
            warn("IPv6 transfer failed: {s}\n", .{@errorName(err)});
            if (!ctx.seed) std.process.exit(1);
        }
    }
}

const DhtCtx = struct { io: Io, allocator: std.mem.Allocator, hash: [20]u8, port: u16 };

const RelayListenerCtx = struct {
    io: Io,
    allocator: std.mem.Allocator,
    relay_addr: Io.net.IpAddress,
    token: [token_len]u8,
    files: []const FileEntry,
};

fn relayListener(ctx: RelayListenerCtx) void {
    const u = udp.Udp.bind(ctx.io, 0) catch |err| {
        warn("relay bind: {s}\n", .{@errorName(err)});
        return;
    };
    const session = ice.Session.init(ctx.io, ctx.allocator, u, null) catch {
        u.close();
        return;
    };
    session.setRelay(ctx.relay_addr, ctx.token);
    session.waitForPeer(300_000) catch |err| {
        warn("relay wait: {s}\n", .{@errorName(err)});
        session.deinit();
        return;
    };
    const link = Link.initIce(ctx.allocator, ctx.io, session) catch {
        session.deinit();
        return;
    };
    serveOne(ctx.allocator, link, ctx.token, ctx.files) catch |err| {
        warn("relay transfer failed: {s}\n", .{@errorName(err)});
    };
}

const IceListenerCtx = struct {
    io: Io,
    allocator: std.mem.Allocator,
    u: udp.Udp,
    token: [token_len]u8,
    files: []const FileEntry,
    tracker: []const u8,
    ice_room: [token_len * 2 + 4]u8,
    hash_hex: [40]u8,
    own_port: u16,
    seed: bool,
    room: [token_len * 2]u8,
    port: u16,
    total: u64,
};

fn iceListener(ctx: IceListenerCtx) void {
    const session = ice.Session.init(ctx.io, ctx.allocator, ctx.u, null) catch |err| {
        warn("ICE listener: {s}\n", .{@errorName(err)});
        return;
    };
    const deadline = udp.nowMs(ctx.io) + 30 * 60_000;
    const punch = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, ice.flag_punch };
    var last_poll: i64 = 0;
    var peers: std.ArrayList(Io.net.IpAddress) = .empty;
    defer peers.deinit(ctx.allocator);
    while (session.peer == null and !stop_requested.load(.seq_cst) and udp.nowMs(ctx.io) < deadline) {
        // Full-ICE style: poll the tracker's ICE room for the receiver's
        // candidate and punch from our STUN socket so the NAT opening faces
        // the receiver's IP too (restricted-cone NAT on our side).
        const now = udp.nowMs(ctx.io);
        if (now - last_poll >= 250) {
            last_poll = now;
            peers.clearRetainingCapacity();
            if (announce(ctx.allocator, ctx.io, ctx.tracker, &ctx.ice_room, &ctx.hash_hex, ctx.own_port, 1, null)) |resp| {
                if (resp.compactPeers(ctx.allocator)) |list| {
                    defer ctx.allocator.free(list);
                    for (list) |p| {
                        if (p == .ip4 and p.ip4.port != ctx.own_port) {
                            peers.append(ctx.allocator, p) catch {};
                        }
                    }
                } else |_| {}
            } else |_| {}
            for (peers.items[0..@min(peers.items.len, 5)]) |target| {
                ctx.u.send(&target, &punch) catch {};
            }
        }
        session.waitForPeer(120) catch |err| {
            if (err == error.Timeout) continue;
            warn("ICE wait: {s}\n", .{@errorName(err)});
            session.deinit();
            return;
        };
    }
    if (session.peer == null) {
        session.deinit();
        return;
    }
    const link = Link.initIce(ctx.allocator, ctx.io, session) catch {
        session.deinit();
        return;
    };
    if (serveOne(ctx.allocator, link, ctx.token, ctx.files)) |_| {
        warn("ICE transfer complete\n", .{});
        if (!ctx.seed) {
            _ = announce(ctx.allocator, ctx.io, ctx.tracker, &ctx.room, &ctx.hash_hex, ctx.port, ctx.total, "stopped") catch {};
            _ = announce(ctx.allocator, ctx.io, ctx.tracker, &ctx.ice_room, &ctx.hash_hex, ctx.own_port, ctx.total, "stopped") catch {};
            std.process.exit(0);
        }
    } else |err| {
        warn("ICE transfer failed: {s}\n", .{@errorName(err)});
    }
}

fn dhtAnnouncer(ctx: DhtCtx) void {
    while (!stop_requested.load(.seq_cst)) {
        dht.announce(ctx.io, ctx.allocator, ctx.hash, ctx.port) catch |err| {
            warn("DHT announce: {s}\n", .{@errorName(err)});
        };
        var i: usize = 0;
        while (i < 240 and !stop_requested.load(.seq_cst)) : (i += 1) {
            std.Io.sleep(ctx.io, .{ .nanoseconds = std.time.ns_per_s }, .awake) catch return;
        }
    }
}

fn announcerLoop(ctx: AnnouncerCtx) void {
    var since_announce_ms: u64 = 0;
    const tick_ms: u64 = 500;
    while (!stop_requested.load(.seq_cst)) {
        std.Io.sleep(ctx.io, .{ .nanoseconds = tick_ms * std.time.ns_per_ms }, .awake) catch return;
        if (stop_requested.load(.seq_cst)) break;
        since_announce_ms += tick_ms;
        if (since_announce_ms >= ctx.interval_ms) {
            since_announce_ms = 0;
            _ = announce(ctx.allocator, ctx.io, ctx.tracker, &ctx.room, &ctx.hash_hex, ctx.port, ctx.total, null) catch {};
            if (ctx.ice_port != 0) _ = announce(ctx.allocator, ctx.io, ctx.tracker, &ctx.ice_room, &ctx.hash_hex, ctx.ice_port, ctx.total, null) catch {};
        }
        if (ctx.mapping) |m| {
            if (m.kind == .nat_pmp) {
                // NAT-PMP mappings are refreshed by re-sending the mapping request.
                _ = nat.mapPort(ctx.io, ctx.allocator, ctx.port);
            }
        }
    }
    // Clean shutdown triggered by signal (relevant for --seed and NAT mappings).
    _ = announce(ctx.allocator, ctx.io, ctx.tracker, &ctx.room, &ctx.hash_hex, ctx.port, ctx.total, "stopped") catch {};
    if (ctx.ice_port != 0) _ = announce(ctx.allocator, ctx.io, ctx.tracker, &ctx.ice_room, &ctx.hash_hex, ctx.ice_port, ctx.total, "stopped") catch {};
    if (ctx.mapping) |m| m.unmap();
    std.process.exit(0);
}

const GetOpts = struct {
    tracker: []const u8,
    stun_host: ?[]const u8,
    stun_port: u16,
    relay_addr: ?Io.net.IpAddress,
    out: []const u8,
    port_req: u16,
    do_seed: bool,
    do_nat: bool,
    do_dht: bool,
    do_ice: bool,
    do_resume: bool,
    token: [token_len]u8,
    ice_candidate: ?[6]u8 = null,
};

fn finishGet(allocator: std.mem.Allocator, io: Io, opts: GetOpts, received: []const ManifestFile) !void {
    if (!opts.do_seed) return;
    const files = try allocator.alloc(FileEntry, received.len);
    var total: u64 = 0;
    for (received, files) |m, *f| {
        const native = try nativeRel(allocator, m.rel);
        f.* = .{
            .rel = m.rel,
            .path = if (std.mem.eql(u8, opts.out, "."))
                native
            else
                try std.fmt.allocPrint(allocator, "{s}/{s}", .{ opts.out, native }),
            .size = m.size,
        };
        total += m.size;
    }
    try serveLoop(.{
        .allocator = allocator,
        .io = io,
        .tracker = opts.tracker,
        .stun_host = opts.stun_host,
        .stun_port = opts.stun_port,
        .relay_addr = opts.relay_addr,
        .port_req = opts.port_req,
        .seed = true,
        .do_nat = opts.do_nat,
        .do_dht = opts.do_dht,
        .do_ice = opts.do_ice,
        .token = opts.token,
        .files = files,
        .total = total,
        .print_code = false,
        .completed_event = true,
    });
}

fn runGet(allocator: std.mem.Allocator, io: Io, opts: GetOpts) !void {
    const room = roomFromToken(opts.token);
    var ice_room_buf: [token_len * 2 + 4]u8 = undefined;
    const ice_room = iceRoomFromRoom(&room, &ice_room_buf);
    const hash_hex = infoHashHex(opts.token);
    const hash_bytes = infoHashBytes(opts.token);
    var resp = try announce(allocator, io, opts.tracker, &room, &hash_hex, 0, 1, "started");
    var peers = try resp.compactPeers(allocator);
    defer allocator.free(peers);

    if (peers.len == 0 and opts.do_dht) {
        warn("no tracker peers, trying DHT...\n", .{});
        const dht_peers = try dht.getPeers(io, allocator, hash_bytes, 0);
        allocator.free(peers);
        peers = try allocator.alloc(Io.net.IpAddress, dht_peers.len);
        for (dht_peers, 0..) |p, i| {
            peers[i] = .{ .ip4 = .{ .bytes = p.ip, .port = p.port } };
        }
        allocator.free(dht_peers);
    }

    const out_dir = if (std.mem.eql(u8, opts.out, "."))
        Io.Dir.cwd()
    else
        try Io.Dir.cwd().openDir(io, opts.out, .{ .iterate = true });

    // Try direct UDP hole punching before TCP: a NAT'd TCP port stalls on SYN
    // timeout for minutes, while ICE fails fast when it cannot punch through.
    if (opts.do_ice) {
        const candidate = try icePunch(allocator, io, opts.tracker, ice_room, &hash_hex, opts.stun_host, opts.stun_port, opts.ice_candidate);
        if (candidate) |session| {
            const link = try Link.initIce(allocator, io, session);
            const received = try receiveSingleLink(allocator, link, opts.token, out_dir, opts.do_resume);
            defer freeManifestFiles(allocator, received);
            _ = announce(allocator, io, opts.tracker, &room, &hash_hex, 0, 0, "stopped") catch {};
            return try finishGet(allocator, io, opts, received);
        }
    }
    if (try downloadSwarm(allocator, io, peers, opts.token, out_dir, opts.do_resume)) |received| {
        defer freeManifestFiles(allocator, received);
        _ = announce(allocator, io, opts.tracker, &room, &hash_hex, 0, 0, "stopped") catch {};
        return try finishGet(allocator, io, opts, received);
    }
    if (opts.relay_addr) |raddr| {
        warn("connecting via relay {f}...\n", .{raddr});
        const u = try udp.Udp.bind(io, 0);
        const session = try ice.Session.init(io, allocator, u, null);
        session.setRelay(raddr, opts.token);
        try session.register();
        const link = try Link.initIce(allocator, io, session);
        const received = try receiveSingleLink(allocator, link, opts.token, out_dir, opts.do_resume);
        defer freeManifestFiles(allocator, received);
        _ = announce(allocator, io, opts.tracker, &room, &hash_hex, 0, 0, "stopped") catch {};
        return try finishGet(allocator, io, opts, received);
    }
    return error.NoWorkingPeers;
}

fn receiveSingleLink(
    allocator: std.mem.Allocator,
    link: *Link,
    token: [token_len]u8,
    out_dir: Io.Dir,
    do_resume: bool,
) ![]ManifestFile {
    defer link.close();
    const ch = try Channel.initReceiver(allocator, link, token);
    defer ch.deinit();
    var manifest: ?[]ManifestFile = null;
    try receiveSession(allocator, ch, out_dir, .{
        .manifest_only = true,
        .peer_idx = 0,
        .peer_count = 1,
        .skip = &.{},
    }, &manifest, null);
    const files = manifest.?;
    const done = try verifiedChunks(allocator, link.io, out_dir, files, do_resume);
    defer allocator.free(done);
    const skip = try buildSkipList(allocator, done);
    defer allocator.free(skip);
    try prepareParts(allocator, link.io, out_dir, files, do_resume);
    try receiveSession(allocator, ch, out_dir, .{
        .manifest_only = false,
        .peer_idx = 0,
        .peer_count = 1,
        .skip = skip,
    }, &manifest, done);
    try finalizeParts(allocator, link.io, out_dir, files, done);
    return files;
}

fn icePunch(
    allocator: std.mem.Allocator,
    io: Io,
    tracker: []const u8,
    ice_room: []const u8,
    hash_hex: []const u8,
    stun_host: ?[]const u8,
    stun_port: u16,
    extra: ?[6]u8,
) !?*ice.Session {
    const resp = announce(allocator, io, tracker, ice_room, hash_hex, 0, 1, "started") catch return null;
    const all_peers = try resp.compactPeers(allocator);
    defer allocator.free(all_peers);
    var peers: std.ArrayList(Io.net.IpAddress) = .empty;
    defer peers.deinit(allocator);
    if (extra) |c| {
        try peers.append(allocator, .{ .ip4 = .{
            .bytes = c[0..4].*,
            .port = std.mem.readInt(u16, c[4..6], .big),
        } });
    }
    for (all_peers) |p| {
        if (p == .ip4) try peers.append(allocator, p);
    }
    if (peers.items.len == 0) return null;
    const peer_list = peers.items;
    const local = resolveStun(io, stun_host, stun_port) catch |err| {
        warn("STUN unavailable ({s}), ICE disabled\n", .{@errorName(err)});
        return null;
    };
    // Publish our reflexive port so the sender can punch toward us too.
    _ = announce(allocator, io, tracker, ice_room, hash_hex, local.addr.getPort(), 1, "started") catch {};
    const punch = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, ice.flag_punch };
    const targets = peer_list[0..@min(peer_list.len, 5)];
    for (targets) |target| warn("punching ICE candidate {f}...\n", .{target});
    // Keep punching for a few seconds: the sender needs a tracker poll to
    // learn our candidate and start its own checks (full-ICE behaviour).
    // Also learn the sender's actual source address from its punch packets:
    // if its NAT allocates a different port toward us than toward STUN
    // (symmetric NAT), that observed address is the only reachable mapping.
    var observed: ?Io.net.IpAddress = null;
    var buf: [64]u8 = undefined;
    for (0..40) |_| {
        for (targets) |target| {
            local.u.send(&target, &punch) catch {};
        }
        if (local.u.recvTimeout(&buf, 80)) |msg| {
            if (msg.data.len >= 9) {
                observed = msg.from;
                local.u.send(&msg.from, &punch) catch {};
                break;
            }
        } else |_| {}
    }
    if (observed) |src| warn("peer reachable at {f} (NAT mapping learned)\n", .{src});
    return try ice.Session.init(io, allocator, local.u, observed orelse peer_list[0]);
}

// ---------------------------------------------------------------------------
// Smallest runnable check: token parsing/formatting, bencode, manifest, resume.
// ---------------------------------------------------------------------------

test {
    _ = @import("nat.zig");
    _ = @import("dht.zig");
    _ = @import("ice.zig");
    _ = @import("relay.zig");
}

test "token round trip and info hash" {
    const token = [_]u8{0xde} ** token_len;
    var buf: [48]u8 = undefined;
    const code = formatToken(token, null, &buf);
    try std.testing.expectEqualStrings("dededede-dededede-dededede-dededede", code);
    try std.testing.expectEqual(token, (try parseToken("DEDEDEDE-DEDEDEDE-DEDEDEDE-DEDEDEDE")).token);
    try std.testing.expectEqual(infoHashHex(token), infoHashHex((try parseToken(code)).token));

    const cand = [_]u8{ 56, 98, 47, 7, 0xf9, 0x78 };
    const ice_code = formatToken(token, cand, &buf);
    const parsed = try parseToken(ice_code);
    try std.testing.expectEqual(token, parsed.token);
    try std.testing.expectEqual(cand, parsed.ice.?);
}

test "bencode announce parsing" {
    const sample = "d8:completei1e10:incompletei1e8:intervali180e5:peers6:\x7f\x00\x00\x01\x1a\xe1e";
    const a = try parseAnnounce(sample);
    try std.testing.expectEqual(180, a.interval);
    const peers = try a.compactPeers(std.testing.allocator);
    defer std.testing.allocator.free(peers);
    try std.testing.expectEqual(1, peers.len);
    try std.testing.expectEqual([_]u8{ 127, 0, 0, 1 }, peers[0].ip4.bytes);
    try std.testing.expectEqual(6881, peers[0].ip4.port);

    const sample6 = "d8:intervali120e6:peers618:" ++ ("\x00" ** 15) ++ "\x01\x1a\xe1e";
    const b = try parseAnnounce(sample6);
    const peers6 = try b.compactPeers(std.testing.allocator);
    defer std.testing.allocator.free(peers6);
    try std.testing.expectEqual(1, peers6.len);
    try std.testing.expectEqual(6881, peers6[0].ip6.port);
}

test "manifest, chunk mapping, and request round trip" {
    const a = std.testing.allocator;
    const files = [_]ManifestFile{
        .{ .rel = "a/b.txt", .size = 12345 },
        .{ .rel = "c.bin", .size = 67890 },
    };
    const m = try buildManifest(a, &files);
    defer a.free(m);
    const parsed = try parseManifest(a, m);
    defer freeManifestFiles(a, parsed);
    try std.testing.expectEqual(2, parsed.len);
    try std.testing.expectEqualStrings("a/b.txt", parsed[0].rel);
    try std.testing.expectEqual(12345, parsed[0].size);
    try std.testing.expectEqual(3, totalChunks(parsed));
    const c = try chunkAt(parsed, 1);
    try std.testing.expectEqual(1, c.file_idx);
    try std.testing.expectEqual(0, c.offset);
    try std.testing.expectEqual(chunk_len, c.len);
    const req = try encodeRequest(a, .{ .manifest_only = true, .peer_idx = 2, .peer_count = 4, .skip = &.{ 0, 5 } });
    defer a.free(req);
    try std.testing.expectEqual(3, req[0]);
    try std.testing.expectEqual(1, req[1]);
    try std.testing.expect(!safeRelPath("../escape"));
    try std.testing.expect(!safeRelPath("..\\escape"));
    try std.testing.expect(!safeRelPath("a\x00b"));
}
