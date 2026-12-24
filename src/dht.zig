const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const udp = @import("udp.zig");

pub const Peer = struct { ip: [4]u8, port: u16 };

const bootstrap_hosts = [_][]const u8{
    "router.bittorrent.com",
    "dht.transmissionbt.com",
    "router.utorrent.com",
    "dht.libtorrent.org",
};
const bootstrap_port: u16 = 6881;
const max_queries: usize = 48;

fn ip4(bytes: [4]u8, port: u16) Io.net.IpAddress {
    return .{ .ip4 = .{ .bytes = bytes, .port = port } };
}

fn nodeId(token: [16]u8) [20]u8 {
    var digest: [32]u8 = undefined;
    const input = "mwarp-dht-node:" ++ token;
    std.crypto.hash.sha2.Sha256.hash(input[0..], &digest, .{});
    return digest[0..20].*;
}

fn encodeGetPeers(out: []u8, t: [2]u8, id: [20]u8, hash: [20]u8) ![]const u8 {
    var w = std.Io.Writer.fixed(out);
    try w.writeAll("d1:ad2:id20:");
    try w.writeAll(&id);
    try w.writeAll("9:info_hash20:");
    try w.writeAll(&hash);
    try w.writeAll("e1:q9:get_peers1:t2:");
    try w.writeAll(&t);
    try w.writeAll("1:y1:qe");
    return out[0..w.end];
}

fn encodeAnnouncePeer(out: []u8, t: [2]u8, id: [20]u8, hash: [20]u8, token: []const u8) ![]const u8 {
    var w = std.Io.Writer.fixed(out);
    try w.writeAll("d1:ad2:id20:");
    try w.writeAll(&id);
    try w.writeAll("9:info_hash20:");
    try w.writeAll(&hash);
    try w.print("4:porti0e5:token{d}:", .{token.len});
    try w.writeAll(token);
    try w.writeAll("1:implied_porti1ee1:q13:announce_peer1:t2:");
    try w.writeAll(&t);
    try w.writeAll("1:y1:qe");
    return out[0..w.end];
}

pub const Value = union(enum) { int: i64, str: []const u8, container: []const u8 };

fn nextValue(data: []const u8, pos: *usize) error{InvalidBencode}!Value {
    if (pos.* >= data.len) return error.InvalidBencode;
    const c = data[pos.*];
    if (c == 'i') {
        const end = std.mem.indexOfScalarPos(u8, data, pos.* + 1, 'e') orelse return error.InvalidBencode;
        const v = std.fmt.parseInt(i64, data[pos.* + 1 .. end], 10) catch return error.InvalidBencode;
        pos.* = end + 1;
        return .{ .int = v };
    }
    if (std.ascii.isDigit(c)) {
        const colon = std.mem.indexOfScalarPos(u8, data, pos.*, ':') orelse return error.InvalidBencode;
        const len = std.fmt.parseInt(usize, data[pos.*..colon], 10) catch return error.InvalidBencode;
        pos.* = colon + 1;
        if (pos.* + len > data.len) return error.InvalidBencode;
        const s = data[pos.* .. pos.* + len];
        pos.* += len;
        return .{ .str = s };
    }
    return error.InvalidBencode;
}

fn skipContainer(data: []const u8, start: usize) error{InvalidBencode}!usize {
    if (start >= data.len) return error.InvalidBencode;
    if (data[start] == 'l' or data[start] == 'd') {
        var pos = start + 1;
        while (pos < data.len and data[pos] != 'e') {
            if (data[pos] == 'l' or data[pos] == 'd') {
                pos = try skipContainer(data, pos);
            } else {
                _ = try nextValue(data, &pos);
            }
        }
        if (pos >= data.len) return error.InvalidBencode;
        return pos + 1;
    }
    var pos = start;
    _ = try nextValue(data, &pos);
    return pos;
}

pub fn findDictValue(data: []const u8, key: []const u8) ?Value {
    if (data.len == 0 or data[0] != 'd') return null;
    var pos: usize = 1;
    while (pos < data.len and data[pos] != 'e') {
        const k = nextValue(data, &pos) catch return null;
        const kstr = switch (k) {
            .str => |s| s,
            else => return null,
        };
        const vstart = pos;
        const vend = skipContainer(data, vstart) catch return null;
        if (std.mem.eql(u8, kstr, key)) {
            const c = data[vstart];
            if (c == 'i') {
                const end = std.mem.indexOfScalarPos(u8, data, vstart + 1, 'e') orelse return null;
                return .{ .int = std.fmt.parseInt(i64, data[vstart + 1 .. end], 10) catch return null };
            }
            if (std.ascii.isDigit(c)) {
                const colon = std.mem.indexOfScalarPos(u8, data, vstart, ':') orelse return null;
                const len = std.fmt.parseInt(usize, data[vstart..colon], 10) catch return null;
                const s = data[colon + 1 ..][0..len];
                return .{ .str = s };
            }
            return .{ .container = data[vstart..vend] };
        }
        pos = vend;
    }
    return null;
}

fn parseValues(list_value: []const u8, allocator: Allocator) ![]Peer {
    if (list_value.len < 2 or list_value[0] != 'l') return error.InvalidBencode;
    const list_body = list_value[1 .. list_value.len - 1];
    var out: std.ArrayList(Peer) = .empty;
    var pos: usize = 0;
    while (pos < list_body.len) {
        if (list_body[pos] != '6') break;
        const colon = std.mem.indexOfScalarPos(u8, list_body, pos, ':') orelse break;
        if (colon + 1 + 6 > list_body.len) break;
        const p = list_body[colon + 1 ..][0..6];
        try out.append(allocator, .{
            .ip = p[0..4].*,
            .port = std.mem.readInt(u16, p[4..6], .big),
        });
        pos = colon + 7;
    }
    return out.toOwnedSlice(allocator);
}

fn parseNodes(bytes: []const u8, allocator: Allocator) ![]Io.net.IpAddress {
    var out: std.ArrayList(Io.net.IpAddress) = .empty;
    var pos: usize = 0;
    while (pos + 26 <= bytes.len) : (pos += 26) {
        try out.append(allocator, ip4(bytes[pos + 20 ..][0..4].*, std.mem.readInt(u16, bytes[pos + 24 ..][0..2], .big)));
    }
    return out.toOwnedSlice(allocator);
}

fn bootstrapAddrs(io: Io, allocator: Allocator) ![]Io.net.IpAddress {
    var out: std.ArrayList(Io.net.IpAddress) = .empty;
    for (bootstrap_hosts) |host| {
        const resolved = Io.net.IpAddress.resolve(io, host, bootstrap_port) catch continue;
        try out.append(allocator, resolved);
    }
    return out.toOwnedSlice(allocator);
}

fn exchange(u: udp.Udp, dest: Io.net.IpAddress, query: []const u8, txn: [2]u8, buf: []u8) ?[]const u8 {
    u.send(&dest, query) catch return null;
    const deadline = udp.nowMs(u.io) + 1500;
    while (udp.nowMs(u.io) < deadline) {
        const msg = u.recvTimeout(buf, 300) catch continue;
        if (msg.data.len < 6) continue;
        const t = findDictValue(msg.data, "t") orelse continue;
        switch (t) {
            .str => |s| if (std.mem.eql(u8, s, &txn)) return msg.data,
            else => continue,
        }
    }
    return null;
}

fn decodeResponse(resp: []const u8, allocator: Allocator) !struct { peers: []Peer, nodes: []Io.net.IpAddress, token: ?[]u8 } {
    const r_opt = findDictValue(resp, "r") orelse return error.InvalidResponse;
    const body = switch (r_opt) {
        .container => |c| c,
        else => return error.InvalidResponse,
    };
    var peers: []Peer = &.{};
    var nodes: []Io.net.IpAddress = &.{};
    if (findDictValue(body, "values")) |v| {
        if (v == .container) peers = try parseValues(v.container, allocator);
    }
    if (findDictValue(body, "nodes")) |v| {
        if (v == .str) nodes = try parseNodes(v.str, allocator);
    }
    var token: ?[]u8 = null;
    if (findDictValue(body, "token")) |v| {
        if (v == .str) token = try allocator.dupe(u8, v.str);
    }
    return .{ .peers = peers, .nodes = nodes, .token = token };
}

fn freeDecoded(allocator: Allocator, d: anytype) void {
    allocator.free(d.peers);
    allocator.free(d.nodes);
    if (d.token) |t| allocator.free(t);
}

/// Trackerless peer lookup via BEP 5 get_peers, bounded by max_queries.
pub fn getPeers(io: Io, allocator: Allocator, info_hash: [20]u8, port: u16) ![]Peer {
    const u = try udp.Udp.bind(io, port);
    defer u.close();
    const id = nodeId(info_hash[0..16].*);
    var queue: std.ArrayList(Io.net.IpAddress) = .empty;
    defer queue.deinit(allocator);
    var visited: std.ArrayList([4]u8) = .empty;
    defer visited.deinit(allocator);
    var found: std.ArrayList(Peer) = .empty;
    errdefer found.deinit(allocator);
    const seeds = try bootstrapAddrs(io, allocator);
    defer allocator.free(seeds);
    for (seeds) |s| try queue.append(allocator, s);

    var qbuf: [256]u8 = undefined;
    var rbuf: [4096]u8 = undefined;
    var txn: u16 = 1;
    var queries: usize = 0;
    while (queries < max_queries and queue.items.len > 0) : (queries += 1) {
        const dest = queue.pop().?;
        const bytes = switch (dest) {
            .ip4 => |a| a.bytes,
            else => continue,
        };
        var seen = false;
        for (visited.items) |v| {
            if (std.mem.eql(u8, &v, &bytes)) {
                seen = true;
                break;
            }
        }
        if (seen) continue;
        try visited.append(allocator, bytes);
        const t = [_]u8{ @intCast(txn >> 8), @intCast(txn & 0xff) };
        txn += 1;
        const query = try encodeGetPeers(&qbuf, t, id, info_hash);
        const resp = exchange(u, dest, query, t, &rbuf) orelse continue;
        const d = decodeResponse(resp, allocator) catch continue;
        defer freeDecoded(allocator, d);
        for (d.peers) |p| {
            if (p.port == 0) continue;
            try found.append(allocator, p);
        }
        for (d.nodes) |n| {
            if (n.getPort() != 0) try queue.append(allocator, n);
        }
        if (found.items.len > 0) break;
    }
    return found.toOwnedSlice(allocator);
}

/// BEP 5 announce_peer using implied_port (UDP socket bound to the data port).
pub fn announce(io: Io, allocator: Allocator, info_hash: [20]u8, port: u16) !void {
    const u = try udp.Udp.bind(io, port);
    defer u.close();
    const id = nodeId(info_hash[0..16].*);
    const seeds = try bootstrapAddrs(io, allocator);
    defer allocator.free(seeds);
    var qbuf: [256]u8 = undefined;
    var rbuf: [4096]u8 = undefined;
    for (seeds) |dest| {
        const t1 = [_]u8{ 0x01, 0x01 };
        const q = try encodeGetPeers(&qbuf, t1, id, info_hash);
        const resp = exchange(u, dest, q, t1, &rbuf) orelse continue;
        const d = decodeResponse(resp, allocator) catch continue;
        const tok = d.token orelse {
            freeDecoded(allocator, d);
            continue;
        };
        defer allocator.free(tok);
        allocator.free(d.peers);
        allocator.free(d.nodes);
        const t2 = [_]u8{ 0x01, 0x02 };
        const ann = try encodeAnnouncePeer(&qbuf, t2, id, info_hash, tok);
        _ = exchange(u, dest, ann, t2, &rbuf);
        return;
    }
    return error.DhtUnavailable;
}

test "encode/get_peers and decode compact peers/nodes" {
    const t = [_]u8{ 0x12, 0x34 };
    const id = [_]u8{0x01} ** 20;
    const hash = [_]u8{0x02} ** 20;
    var buf: [256]u8 = undefined;
    const q = try encodeGetPeers(&buf, t, id, hash);
    try std.testing.expect(std.mem.startsWith(u8, q, "d1:ad2:id20:"));
    try std.testing.expect(std.mem.indexOf(u8, q, "9:info_hash20:") != null);

    var fixture: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&fixture);
    try w.writeAll("d1:rd2:id20:000000000000000000005:token3:abc6:valuesl6:");
    try w.writeAll("\x7f\x00\x00\x01\x1a\xe1");
    try w.writeAll("e5:nodes26:00000000000000000000");
    try w.writeAll("\x7f\x00\x00\x02\x1a\xe1");
    try w.writeAll("e1:t2:\x12\x341:y1:re");
    const resp = fixture[0..w.end];
    const d = try decodeResponse(resp, std.testing.allocator);
    defer freeDecoded(std.testing.allocator, d);
    try std.testing.expectEqual(1, d.peers.len);
    try std.testing.expectEqual([_]u8{ 127, 0, 0, 1 }, d.peers[0].ip);
    try std.testing.expectEqual(6881, d.peers[0].port);
    try std.testing.expectEqual(1, d.nodes.len);
    try std.testing.expectEqual([_]u8{ 127, 0, 0, 2 }, switch (d.nodes[0]) {
        .ip4 => |a| a.bytes,
        else => unreachable,
    });
    try std.testing.expectEqualStrings("abc", d.token.?);
}
