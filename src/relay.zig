const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const udp = @import("udp.zig");

pub const pkt_register: u8 = 1;
pub const pkt_data: u8 = 2;
pub const pkt_paired: u8 = 3;
pub const pkt_keepalive: u8 = 4;

pub const session_ttl_ms: i64 = 5 * 60 * 1000;
pub const default_port: u16 = 9348;
pub const max_sessions: usize = 10_000;

pub const Packet = struct { kind: u8, token: [16]u8, payload: []const u8 };

pub fn parsePacket(data: []const u8) ?Packet {
    if (data.len < 17) return null;
    return .{ .kind = data[0], .token = data[1..17].*, .payload = data[17..] };
}

pub fn encode(allocator: Allocator, kind: u8, token: [16]u8, payload: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, 17 + payload.len);
    out[0] = kind;
    @memcpy(out[1..17], &token);
    @memcpy(out[17..], payload);
    return out;
}

const Peer = struct { addr: Io.net.IpAddress, seen_ms: i64 };
const Session = struct { peers: [2]?Peer = .{ null, null } };

fn addrBytes(addr: Io.net.IpAddress) [6]u8 {
    const a = addr.ip4;
    var out: [6]u8 = undefined;
    out[0..4].* = a.bytes;
    std.mem.writeInt(u16, out[4..6], a.port, .big);
    return out;
}

fn upsert(s: *Session, addr: Io.net.IpAddress, now: i64) !usize {
    for (s.peers, 0..) |maybe, i| {
        if (maybe) |p| {
            if (p.addr.eql(&addr)) {
                s.peers[i] = .{ .addr = addr, .seen_ms = now };
                return i;
            }
        }
    }
    for (&s.peers, 0..) |*slot, i| {
        if (slot.* == null) {
            slot.* = .{ .addr = addr, .seen_ms = now };
            return i;
        }
    }
    const older: usize = if (s.peers[0].?.seen_ms <= s.peers[1].?.seen_ms) 0 else 1;
    s.peers[older] = .{ .addr = addr, .seen_ms = now };
    return older;
}

/// Minimal TURN-like UDP relay: pairs two clients sharing a token and forwards
/// encrypted datagrams between them. Never sees plaintext or keys.
pub fn run(io: Io, allocator: Allocator, port: u16) !void {
    const u = try udp.Udp.bind(io, port);
    defer u.close();
    var sessions = std.AutoHashMap([16]u8, Session).init(allocator);
    defer sessions.deinit();

    var buf: [4096]u8 = undefined;
    var last_cleanup = udp.nowMs(io);
    warn("relay listening on UDP port {d}\n", .{u.getPort()});
    while (true) {
        const msg = u.recvTimeout(&buf, 200) catch |err| switch (err) {
            error.Timeout => {
                const now = udp.nowMs(io);
                if (now - last_cleanup >= 30_000) {
                    cleanup(&sessions, now);
                    last_cleanup = now;
                }
                continue;
            },
            else => return err,
        };
        const now = udp.nowMs(io);
        const p = parsePacket(msg.data) orelse continue;
        const entry = try sessions.getOrPut(p.token);
        if (!entry.found_existing) entry.value_ptr.* = .{};
        if (sessions.count() > max_sessions) {
            cleanup(&sessions, now);
            if (sessions.count() > max_sessions) {
                var it = sessions.iterator();
                if (it.next()) |old| _ = sessions.remove(old.key_ptr.*);
            }
        }
        const slot = try upsert(entry.value_ptr, msg.from, now);
        const other = entry.value_ptr.peers[1 - slot] orelse continue;

        switch (p.kind) {
            pkt_register, pkt_keepalive => {
                const a = entry.value_ptr.peers[0].?;
                const b = entry.value_ptr.peers[1].?;
                const to_a = addrBytes(b.addr);
                const to_b = addrBytes(a.addr);
                const reply_a = try encode(allocator, pkt_paired, p.token, &to_a);
                defer allocator.free(reply_a);
                const reply_b = try encode(allocator, pkt_paired, p.token, &to_b);
                defer allocator.free(reply_b);
                u.send(&a.addr, reply_a) catch {};
                u.send(&b.addr, reply_b) catch {};
            },
            pkt_data => {
                const fwd = try encode(allocator, pkt_data, p.token, p.payload);
                defer allocator.free(fwd);
                u.send(&other.addr, fwd) catch {};
            },
            else => {},
        }
    }
}

fn cleanup(sessions: *std.AutoHashMap([16]u8, Session), now: i64) void {
    var it = sessions.iterator();
    while (it.next()) |entry| {
        var expired = true;
        for (entry.value_ptr.peers) |maybe| {
            if (maybe) |p| {
                if (now - p.seen_ms < session_ttl_ms) expired = false;
            }
        }
        if (expired) _ = sessions.remove(entry.key_ptr.*);
    }
}

fn warn(comptime fmt: []const u8, args: anytype) void {
    std.debug.print(fmt, args);
}

test "relay packet encode/parse and session pairing" {
    const a = std.testing.allocator;
    const token = [_]u8{0xab} ** 16;
    const pkt = try encode(a, pkt_register, token, "hi");
    defer a.free(pkt);
    const parsed = parsePacket(pkt).?;
    try std.testing.expectEqual(pkt_register, parsed.kind);
    try std.testing.expectEqual(token, parsed.token);
    try std.testing.expectEqualStrings("hi", parsed.payload);

    var s = Session{};
    const addr_a = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 1, 2, 3, 4 }, .port = 1111 } };
    const addr_b = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 5, 6, 7, 8 }, .port = 2222 } };
    try std.testing.expectEqual(0, try upsert(&s, addr_a, 100));
    try std.testing.expectEqual(0, try upsert(&s, addr_a, 200));
    try std.testing.expectEqual(1, try upsert(&s, addr_b, 200));
    try std.testing.expectEqual([_]u8{ 5, 6, 7, 8, 0x08, 0xae }, addrBytes(addr_b));
}
