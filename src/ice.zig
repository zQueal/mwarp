const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const udp = @import("udp.zig");
const relay = @import("relay.zig");

const mtu_payload: usize = 1400;
const window: usize = 4096;
const reorder_size: usize = 4096;
const max_wait_ms: i64 = 15000;

const flag_ack: u8 = 1;
const flag_fin: u8 = 2;
pub const flag_punch: u8 = 4;

fn ip4(bytes: [4]u8, port: u16) Io.net.IpAddress {
    return .{ .ip4 = .{ .bytes = bytes, .port = port } };
}

// ---------------------------------------------------------------------------
// STUN Binding Request (RFC 5389), XOR-MAPPED-ADDRESS / MAPPED-ADDRESS.
// ---------------------------------------------------------------------------

const MappedAddr = struct { ip: [4]u8, port: u16 };

fn parseXorMappedAddress(resp: []const u8) ?MappedAddr {
    if (resp.len < 20) return null;
    const type_field = std.mem.readInt(u16, resp[0..2], .big);
    if (type_field != 0x0101) return null;
    if (std.mem.readInt(u32, resp[4..8], .big) != 0x2112A442) return null;
    const msg_len = std.mem.readInt(u16, resp[2..4], .big);
    if (msg_len + 20 > resp.len) return null;
    var pos: usize = 20;
    const end = 20 + msg_len;
    while (pos + 4 <= end) {
        const attr_type = std.mem.readInt(u16, resp[pos..][0..2], .big);
        const attr_len = std.mem.readInt(u16, resp[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + attr_len > end) return null;
        const val = resp[pos .. pos + attr_len];
        pos += attr_len + (4 - attr_len % 4) % 4;
        if (attr_type == 0x0020 and attr_len >= 8 and val[1] == 0x01) {
            const port = std.mem.readInt(u16, val[2..4], .big) ^ 0x2112;
            var out: [4]u8 = undefined;
            // XOR with the big-endian magic cookie 0x2112A442 (RFC 5389).
            for (0..4) |i| out[i] = val[4 + i] ^ "\x21\x12\xa4\x42"[i];
            return .{ .ip = out, .port = port };
        }
        if (attr_type == 0x0001 and attr_len >= 8 and val[1] == 0x01) {
            return .{
                .ip = val[4..8].*,
                .port = std.mem.readInt(u16, val[2..4], .big),
            };
        }
    }
    return null;
}

pub const StunResult = struct { addr: Io.net.IpAddress, u: udp.Udp, symmetric: bool = false };

pub fn stunReflexive(io: Io, stun_host: []const u8, stun_port: u16) !StunResult {
    const server = try Io.net.IpAddress.resolve(io, stun_host, stun_port);
    return try stunFrom(io, server);
}

pub const default_stun_servers = [_][]const u8{
    // DNS-free IPs from the always-online-stun public list; mixed ports and
    // providers so a blocked UDP port or host does not disable ICE entirely.
    "74.125.250.129:19302", // stun.l.google.com
    "162.159.207.0:3478", // stun.cloudflare.com
    "46.225.95.169:443", // stun.nextcloud.com (firewall-friendly port)
    "143.198.60.79:3478", // stun.signalwire.com
    "176.31.202.28:3478", // stun.linphone.org
    "192.76.120.66:3478", // stun.telnyx.com
    "34.74.124.204:3478", // stun.moonlight-stream.org
    "212.227.67.33:3478", // stun.gmx.net
    "212.227.67.34:3478", // stun.1und1.de
    "207.38.82.134:3478", // stun.epygi.com
    "51.15.210.80:3478", // stun.framasoft.org
    "217.0.0.249:3478", // stun.t-online.de
    "78.111.72.53:3478", // stun.simlar.org
    "81.187.30.115:3478", // stun.aa.net.uk
    "140.82.11.253:3478", // stun.nanocosmos.de
    "142.93.228.31:3478", // relay.webwormhole.io
    "185.39.86.17:3478", // stun.rockenstein.de
    "204.197.144.2:3478", // stun.labs.net
};

fn parseIpPort(spec: []const u8) Io.net.IpAddress {
    const idx = std.mem.lastIndexOfScalar(u8, spec, ':').?;
    const port = std.fmt.parseInt(u16, spec[idx + 1 ..], 10) catch unreachable;
    return ip4((Io.net.Ip4Address.parse(spec[0..idx], 0) catch unreachable).bytes, port);
}

fn reflexiveFromSocket(io: Io, u: udp.Udp, server: Io.net.IpAddress) !MappedAddr {
    var req = [_]u8{ 0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42 } ++ ([_]u8{0} ** 12);
    io.random(req[8..20]);
    var buf: [512]u8 = undefined;
    for (0..2) |_| {
        try u.send(&server, &req);
        if (u.recvTimeout(&buf, 400)) |msg| {
            if (parseXorMappedAddress(msg.data)) |m| return m;
        } else |err| {
            if (err != error.Timeout) return err;
        }
    }
    return error.StunFailed;
}

pub fn stunReflexiveDefault(io: Io) !StunResult {
    for (default_stun_servers, 0..) |spec, i| {
        const u = try udp.Udp.bind(io, 0);
        const first = reflexiveFromSocket(io, u, parseIpPort(spec)) catch |err| {
            std.debug.print("STUN {s}: {s}\n", .{ spec, @errorName(err) });
            u.close();
            continue;
        };
        var symmetric = false;
        if (i + 1 < default_stun_servers.len) {
            if (reflexiveFromSocket(io, u, parseIpPort(default_stun_servers[i + 1]))) |second| {
                symmetric = second.port != first.port;
            } else |_| {}
        }
        return .{ .addr = ip4(first.ip, first.port), .u = u, .symmetric = symmetric };
    }
    return error.StunFailed;
}

fn stunFrom(io: Io, server: Io.net.IpAddress) !StunResult {
    const u = try udp.Udp.bind(io, 0);
    errdefer u.close();
    const mapped = try reflexiveFromSocket(io, u, server);
    return .{ .addr = ip4(mapped.ip, mapped.port), .u = u };
}

// ---------------------------------------------------------------------------
// Minimal reliable ordered byte stream over UDP (selective repeat, window 16).
// ---------------------------------------------------------------------------

const Slot = struct {
    seq: u32 = 0,
    len: u16 = 0,
    data: [mtu_payload]u8 = undefined,
    sent_ms: i64 = 0,
    acked: bool = true,
    retransmitted: bool = false,
};

pub const Session = struct {
    io: Io,
    allocator: Allocator,
    u: udp.Udp,
    peer: ?Io.net.IpAddress,

    send_base: u32 = 0,
    next_seq: u32 = 0,
    slots: [window]Slot = undefined,
    recv_expected: u32 = 0,
    reorder: [reorder_size]?[]u8 = [_]?[]u8{null} ** reorder_size,
    reorder_seqs: [reorder_size]u32 = [_]u32{0} ** reorder_size,
    pending: std.ArrayList(u8) = .empty,
    recv_buf: [2048]u8 = undefined,
    fin_recv: bool = false,
    last_progress_ms: i64 = 0,
    relay_addr: ?Io.net.IpAddress = null,
    relay_token: [16]u8 = undefined,
    paired: bool = false,
    ack_pending: u32 = 0,
    srtt_ms: i64 = 150,
    rto_ms: i64 = 300,
    cwnd: u32 = 32,
    ssthresh: u32 = window,
    dup_acks: u8 = 0,
    last_backoff_ms: i64 = 0,

    pub fn init(io: Io, allocator: Allocator, u: udp.Udp, peer: ?Io.net.IpAddress) !*Session {
        const s = try allocator.create(Session);
        s.* = .{ .io = io, .allocator = allocator, .u = u, .peer = peer, .last_progress_ms = udp.nowMs(io) };
        errdefer allocator.destroy(s);
        for (&s.slots) |*slot| slot.* = .{};
        return s;
    }

    pub fn deinit(self: *Session) void {
        for (self.reorder) |maybe| {
            if (maybe) |data| self.allocator.free(data);
        }
        self.pending.deinit(self.allocator);
        self.u.close();
        self.allocator.destroy(self);
    }

    pub fn setRelay(self: *Session, addr: Io.net.IpAddress, token: [16]u8) void {
        self.relay_addr = addr;
        self.relay_token = token;
        self.peer = addr;
    }

    pub fn register(self: *Session) !void {
        const addr = self.relay_addr orelse return error.NoRelay;
        const pkt = try relay.encode(self.allocator, relay.pkt_register, self.relay_token, &.{});
        defer self.allocator.free(pkt);
        try self.u.send(&addr, pkt);
    }

    fn encodeHeader(out: *[9]u8, seq: u32, ack: u32, flags: u8) void {
        std.mem.writeInt(u32, out[0..4], seq, .big);
        std.mem.writeInt(u32, out[4..8], ack, .big);
        out[8] = flags;
    }

    fn decodeHeader(data: []const u8) ?struct { seq: u32, ack: u32, flags: u8, payload: []const u8 } {
        if (data.len < 9) return null;
        return .{
            .seq = std.mem.readInt(u32, data[0..4], .big),
            .ack = std.mem.readInt(u32, data[4..8], .big),
            .flags = data[8],
            .payload = data[9..],
        };
    }

    fn sendPacket(self: *Session, seq: u32, flags: u8, payload: []const u8) !void {
        const peer = self.peer orelse return error.NoPeer;
        var header: [9]u8 = undefined;
        encodeHeader(&header, seq, self.recv_expected, flags);
        var pkt: std.ArrayList(u8) = .empty;
        defer pkt.deinit(self.allocator);
        if (self.relay_addr != null) {
            const wrapped = try relay.encode(self.allocator, relay.pkt_data, self.relay_token, &.{});
            defer self.allocator.free(wrapped);
            try pkt.appendSlice(self.allocator, wrapped);
        }
        try pkt.appendSlice(self.allocator, &header);
        try pkt.appendSlice(self.allocator, payload);
        try self.u.send(&peer, pkt.items);
    }

    fn onAck(self: *Session, ack: u32) !void {
        const before = self.send_base;
        const now = udp.nowMs(self.io);
        if (ack == self.send_base and self.send_base != self.next_seq) {
            self.dup_acks += 1;
            if (self.dup_acks >= 3) {
                // The receiver kept asking for the same next sequence while
                // later packets arrived: retransmit the gap immediately.
                const slot = &self.slots[self.send_base % window];
                if (!slot.acked) {
                    try self.sendPacket(slot.seq, 0, slot.data[0..slot.len]);
                    slot.sent_ms = now;
                    slot.retransmitted = true;
                }
                self.dup_acks = 0;
            }
        } else if (seqBefore(self.send_base, ack)) {
            self.dup_acks = 0;
        }
        var sample_sum: i64 = 0;
        var sample_count: i64 = 0;
        var newly_acked: u32 = 0;
        var idx = self.send_base;
        while (idx != self.next_seq) : (idx +%= 1) {
            // ack is the receiver's next expected sequence: everything before
            // it arrived, but idx == ack may still be unsent or in flight.
            if (seqBefore(idx, ack)) {
                const slot = &self.slots[idx % window];
                if (!slot.acked) {
                    slot.acked = true;
                    newly_acked += 1;
                    if (slot.sent_ms != 0 and !slot.retransmitted) {
                        const sample = now - slot.sent_ms;
                        if (sample > 0 and sample < 5000) {
                            sample_sum += sample;
                            sample_count += 1;
                        }
                    }
                }
            }
        }
        if (sample_count > 0) {
            self.srtt_ms = @divTrunc(self.srtt_ms * 7 + @divTrunc(sample_sum, sample_count), 8);
            self.rto_ms = std.math.clamp(self.srtt_ms * 2 + 50, 100, 2000);
        }
        if (newly_acked > 0) {
            if (self.cwnd < self.ssthresh) {
                self.cwnd = @min(@as(u32, window), self.cwnd + newly_acked);
            } else {
                self.cwnd = @min(@as(u32, window), self.cwnd + 1);
            }
        }
        while (self.send_base != self.next_seq and self.slots[self.send_base % window].acked) {
            self.send_base +%= 1;
        }
        if (self.send_base != before) self.last_progress_ms = now;
    }

    fn sendAck(self: *Session, force: bool) !void {
        self.ack_pending += 1;
        if (force or self.ack_pending >= 16) {
            self.ack_pending = 0;
            try self.sendPacket(0, flag_ack, &.{});
        }
    }

    fn pump(self: *Session, wait_ms: u64) !void {
        if (self.send_base != self.next_seq) try self.retransmit();
        const deadline = udp.nowMs(self.io) + @as(i64, @intCast(wait_ms));
        var got_any = false;
        var current: ?udp.Message = null;
        while (true) {
            if (current == null) {
                if (got_any) {
                    current = self.u.recvNow(&self.recv_buf) catch |err| switch (err) {
                        error.WouldBlock => break,
                        else => return err,
                    };
                } else {
                    while (udp.nowMs(self.io) < deadline) {
                        const remaining = @max(@as(i64, 1), deadline - udp.nowMs(self.io));
                        if (self.u.recvTimeout(&self.recv_buf, @intCast(remaining))) |m| {
                            current = m;
                            break;
                        } else |err| switch (err) {
                            error.Timeout => break,
                            else => return err,
                        }
                    }
                    if (current == null) break;
                }
            }
            const msg = current.?;
            current = null;
            got_any = true;
            var wire: []const u8 = msg.data;
            if (self.relay_addr != null) {
                const rp = relay.parsePacket(msg.data) orelse continue;
                if (!std.mem.eql(u8, &rp.token, &self.relay_token)) continue;
                if (rp.kind == relay.pkt_paired) {
                    self.peer = self.relay_addr;
                    self.paired = true;
                    continue;
                }
                if (rp.kind != relay.pkt_data) continue;
                wire = rp.payload;
                self.peer = self.relay_addr;
            }
            if (self.relay_addr == null) {
                if (self.peer == null or (self.send_base == 0 and self.recv_expected == 0 and !self.peer.?.eql(&msg.from))) {
                    self.peer = msg.from;
                }
            }
            const h = decodeHeader(wire) orelse continue;
            if ((h.flags & flag_punch) != 0) continue;
            if ((h.flags & flag_ack) == 0) self.last_progress_ms = udp.nowMs(self.io);
            const peer = self.peer.?;
            if (self.relay_addr != null or msg.from.eql(&peer)) try self.onAck(h.ack);
            if ((h.flags & flag_ack) != 0) continue;
            if (h.seq == self.recv_expected) {
                try self.pending.appendSlice(self.allocator, h.payload);
                self.recv_expected +%= 1;
                self.last_progress_ms = udp.nowMs(self.io);
                if ((h.flags & flag_fin) != 0) self.fin_recv = true;
                try self.sendAck((h.flags & flag_fin) != 0);
                // Drain buffered out-of-order segments.
                while (true) {
                    const slot_idx = self.recv_expected % reorder_size;
                    const data = self.reorder[slot_idx] orelse break;
                    if (self.reorder_seqs[slot_idx] != self.recv_expected) break;
                    self.reorder[slot_idx] = null;
                    try self.pending.appendSlice(self.allocator, data);
                    self.allocator.free(data);
                    self.recv_expected +%= 1;
                    self.last_progress_ms = udp.nowMs(self.io);
                    try self.sendAck(false);
                }
            } else if (seqBefore(self.recv_expected, h.seq) and h.seq -% self.recv_expected < reorder_size) {
                const idx = h.seq % reorder_size;
                if (self.reorder[idx]) |old| self.allocator.free(old);
                self.reorder[idx] = try self.allocator.dupe(u8, h.payload);
                self.reorder_seqs[idx] = h.seq;
                try self.sendAck(true);
            } else {
                try self.sendAck(true);
            }
        }
        if (self.ack_pending > 0) {
            self.ack_pending = 0;
            try self.sendPacket(0, flag_ack, &.{});
        }
    }

    /// Learns the peer address from a NAT punch datagram without touching
    /// sequence state; the encrypted handshake follows on this session.
    pub fn waitForPeer(self: *Session, wait_ms: u64) !void {
        if (self.relay_addr != null) {
            try self.register();
            const deadline = udp.nowMs(self.io) + @as(i64, @intCast(wait_ms));
            while (udp.nowMs(self.io) < deadline) {
                try self.pump(200);
                if (self.paired) return;
            }
            return error.Timeout;
        }
        var buf: [128]u8 = undefined;
        const deadline = udp.nowMs(self.io) + @as(i64, @intCast(wait_ms));
        while (udp.nowMs(self.io) < deadline) {
            const msg = self.u.recvTimeout(&buf, @intCast(@max(@as(i64, 1), deadline - udp.nowMs(self.io)))) catch |err| switch (err) {
                error.Timeout => break,
                else => return err,
            };
            if (decodeHeader(msg.data)) |h| {
                if (h.flags == flag_punch) {
                    self.peer = msg.from;
                    self.last_progress_ms = udp.nowMs(self.io);
                    return;
                }
            }
        }
        return error.Timeout;
    }

    fn retransmit(self: *Session) !void {
        const t = udp.nowMs(self.io);
        var idx = self.send_base;
        var timed_out = false;
        while (idx != self.next_seq) : (idx +%= 1) {
            const slot = &self.slots[idx % window];
            if (!slot.acked and (slot.sent_ms == 0 or t - slot.sent_ms >= self.rto_ms)) {
                if (slot.sent_ms != 0) {
                    slot.retransmitted = true;
                    timed_out = true;
                }
                try self.sendPacket(slot.seq, 0, slot.data[0..slot.len]);
                slot.sent_ms = t;
            }
        }
        if (timed_out) {
            if (t - self.last_backoff_ms >= self.rto_ms) {
                self.ssthresh = @max(@as(u32, 32), self.cwnd / 2);
                self.cwnd = self.ssthresh;
                self.last_backoff_ms = t;
            }
        }
    }

    pub fn writeAll(self: *Session, data: []const u8) !void {
        return self.writeParts(&.{data});
    }

    /// Copies several buffers into the reliable send window as one contiguous
    /// stream and returns once queued. `finish` waits for delivery. This lets
    /// the application queue multiple encrypted frames instead of paying one
    /// round trip per frame.
    pub fn writeParts(self: *Session, parts: []const []const u8) !void {
        var remaining_bytes: usize = 0;
        for (parts) |p| remaining_bytes += p.len;
        var pi: usize = 0;
        var poff: usize = 0;
        while (remaining_bytes > 0) {
            while (remaining_bytes > 0 and self.next_seq -% self.send_base < @min(@as(u32, window), self.cwnd)) {
                while (poff == parts[pi].len) {
                    pi += 1;
                    poff = 0;
                }
                const src = parts[pi][poff..];
                const n = @min(mtu_payload, src.len);
                const slot = &self.slots[self.next_seq % window];
                slot.seq = self.next_seq;
                slot.len = @intCast(n);
                @memcpy(slot.data[0..n], src[0..n]);
                slot.sent_ms = 0;
                slot.acked = false;
                slot.retransmitted = false;
                self.next_seq +%= 1;
                poff += n;
                remaining_bytes -= n;
            }
            try self.retransmit();
            if (remaining_bytes == 0) return;
            if (udp.nowMs(self.io) - self.last_progress_ms > max_wait_ms) return error.UdpTransferTimeout;
            try self.pump(4);
        }
    }

    pub fn readAll(self: *Session, out: []u8) !void {
        var rest = out;
        while (rest.len > 0) {
            if (self.pending.items.len > 0) {
                const n = @min(rest.len, self.pending.items.len);
                @memcpy(rest[0..n], self.pending.items[0..n]);
                const left = self.pending.items.len - n;
                std.mem.copyForwards(u8, self.pending.items[0..left], self.pending.items[n..]);
                self.pending.shrinkRetainingCapacity(left);
                rest = rest[n..];
                continue;
            }
            if (self.fin_recv) return error.EndOfStream;
            if (udp.nowMs(self.io) - self.last_progress_ms > max_wait_ms) return error.UdpTransferTimeout;
            try self.pump(50);
        }
    }

    pub fn finish(self: *Session) !void {
        while (self.send_base != self.next_seq) {
            if (udp.nowMs(self.io) - self.last_progress_ms > max_wait_ms) return error.UdpTransferTimeout;
            try self.retransmit();
            try self.pump(40);
        }
        try self.sendPacket(self.next_seq, flag_fin, &.{});
        self.next_seq +%= 1;
    }
};

fn seqBefore(a: u32, b: u32) bool {
    return @as(i32, @bitCast(a -% b)) < 0;
}

test "parse STUN XOR-MAPPED-ADDRESS" {
    var resp = [_]u8{ 0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42 } ++ ([_]u8{0} ** 24);
    std.mem.writeInt(u16, resp[20..22], 0x0020, .big);
    std.mem.writeInt(u16, resp[22..24], 8, .big);
    resp[24] = 0;
    resp[25] = 0x01;
    std.mem.writeInt(u16, resp[26..28], 0x1a51 ^ 0x2112, .big); // 6741
    const ip = [_]u8{ 203, 0, 113, 5 };
    for (0..4) |i| resp[28 + i] = ip[i] ^ "\x21\x12\xa4\x42"[i];
    const m = parseXorMappedAddress(&resp).?;
    try std.testing.expectEqual(6737, m.port);
    try std.testing.expectEqual(ip, m.ip);
}

test "cumulative ACK never acknowledges the next expected packet" {
    const a = std.testing.allocator;
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const u = try udp.Udp.bind(io, 0);
    const s = try Session.init(io, a, u, null);
    defer s.deinit();

    s.next_seq = 3;
    s.slots[0].acked = false;
    s.slots[0].sent_ms = 1;
    s.slots[1].acked = false;
    s.slots[1].sent_ms = 0; // created locally, never sent
    s.slots[2].acked = false;
    s.slots[2].sent_ms = 1;

    try s.onAck(1); // packet 0 arrived; packets 1 and 2 did not
    try std.testing.expect(s.slots[0].acked);
    try std.testing.expect(!s.slots[1].acked);
    try std.testing.expect(!s.slots[2].acked);
    try std.testing.expectEqual(@as(u32, 1), s.send_base);

    try s.onAck(2); // packet 1 arrived later
    try std.testing.expect(s.slots[1].acked);
    try std.testing.expect(!s.slots[2].acked);
    try std.testing.expectEqual(@as(u32, 2), s.send_base);
}

test "three duplicate ACKs fast-retransmit the missing sequence" {
    const a = std.testing.allocator;
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const ua = try udp.Udp.bind(io, 0);
    const ub = try udp.Udp.bind(io, 0);
    defer ub.close();
    const s = try Session.init(io, a, ua, ip4(.{ 127, 0, 0, 1 }, ub.getPort()));
    defer s.deinit();

    s.next_seq = 1;
    s.slots[0].seq = 0;
    s.slots[0].len = 4;
    @memcpy(s.slots[0].data[0..4], "test");
    s.slots[0].acked = false;
    s.slots[0].sent_ms = udp.nowMs(io);
    try s.onAck(0);
    try s.onAck(0);
    try s.onAck(0);

    var buf: [64]u8 = undefined;
    const msg = try ub.recvTimeout(&buf, 1000);
    const h = Session.decodeHeader(msg.data).?;
    try std.testing.expectEqual(@as(u32, 0), h.seq);
    try std.testing.expectEqualStrings("test", h.payload);
}

const LoopbackCtx = struct {
    io: Io,
    allocator: std.mem.Allocator,
    reader: *Session,
    writer: *Session,
    payload: []u8,
    err: ?anyerror = null,
};

fn loopbackReader(ctx: *LoopbackCtx) void {
    const got = ctx.allocator.alloc(u8, ctx.payload.len) catch |e| {
        ctx.err = e;
        return;
    };
    defer ctx.allocator.free(got);
    ctx.reader.readAll(got) catch |e| {
        ctx.err = e;
        return;
    };
    if (!std.mem.eql(u8, got, ctx.payload)) ctx.err = error.DataMismatch;
}

test "reliable UDP stream over loopback" {
    const a = std.testing.allocator;
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const ua = try udp.Udp.bind(io, 0);
    const ub = try udp.Udp.bind(io, 0);
    const port_a = ua.getPort();
    const port_b = ub.getPort();
    const peer_a = ip4(.{ 127, 0, 0, 1 }, port_a);
    const peer_b = ip4(.{ 127, 0, 0, 1 }, port_b);
    const sa = try Session.init(io, a, ua, peer_b);
    defer sa.deinit();
    const sb = try Session.init(io, a, ub, peer_a);
    defer sb.deinit();
    const payload = try a.alloc(u8, 100 * 1024);
    defer a.free(payload);
    for (payload, 0..) |*b, i| b.* = @intCast(i % 251);
    var ctx = LoopbackCtx{ .io = io, .allocator = a, .reader = sb, .writer = sa, .payload = payload };
    const t = try std.Thread.spawn(.{}, loopbackReader, .{&ctx});
    try sa.writeAll(payload);
    try sa.finish();
    t.join();
    try std.testing.expectEqual(@as(?anyerror, null), ctx.err);
}
