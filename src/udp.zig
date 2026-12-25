const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

pub const Message = struct { from: Io.net.IpAddress, data: []u8 };

pub fn nowMs(io: Io) i64 {
    return Io.Timestamp.now(io, .real).toMilliseconds();
}

fn ip4(bytes: [4]u8, port: u16) Io.net.IpAddress {
    return .{ .ip4 = .{ .bytes = bytes, .port = port } };
}

const SockAddrIn = extern struct {
    family: u16,
    port: u16,
    addr: [4]u8,
    zero: [8]u8 = @splat(0),
};

const FdSet = extern struct {
    count: u32 = 0,
    array: [64]usize = @splat(0),
};
const TimeVal = extern struct {
    sec: c_long,
    usec: c_long,
};
const WsaData = extern struct {
    w_version: u16,
    w_high_version: u16,
    sz_description: [257]u8,
    sz_system_status: [129]u8,
    i_max_sockets: u16,
    i_max_udp_dg: u16,
    lp_vendor_info: ?*anyopaque,
};

const ws2 = struct {
    extern "ws2_32" fn WSAStartup(version: u16, data: *WsaData) callconv(.winapi) c_int;
    extern "ws2_32" fn WSAGetLastError() callconv(.winapi) c_int;
    extern "ws2_32" fn ioctlsocket(s: usize, cmd: u32, argp: *u32) callconv(.winapi) c_int;
    extern "ws2_32" fn select(nfds: c_int, r: ?*FdSet, w: ?*FdSet, e: ?*FdSet, t: ?*const TimeVal) callconv(.winapi) c_int;
    extern "ws2_32" fn socket(af: c_int, kind: c_int, proto: c_int) callconv(.winapi) usize;
    extern "ws2_32" fn bind(s: usize, addr: *const SockAddrIn, len: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn getsockname(s: usize, addr: *SockAddrIn, len: *c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn sendto(s: usize, buf: [*]const u8, len: c_int, flags: c_int, dest: *const SockAddrIn, destlen: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn recvfrom(s: usize, buf: [*]u8, len: c_int, flags: c_int, from: *SockAddrIn, fromlen: *c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn setsockopt(s: usize, level: c_int, optname: c_int, optval: [*]const u8, optlen: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn closesocket(s: usize) callconv(.winapi) c_int;
};

const FIONBIO: u32 = 0x8004667e;
var wsa_ready = std.atomic.Value(bool).init(false);

fn ensureWsa() void {
    if (builtin.os.tag != .windows) return;
    if (!wsa_ready.swap(true, .seq_cst)) {
        var data: WsaData = undefined;
        _ = ws2.WSAStartup(0x0202, &data);
    }
}

fn toSockAddr(addr: Io.net.IpAddress) SockAddrIn {
    const a = addr.ip4;
    return .{
        .family = 2, // AF_INET
        .port = @byteSwap(a.port),
        .addr = a.bytes,
    };
}

pub const Udp = struct {
    io: Io,
    sock: if (builtin.os.tag == .windows) usize else std.Io.net.Socket,
    local_port: u16,

    pub fn bind(io: Io, port: u16) !Udp {
        if (builtin.os.tag == .windows) {
            ensureWsa();
            const s = ws2.socket(2, 2, 17); // AF_INET, SOCK_DGRAM, IPPROTO_UDP
            if (s == std.math.maxInt(usize)) return error.SocketUnavailable;
            errdefer _ = ws2.closesocket(s);
            var one: u32 = 1;
            _ = ws2.ioctlsocket(s, FIONBIO, &one);
            var buf_sz: c_int = 4 * 1024 * 1024;
            _ = ws2.setsockopt(s, 0xffff, 0x1002, @ptrCast(&buf_sz), @sizeOf(c_int)); // SO_RCVBUF
            _ = ws2.setsockopt(s, 0xffff, 0x1001, @ptrCast(&buf_sz), @sizeOf(c_int)); // SO_SNDBUF
            var sa = SockAddrIn{ .family = 2, .port = @byteSwap(port), .addr = .{ 0, 0, 0, 0 } };
            if (ws2.bind(s, &sa, @sizeOf(SockAddrIn)) != 0) return error.AddressInUse;
            var out = SockAddrIn{ .family = 2, .port = 0, .addr = .{ 0, 0, 0, 0 } };
            var len: c_int = @sizeOf(SockAddrIn);
            _ = ws2.getsockname(s, &out, &len);
            return .{ .io = io, .sock = s, .local_port = @byteSwap(out.port) };
        }
        const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = port } };
        const sock = try Io.net.IpAddress.bind(&addr, io, .{ .mode = .dgram });
        errdefer sock.close(io);
        if (builtin.os.tag == .linux) {
            const flags = std.os.linux.fcntl(sock.handle, std.c.F.GETFL, 0);
            const nb: u32 = @bitCast(std.posix.O{ .NONBLOCK = true });
            _ = std.os.linux.fcntl(sock.handle, std.c.F.SETFL, flags | @as(usize, nb));
            const sz: u32 = 4 * 1024 * 1024;
            std.posix.setsockopt(sock.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&sz)) catch {};
            std.posix.setsockopt(sock.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, std.mem.asBytes(&sz)) catch {};
        } else {
            const flags = std.c.fcntl(sock.handle, std.c.F.GETFL, @as(c_int, 0));
            const nb: c_int = @bitCast(std.posix.O{ .NONBLOCK = true });
            _ = std.c.fcntl(sock.handle, std.c.F.SETFL, @as(c_int, @bitCast(flags)) | nb);
        }
        return .{ .io = io, .sock = sock, .local_port = sock.address.getPort() };
    }

    pub fn close(self: Udp) void {
        if (builtin.os.tag == .windows) {
            _ = ws2.closesocket(self.sock);
        } else {
            self.sock.close(self.io);
        }
    }

    pub fn getPort(self: Udp) u16 {
        return self.local_port;
    }

    pub fn send(self: Udp, dest: *const Io.net.IpAddress, data: []const u8) !void {
        if (builtin.os.tag == .windows) {
            const sa = toSockAddr(dest.*);
            if (ws2.sendto(self.sock, data.ptr, @intCast(data.len), 0, &sa, @sizeOf(SockAddrIn)) < 0) return error.SendFailed;
            return;
        }
        try self.sock.send(self.io, dest, data);
    }

    pub fn recvTimeout(self: Udp, buf: []u8, ms: u64) !Message {
        const deadline = nowMs(self.io) + @as(i64, @intCast(ms));
        while (nowMs(self.io) < deadline) {
            if (builtin.os.tag == .windows) {
                const remain: u32 = @intCast(@max(@as(i64, 1), deadline - nowMs(self.io)));
                var fds = FdSet{};
                fds.array[0] = self.sock;
                fds.count = 1;
                const wait_ms: u32 = @min(remain, 50);
                const tv = TimeVal{ .sec = @intCast(wait_ms / 1000), .usec = @intCast((wait_ms % 1000) * 1000) };
                if (ws2.select(1, &fds, null, null, &tv) <= 0) continue;
                var from: SockAddrIn = undefined;
                var from_len: c_int = @sizeOf(SockAddrIn);
                const n = ws2.recvfrom(self.sock, buf.ptr, @intCast(buf.len), 0, &from, &from_len);
                if (n < 0) {
                    if (ws2.WSAGetLastError() == 10054) continue; // WSAECONNRESET from stale ICMP
                    return error.ReceiveFailed;
                }
                return .{ .from = ip4(from.addr, @byteSwap(from.port)), .data = buf[0..@intCast(n)] };
            }
            if (self.sock.receive(self.io, buf)) |msg| {
                return .{ .from = msg.from, .data = msg.data };
            } else |err| {
                if (err == error.WouldBlock) {
                    const remain: u32 = @intCast(@max(@as(i64, 1), deadline - nowMs(self.io)));
                    var fds = [_]std.posix.pollfd{.{ .fd = self.sock.handle, .events = std.posix.POLL.IN, .revents = 0 }};
                    _ = std.posix.poll(&fds, @intCast(@min(remain, 50))) catch {};
                    continue;
                }
                return err;
            }
        }
        return error.Timeout;
    }

    /// Non-blocking receive: returns error.WouldBlock when the queue is empty.
    pub fn recvNow(self: Udp, buf: []u8) !Message {
        if (builtin.os.tag == .windows) {
            var from: SockAddrIn = undefined;
            var from_len: c_int = @sizeOf(SockAddrIn);
            const n = ws2.recvfrom(self.sock, buf.ptr, @intCast(buf.len), 0, &from, &from_len);
            if (n < 0) {
                const err = ws2.WSAGetLastError();
                if (err == 10035 or err == 10054) return error.WouldBlock; // WSAEWOULDBLOCK / stale ICMP reset
                return error.ReceiveFailed;
            }
            return .{ .from = ip4(from.addr, @byteSwap(from.port)), .data = buf[0..@intCast(n)] };
        }
        const msg = self.sock.receive(self.io, buf) catch |err| {
            if (err == error.WouldBlock) return error.WouldBlock;
            return err;
        };
        return .{ .from = msg.from, .data = msg.data };
    }
};
