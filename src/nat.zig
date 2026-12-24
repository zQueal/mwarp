const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const udp = @import("udp.zig");

const lifetime_default: u32 = 3600;

pub const Mapping = struct {
    io: Io,
    allocator: Allocator,
    kind: enum { nat_pmp, upnp },
    gateway: [4]u8,
    internal_port: u16,
    external_port: u16,
    service_type: ?[]u8 = null,
    control_url: ?[]u8 = null,
    base_url: ?[]u8 = null,

    pub fn deinit(self: *Mapping) void {
        if (self.service_type) |s| self.allocator.free(s);
        if (self.control_url) |s| self.allocator.free(s);
        if (self.base_url) |s| self.allocator.free(s);
        self.* = undefined;
    }

    pub fn unmap(self: *Mapping) void {
        switch (self.kind) {
            .nat_pmp => _ = natPmpMap(self.io, self.gateway, self.internal_port, 0) catch {},
            .upnp => upnpDeleteMapping(self) catch {},
        }
    }
};

fn Ip4(bytes: [4]u8, port: u16) Io.net.IpAddress {
    return .{ .ip4 = .{ .bytes = bytes, .port = port } };
}

fn parseIpv4(text: []const u8) ?[4]u8 {
    const ip = Io.net.Ip4Address.parse(text, 0) catch return null;
    return ip.bytes;
}

fn parseProcNetRoute(data: []const u8) ?[4]u8 {
    var lines = std.mem.splitScalar(u8, data, '\n');
    _ = lines.next();
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        _ = fields.next() orelse continue;
        const dest = fields.next() orelse continue;
        const gw_hex = fields.next() orelse continue;
        if (!std.mem.eql(u8, dest, "00000000") or gw_hex.len != 8) continue;
        const v = std.fmt.parseInt(u32, gw_hex, 16) catch continue;
        return .{ @intCast(v & 0xff), @intCast((v >> 8) & 0xff), @intCast((v >> 16) & 0xff), @intCast((v >> 24) & 0xff) };
    }
    return null;
}

const IP_ADDR_STRING = extern struct {
    next: ?*IP_ADDR_STRING,
    ip_address: [16]u8,
    ip_mask: [16]u8,
    context: u32,
};
const IP_ADAPTER_INFO = extern struct {
    next: ?*IP_ADAPTER_INFO,
    combo_index: u32,
    adapter_name: [260]u8,
    description: [256]u8,
    address_length: u32,
    address: [8]u8,
    index: u32,
    adapter_type: u32,
    dhcp_enabled: u32,
    ip_address_list: IP_ADDR_STRING,
    gateway_list: IP_ADDR_STRING,
};
extern "iphlpapi" fn GetAdaptersInfo(adapter_info: ?*IP_ADAPTER_INFO, size_pointer: *u32) callconv(.winapi) u32;

const GatewayLocal = struct { gw: ?[4]u8, local: ?[4]u8 };

fn windowsGatewayAndLocal(allocator: Allocator) GatewayLocal {
    var out = GatewayLocal{ .gw = null, .local = null };
    if (builtin.os.tag != .windows) return out;
    var size: u32 = 0;
    _ = GetAdaptersInfo(null, &size);
    if (size == 0) return out;
    const buf = allocator.alloc(u8, size) catch return out;
    defer allocator.free(buf);
    const info: *IP_ADAPTER_INFO = @ptrCast(@alignCast(buf.ptr));
    if (GetAdaptersInfo(info, &size) != 0) return out;
    var cur: ?*IP_ADAPTER_INFO = info;
    while (cur) |a| {
        const gw_text = std.mem.sliceTo(&a.gateway_list.ip_address, 0);
        const ip_text = std.mem.sliceTo(&a.ip_address_list.ip_address, 0);
        if (out.gw == null) out.gw = parseIpv4(gw_text);
        if (out.local == null) out.local = parseIpv4(ip_text);
        if (out.gw != null and out.local != null) break;
        cur = a.next;
    }
    return out;
}

fn defaultGateway(io: Io, allocator: Allocator) ?[4]u8 {
    if (builtin.os.tag == .linux) {
        const file = Io.Dir.openFileAbsolute(io, "/proc/net/route", .{}) catch return null;
        defer file.close(io);
        var buf: [8192]u8 = undefined;
        var br = file.reader(io, &buf);
        const n = br.interface.readSliceShort(&buf) catch return null;
        if (parseProcNetRoute(buf[0..n])) |gw| return gw;
    }
    return windowsGatewayAndLocal(allocator).gw;
}

const SockAddrIn = extern struct {
    family: u16,
    port: u16,
    addr: [4]u8,
    zero: [8]u8 = @splat(0),
};

fn localIpToward(io: Io, allocator: Allocator, gw: [4]u8) ?[4]u8 {
    if (builtin.os.tag == .windows) {
        return windowsGatewayAndLocal(allocator).local;
    }
    if (builtin.os.tag == .linux) {
        const u = udp.Udp.bind(io, 0) catch return null;
        defer u.close();
        const sa = SockAddrIn{
            .family = std.posix.AF.INET,
            .port = std.mem.readInt(u16, &.{ 0x1a, 0xe1 }, .big), // 6877, unused for UDP connect
            .addr = gw,
        };
        if (std.posix.system.connect(u.sock.handle, @ptrCast(&sa), @sizeOf(SockAddrIn)) != 0) return null;
        var out: SockAddrIn = undefined;
        var len: std.posix.socklen_t = @sizeOf(SockAddrIn);
        if (std.posix.system.getsockname(u.sock.handle, @ptrCast(&out), &len) != 0) return null;
        return out.addr;
    }
    return null;
}

// ---------------------------------------------------------------------------
// NAT-PMP (RFC 6886)
// ---------------------------------------------------------------------------

fn natPmpExternalPort(resp: []const u8) ?u16 {
    if (resp.len < 16) return null;
    if (resp[0] != 0 or resp[1] != 0x81 or resp[2] != 0 or resp[3] != 0) return null;
    return std.mem.readInt(u16, resp[8..10], .big);
}

fn natPmpMap(io: Io, gw: [4]u8, port: u16, lifetime: u32) !u16 {
    const u = try udp.Udp.bind(io, 0);
    defer u.close();
    const dest = Ip4(gw, 5351);
    var req = [_]u8{ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    std.mem.writeInt(u16, req[4..6], port, .big);
    std.mem.writeInt(u16, req[6..8], port, .big);
    std.mem.writeInt(u32, req[8..12], lifetime, .big);
    var buf: [512]u8 = undefined;
    var attempts: usize = 0;
    while (attempts < 3) : (attempts += 1) {
        try u.send(&dest, &req);
        const msg = u.recvTimeout(&buf, 400) catch continue;
        if (natPmpExternalPort(msg.data)) |ext| return ext;
    }
    return error.NatPmpFailed;
}

// ---------------------------------------------------------------------------
// UPnP IGD (SSDP + SOAP AddPortMapping)
// ---------------------------------------------------------------------------

fn parseLocation(headers: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, headers, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, "\r ");
        if (line.len < 9 or !std.ascii.eqlIgnoreCase(line[0..9], "LOCATION:")) continue;
        return std.mem.trim(u8, line[9..], " \t");
    }
    return null;
}

fn parseServiceControlUrl(xml: []const u8) ?struct { service: []const u8, url: []const u8 } {
    const services = [_][]const u8{ "WANIPConnection:1", "WANPPPConnection:1" };
    for (services) |service| {
        var needle_buf: [160]u8 = undefined;
        const needle = std.fmt.bufPrint(&needle_buf, "<serviceType>urn:schemas-upnp-org:service:{s}</serviceType>", .{service}) catch continue;
        const pos = std.mem.indexOf(u8, xml, needle) orelse continue;
        const rest = xml[pos + needle.len ..];
        const open = std.mem.indexOf(u8, rest, "<controlURL>") orelse continue;
        const after = rest[open + "<controlURL>".len ..];
        const close = std.mem.indexOf(u8, after, "</controlURL>") orelse continue;
        return .{ .service = service, .url = std.mem.trim(u8, after[0..close], " \t\r\n") };
    }
    return null;
}

fn ssdpDiscover(io: Io, allocator: Allocator) ?[]u8 {
    const u = udp.Udp.bind(io, 0) catch return null;
    defer u.close();
    const mcast = Ip4(.{ 239, 255, 255, 250 }, 1900);
    const search =
        "M-SEARCH * HTTP/1.1\r\n" ++
        "HOST: 239.255.255.250:1900\r\n" ++
        "MAN: \"ssdp:discover\"\r\n" ++
        "MX: 1\r\n" ++
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    u.send(&mcast, search) catch return null;
    var buf: [4096]u8 = undefined;
    const deadline = udp.nowMs(io) + 1500;
    while (udp.nowMs(io) < deadline) {
        const msg = u.recvTimeout(&buf, 300) catch continue;
        if (parseLocation(msg.data)) |loc| {
            return allocator.dupe(u8, loc) catch null;
        }
    }
    return null;
}

fn fetchInto(allocator: Allocator, client: *std.http.Client, url: []const u8, payload: ?[]const u8, extra_headers: []const std.http.Header) ![]u8 {
    var buf: [16384]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const res = try client.fetch(.{
        .location = .{ .url = url },
        .method = if (payload != null) .POST else .GET,
        .payload = payload,
        .extra_headers = extra_headers,
        .response_writer = &w,
    });
    if (res.status != .ok) return error.HttpFailed;
    return try allocator.dupe(u8, buf[0..w.end]);
}

fn soapRequestAlloc(allocator: Allocator, service: []const u8, action: []const u8, args: []const u8) ![]u8 {
    return try std.fmt.allocPrint(allocator, "<?xml version=\"1.0\"?>\r\n" ++
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">" ++
        "<s:Body><u:{s} xmlns:u=\"urn:schemas-upnp-org:service:{s}\">{s}</u:{s}></s:Body></s:Envelope>", .{ action, service, args, action });
}

fn soapHeaders(allocator: Allocator, service: []const u8, action: []const u8) ![2]std.http.Header {
    const soap_action = try std.fmt.allocPrint(allocator, "\"urn:schemas-upnp-org:service:{s}#{s}\"", .{ service, action });
    return .{
        .{ .name = "SOAPAction", .value = soap_action },
        .{ .name = "Content-Type", .value = "text/xml; charset=\"utf-8\"" },
    };
}

fn upnpDeleteMapping(m: *Mapping) !void {
    const service = m.service_type orelse return error.MissingService;
    const control = m.control_url orelse return error.MissingControlUrl;
    const base = m.base_url orelse return error.MissingBaseUrl;
    const url = try std.fmt.allocPrint(m.allocator, "{s}{s}", .{ base, control });
    defer m.allocator.free(url);
    const args = try std.fmt.allocPrint(m.allocator, "<NewRemoteHost></NewRemoteHost><NewExternalPort>{d}</NewExternalPort><NewProtocol>TCP</NewProtocol>", .{m.external_port});
    defer m.allocator.free(args);
    const body = try soapRequestAlloc(m.allocator, service, "DeletePortMapping", args);
    defer m.allocator.free(body);
    const headers = try soapHeaders(m.allocator, service, "DeletePortMapping");
    defer m.allocator.free(headers[0].value);
    var client = std.http.Client{ .allocator = m.allocator, .io = m.io };
    defer client.deinit();
    const resp = fetchInto(m.allocator, &client, url, body, &headers) catch return;
    m.allocator.free(resp);
}

fn upnpMap(io: Io, allocator: Allocator, gw: [4]u8, port: u16, lifetime: u32) !?Mapping {
    const loc = ssdpDiscover(io, allocator) orelse return null;
    defer allocator.free(loc);
    const uri = std.Uri.parse(loc) catch return null;
    const host_comp = uri.host orelse return null;
    const host = switch (host_comp) {
        .raw => |s| s,
        .percent_encoded => |s| s,
    };
    const port_num = uri.port orelse 80;
    const path = switch (uri.path) {
        .raw => |s| s,
        .percent_encoded => |s| s,
    };
    const desc_url = try std.fmt.allocPrint(allocator, "http://{s}:{d}{s}", .{ host, port_num, path });
    defer allocator.free(desc_url);
    var client = std.http.Client{ .allocator = allocator, .io = io };
    defer client.deinit();
    const xml = fetchInto(allocator, &client, desc_url, null, &.{}) catch return null;
    defer allocator.free(xml);
    const found = parseServiceControlUrl(xml) orelse return null;
    const service = allocator.dupe(u8, found.service) catch return null;
    errdefer allocator.free(service);
    const control = allocator.dupe(u8, found.url) catch return null;
    errdefer allocator.free(control);
    const base = try std.fmt.allocPrint(allocator, "http://{s}:{d}", .{ host, port_num });
    errdefer allocator.free(base);
    const url = try std.fmt.allocPrint(allocator, "{s}{s}", .{ base, control });
    defer allocator.free(url);

    const local_ip = localIpToward(io, allocator, gw) orelse return null;
    const local_text = try std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{ local_ip[0], local_ip[1], local_ip[2], local_ip[3] });
    defer allocator.free(local_text);
    const args = try std.fmt.allocPrint(allocator, "<NewRemoteHost></NewRemoteHost><NewExternalPort>{d}</NewExternalPort><NewProtocol>TCP</NewProtocol>" ++
        "<NewInternalPort>{d}</NewInternalPort><NewInternalClient>{s}</NewInternalClient>" ++
        "<NewEnabled>1</NewEnabled><NewPortMappingDescription>mwarp</NewPortMappingDescription>" ++
        "<NewLeaseDuration>{d}</NewLeaseDuration>", .{ port, port, local_text, lifetime });
    defer allocator.free(args);
    const body = try soapRequestAlloc(allocator, service, "AddPortMapping", args);
    defer allocator.free(body);
    const headers = try soapHeaders(allocator, service, "AddPortMapping");
    defer allocator.free(headers[0].value);
    const resp = fetchInto(allocator, &client, url, body, &headers) catch return null;
    defer allocator.free(resp);
    return Mapping{
        .io = io,
        .allocator = allocator,
        .kind = .upnp,
        .gateway = gw,
        .internal_port = port,
        .external_port = port,
        .service_type = service,
        .control_url = control,
        .base_url = base,
    };
}

pub fn mapPort(io: Io, allocator: Allocator, port: u16) ?Mapping {
    const gw = defaultGateway(io, allocator) orelse return null;
    if (natPmpMap(io, gw, port, lifetime_default) catch null) |ext| {
        return Mapping{
            .io = io,
            .allocator = allocator,
            .kind = .nat_pmp,
            .gateway = gw,
            .internal_port = port,
            .external_port = ext,
        };
    }
    return upnpMap(io, allocator, gw, port, lifetime_default) catch null;
}

test "parse /proc/net/route" {
    const sample =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMTU\tWindow\tIRTT\n" ++
        "eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t0\t0\n" ++
        "eth0\t00A8C0C0\t00000000\t0001\t0\t0\t0\t0\t0\n";
    try std.testing.expectEqual([_]u8{ 192, 168, 0, 1 }, parseProcNetRoute(sample).?);
}

test "parse NAT-PMP response" {
    const resp = [_]u8{ 0, 0x81, 0, 0, 0, 0, 0, 0, 0x1a, 0xe1, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectEqual(6881, natPmpExternalPort(&resp).?);
}

test "parse SSDP LOCATION" {
    const headers = "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://192.168.1.1:1900/rootDesc.xml\r\n\r\n";
    try std.testing.expectEqualStrings("http://192.168.1.1:1900/rootDesc.xml", parseLocation(headers).?);
}

test "parse UPnP service control URL" {
    const xml =
        "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>" ++
        "<controlURL>/upnp/control/wanipconn1</controlURL></service>";
    const found = parseServiceControlUrl(xml).?;
    try std.testing.expectEqualStrings("WANIPConnection:1", found.service);
    try std.testing.expectEqualStrings("/upnp/control/wanipconn1", found.url);
}
