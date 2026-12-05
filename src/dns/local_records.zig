//! Local records (P4.4): names Vortex answers itself, from a hosts-style file.
//!
//! The file is `VORTEX_LOCAL_RECORDS`. Each line is an address followed by one
//! or more names, as in `/etc/hosts`:
//!
//!     192.168.1.10   nas.lan nas
//!     fd00::10       nas.lan
//!     192.168.1.20   printer.lan   # the one in the hall
//!
//! A name listed here is answered locally for every type, and never forwarded:
//!
//!   - A and AAAA get every address listed for the name in that family, in
//!     file order, each with a 60 s TTL (`blocked_response.answer_ttl`).
//!   - Every other type, or a family the name has no address in, gets NODATA
//!     with the synthetic SOA. Forwarding it instead would ask the internet
//!     about a LAN name, which leaks the name and returns NXDOMAIN — a client
//!     that sees NXDOMAIN for AAAA may decide the A it already has is stale.
//!
//! Matching is exact: `nas.lan` answers `nas.lan` and nothing under it. Local
//! records are consulted before the allowlist and the blocklists, so a name the
//! operator wrote down always resolves to what they wrote, blocked or not.
//!
//! Strict: a line that does not parse, a name that is not a valid hostname or
//! more than `max_per_family` addresses for one name in one family is an error
//! naming the line. At startup that refuses to start; on a SIGHUP reload it
//! keeps the records already live. The file is the operator's own, so a typo
//! there is a mistake to report, not data to skip.
//!
//! PTR records, CNAMEs and conditional forwarding are not here yet; see
//! next_steps.md P4.4.

const std = @import("std");

const blocked_response = @import("blocked_response.zig");
const max_text_len = @import("name_reader.zig").max_text_len;

const Answer = blocked_response.Answer;
const Plan = blocked_response.Plan;

/// Addresses one name may have in one family.
///
/// The bound that keeps every local answer inside a 512-byte UDP reply with no
/// EDNS, so one is never truncated: a 253-character name is a 271-byte
/// question with its header, 8 AAAA records are 8 × 28 = 224 bytes, and our
/// OPT is 11, which is 506 in all.
pub const max_per_family = 8;

/// The largest file read. A home network's names fit in a few kilobytes; a
/// file this size is a wrong path, not a list of hosts.
pub const max_file_bytes = 1024 * 1024;

/// One name's addresses. Fixed-size, so a whole generation is one arena and
/// a lookup copies at most `max_per_family` answers.
const Entry = struct {
    a: [max_per_family][4]u8 = undefined,
    a_len: u8 = 0,
    aaaa: [max_per_family][16]u8 = undefined,
    aaaa_len: u8 = 0,
};

/// Why a file was refused, and where.
pub const Diagnostic = struct {
    /// 1-based line number.
    line: usize = 0,
    reason: []const u8 = "",
};

pub const ParseError = error{ InvalidLocalRecords, OutOfMemory };

/// One immutable generation of local records.
///
/// Heap-allocated and swapped whole on a reload, like the blocklist
/// `Snapshot`, so a query never sees half a file. Everything it owns lives in
/// its arena.
pub const Records = struct {
    arena: std.heap.ArenaAllocator,
    names: std.StringHashMapUnmanaged(Entry) = .empty,

    /// Parses a hosts-style body. On `error.InvalidLocalRecords`, `diag` says
    /// which line and why.
    pub fn parse(gpa: std.mem.Allocator, body: []const u8, diag: *Diagnostic) ParseError!*Records {
        const self = try gpa.create(Records);
        self.* = .{ .arena = .init(gpa) };
        errdefer self.destroy();
        const arena = self.arena.allocator();

        var lines = std.mem.splitScalar(u8, body, '\n');
        var line_no: usize = 0;
        while (lines.next()) |raw| {
            line_no += 1;
            diag.line = line_no;

            const content = if (std.mem.indexOfScalar(u8, raw, '#')) |hash| raw[0..hash] else raw;
            var fields = std.mem.tokenizeAny(u8, content, " \t\r");
            const addr_text = fields.next() orelse continue;

            const addr = parseAddress(addr_text) orelse return fail(diag, "not an IPv4 or IPv6 address");
            var any_name = false;
            while (fields.next()) |name_text| {
                any_name = true;
                var name_buf: [max_text_len]u8 = undefined;
                const name = normalizeName(name_text, &name_buf) orelse
                    return fail(diag, "not a valid hostname");

                const gop = try self.names.getOrPut(arena, name);
                if (!gop.found_existing) {
                    gop.key_ptr.* = try arena.dupe(u8, name);
                    gop.value_ptr.* = .{};
                }
                if (!addTo(gop.value_ptr, addr)) return fail(diag, "more than 8 addresses for one name in one family");
            }
            if (!any_name) return fail(diag, "an address with no name");
        }
        diag.* = .{};
        return self;
    }

    /// The reply for `name`, or null if it is not a local name. Answers are
    /// copied into `out`, so the plan stays valid after the generation that
    /// made it is replaced.
    pub fn plan(self: *const Records, name: []const u8, qtype: u16, qclass: u16, out: *[max_per_family]Answer) ?Plan {
        const entry = self.names.getPtr(name) orelse return null;
        if (qclass != blocked_response.class_in) return Plan.nodata;

        var n: usize = 0;
        switch (qtype) {
            blocked_response.qtype_a => for (entry.a[0..entry.a_len]) |b| {
                out[n] = .{ .a = b };
                n += 1;
            },
            blocked_response.qtype_aaaa => for (entry.aaaa[0..entry.aaaa_len]) |b| {
                out[n] = .{ .aaaa = b };
                n += 1;
            },
            else => {},
        }
        if (n == 0) return Plan.nodata;
        return .{ .rcode = .no_error, .answers = out[0..n], .soa = false };
    }

    /// Names with at least one record.
    pub fn count(self: *const Records) u32 {
        return self.names.count();
    }

    pub fn destroy(self: *Records) void {
        const gpa = self.arena.child_allocator;
        self.arena.deinit();
        gpa.destroy(self);
    }

    fn fail(diag: *Diagnostic, reason: []const u8) ParseError {
        diag.reason = reason;
        return error.InvalidLocalRecords;
    }
};

const Address = union(enum) { a: [4]u8, aaaa: [16]u8 };

/// A bare address: no port, no brackets, no `%zone`. A zone names an
/// interface on *this* host, which means nothing to the client being answered.
fn parseAddress(text: []const u8) ?Address {
    if (std.mem.indexOfScalar(u8, text, '%') != null) return null;
    if (std.Io.net.IpAddress.parseIp4(text, 0)) |ip| return .{ .a = ip.ip4.bytes } else |_| {}
    if (std.Io.net.IpAddress.parseIp6(text, 0)) |ip| return .{ .aaaa = ip.ip6.bytes } else |_| {}
    return null;
}

/// Adds `addr` to `entry`, ignoring an exact repeat. False past the cap.
fn addTo(entry: *Entry, addr: Address) bool {
    switch (addr) {
        .a => |b| {
            for (entry.a[0..entry.a_len]) |have| if (std.mem.eql(u8, &have, &b)) return true;
            if (entry.a_len == max_per_family) return false;
            entry.a[entry.a_len] = b;
            entry.a_len += 1;
        },
        .aaaa => |b| {
            for (entry.aaaa[0..entry.aaaa_len]) |have| if (std.mem.eql(u8, &have, &b)) return true;
            if (entry.aaaa_len == max_per_family) return false;
            entry.aaaa[entry.aaaa_len] = b;
            entry.aaaa_len += 1;
        },
    }
    return true;
}

/// Lowercases `text` into `buf` and drops one trailing root dot, so the result
/// compares equal to a parsed QNAME (`Name.slice`). Null unless every label is
/// 1..63 letters, digits, hyphens or underscores and the whole is at most 253
/// characters.
///
/// Underscores are allowed because they occur in real LAN names (`_printer`
/// service names, some DHCP clients) even though RFC 952 excludes them.
fn normalizeName(text: []const u8, buf: *[max_text_len]u8) ?[]const u8 {
    const trimmed = if (text.len > 0 and text[text.len - 1] == '.') text[0 .. text.len - 1] else text;
    if (trimmed.len == 0 or trimmed.len > max_text_len) return null;

    var label_len: usize = 0;
    for (trimmed, 0..) |c, i| {
        if (c == '.') {
            if (label_len == 0) return null;
            label_len = 0;
        } else {
            if (!(std.ascii.isAlphanumeric(c) or c == '-' or c == '_')) return null;
            label_len += 1;
            if (label_len > 63) return null;
        }
        buf[i] = std.ascii.toLower(c);
    }
    if (label_len == 0) return null;
    return buf[0..trimmed.len];
}

/// Reads and parses `path`. Logs the reason on failure, naming the path and
/// line, so both the startup and the reload path say the same thing.
pub fn load(gpa: std.mem.Allocator, io: std.Io, path: []const u8) !*Records {
    const body = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(max_file_bytes)) catch |err| {
        std.log.err("cannot read local records '{s}': {s}", .{ path, @errorName(err) });
        return err;
    };
    defer gpa.free(body);

    var diag: Diagnostic = .{};
    return Records.parse(gpa, body, &diag) catch |err| {
        if (err == error.InvalidLocalRecords) {
            std.log.err("local records '{s}' line {d}: {s}", .{ path, diag.line, diag.reason });
        }
        return err;
    };
}

/// The live generation, swapped whole on a SIGHUP reload.
///
/// The same pointer-swap-under-a-lock shape as `Policy`: readers take the
/// shared lock for the length of a lookup, and `install` frees the old
/// generation only once no reader can still be inside it.
pub const LocalRecords = struct {
    lock: std.Io.RwLock = .init,
    current: *Records,

    pub fn init(records: *Records) LocalRecords {
        return .{ .current = records };
    }

    pub fn plan(
        self: *LocalRecords,
        io: std.Io,
        name: []const u8,
        qtype: u16,
        qclass: u16,
        out: *[max_per_family]Answer,
    ) std.Io.Cancelable!?Plan {
        try self.lock.lockShared(io);
        defer self.lock.unlockShared(io);
        return self.current.plan(name, qtype, qclass, out);
    }

    /// Makes `fresh` live and frees the previous generation. Takes ownership
    /// of `fresh` even when cancelled.
    pub fn install(self: *LocalRecords, io: std.Io, fresh: *Records) std.Io.Cancelable!void {
        self.lock.lock(io) catch |err| {
            fresh.destroy();
            return err;
        };
        const old = self.current;
        self.current = fresh;
        self.lock.unlock(io);
        old.destroy();
    }

    pub fn count(self: *LocalRecords, io: std.Io) std.Io.Cancelable!u32 {
        try self.lock.lockShared(io);
        defer self.lock.unlockShared(io);
        return self.current.count();
    }

    pub fn deinit(self: *LocalRecords) void {
        self.current.destroy();
    }
};

// ── Tests ─────────────────────────────────────────────────────────────────

const testing = std.testing;

/// `n` letters, for names at and past the length limits.
fn letters(comptime n: usize) [n]u8 {
    return @splat('a');
}

fn parseOk(body: []const u8) !*Records {
    var diag: Diagnostic = .{};
    return Records.parse(testing.allocator, body, &diag);
}

fn expectRefused(body: []const u8, line: usize, reason: []const u8) !void {
    var diag: Diagnostic = .{};
    try testing.expectError(error.InvalidLocalRecords, Records.parse(testing.allocator, body, &diag));
    try testing.expectEqual(line, diag.line);
    try testing.expectEqualStrings(reason, diag.reason);
}

test "parse reads hosts lines: several names, both families, comments and blanks" {
    // Tabs between fields, as `/etc/hosts` often has; a multiline literal
    // cannot hold one, so this is spelled out.
    const r = try parseOk("# LAN names\n" ++
        "\n" ++
        "192.168.1.10   NAS.lan nas   # the box under the stairs\n" ++
        "fd00::10\tnas.lan\r\n" ++
        "192.168.1.20 printer.lan.\n");
    defer r.destroy();

    try testing.expectEqual(@as(u32, 3), r.count());

    var out: [max_per_family]Answer = undefined;
    const a = r.plan("nas.lan", 1, 1, &out).?;
    try testing.expectEqual(@as(@TypeOf(a.rcode), .no_error), a.rcode);
    try testing.expect(!a.soa);
    try testing.expectEqualSlices(Answer, &.{.{ .a = .{ 192, 168, 1, 10 } }}, a.answers);

    const aaaa = r.plan("nas.lan", 28, 1, &out).?;
    var fd00_10: [16]u8 = @splat(0);
    fd00_10[0] = 0xfd;
    fd00_10[15] = 0x10;
    try testing.expectEqualSlices(Answer, &.{.{ .aaaa = fd00_10 }}, aaaa.answers);

    // The bare alias on the same line, and the trailing root dot dropped.
    try testing.expectEqual(@as(usize, 1), r.plan("nas", 1, 1, &out).?.answers.len);
    try testing.expectEqual(@as(usize, 1), r.plan("printer.lan", 1, 1, &out).?.answers.len);
}

test "a local name answers NODATA for a family it lacks, any other type, and a non-IN class" {
    const r = try parseOk("192.168.1.20 printer.lan\n");
    defer r.destroy();

    var out: [max_per_family]Answer = undefined;
    // AAAA, HTTPS, MX, ANY: the name is ours, so the answer is ours too.
    for ([_]u16{ 28, 65, 15, 255 }) |qtype| {
        const p = r.plan("printer.lan", qtype, 1, &out).?;
        try testing.expectEqual(@as(@TypeOf(p.rcode), .no_error), p.rcode);
        try testing.expectEqual(@as(usize, 0), p.answers.len);
        try testing.expect(p.soa);
    }
    const chaos = r.plan("printer.lan", 1, 3, &out).?;
    try testing.expectEqual(@as(usize, 0), chaos.answers.len);
    try testing.expect(chaos.soa);
}

test "matching is exact: no subdomain, parent or other name is local" {
    const r = try parseOk("192.168.1.20 printer.lan\n");
    defer r.destroy();

    var out: [max_per_family]Answer = undefined;
    try testing.expectEqual(@as(?Plan, null), r.plan("ink.printer.lan", 1, 1, &out));
    try testing.expectEqual(@as(?Plan, null), r.plan("lan", 1, 1, &out));
    try testing.expectEqual(@as(?Plan, null), r.plan("printer.lan.example", 1, 1, &out));
}

test "several lines for one name add up, in file order, and an exact repeat is dropped" {
    const r = try parseOk(
        \\10.0.0.1 multi.lan
        \\10.0.0.2 multi.lan
        \\10.0.0.1 multi.lan
        \\
    );
    defer r.destroy();

    var out: [max_per_family]Answer = undefined;
    try testing.expectEqualSlices(Answer, &.{
        .{ .a = .{ 10, 0, 0, 1 } },
        .{ .a = .{ 10, 0, 0, 2 } },
    }, r.plan("multi.lan", 1, 1, &out).?.answers);
}

test "the per-family cap is 8, and IPv6 has its own" {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(testing.allocator);
    for (1..9) |i| try body.print(testing.allocator, "10.0.0.{d} big.lan\n", .{i});
    for (1..9) |i| try body.print(testing.allocator, "fd00::{d} big.lan\n", .{i});

    const r = try parseOk(body.items);
    defer r.destroy();
    var out: [max_per_family]Answer = undefined;
    try testing.expectEqual(@as(usize, 8), r.plan("big.lan", 1, 1, &out).?.answers.len);
    try testing.expectEqual(@as(usize, 8), r.plan("big.lan", 28, 1, &out).?.answers.len);

    try body.appendSlice(testing.allocator, "10.0.0.9 big.lan\n");
    try expectRefused(body.items, 17, "more than 8 addresses for one name in one family");
}

test "parse refuses a bad line and names it" {
    try expectRefused("192.168.1.1 ok.lan\n192.168.1 short.lan\n", 2, "not an IPv4 or IPv6 address");
    try expectRefused("nas.lan 192.168.1.1\n", 1, "not an IPv4 or IPv6 address");
    try expectRefused("[fd00::1] nas.lan\n", 1, "not an IPv4 or IPv6 address");
    try expectRefused("fe80::1%eth0 nas.lan\n", 1, "not an IPv4 or IPv6 address");
    try expectRefused("192.168.1.1:53 nas.lan\n", 1, "not an IPv4 or IPv6 address");
    try expectRefused("\n\n192.168.1.1\n", 3, "an address with no name");
    try expectRefused("192.168.1.1 bad..lan\n", 1, "not a valid hostname");
    try expectRefused("192.168.1.1 .lan\n", 1, "not a valid hostname");
    try expectRefused("192.168.1.1 bad/name\n", 1, "not a valid hostname");
    try expectRefused("192.168.1.1 .\n", 1, "not a valid hostname");
    try expectRefused("192.168.1.1 " ++ letters(64) ++ ".lan\n", 1, "not a valid hostname");
}

test "normalizeName: lowercase, one root dot dropped, label and total limits" {
    var buf: [max_text_len]u8 = undefined;
    try testing.expectEqualStrings("nas.lan", normalizeName("NaS.LAN.", &buf).?);
    try testing.expectEqualStrings("_printer.my-lan", normalizeName("_printer.my-lan", &buf).?);
    try testing.expectEqualStrings(&letters(63), normalizeName(&letters(63), &buf).?);
    try testing.expectEqual(@as(?[]const u8, null), normalizeName(&letters(64), &buf));
    try testing.expectEqual(@as(?[]const u8, null), normalizeName("nas.lan..", &buf));
    try testing.expectEqual(@as(?[]const u8, null), normalizeName("", &buf));

    // 253 characters is the most a name can have; 254 is one too many.
    const longest = letters(63) ++ "." ++ letters(63) ++ "." ++ letters(63) ++ "." ++ letters(61);
    try testing.expectEqual(@as(usize, 253), longest.len);
    try testing.expect(normalizeName(longest, &buf) != null);
    try testing.expectEqual(@as(?[]const u8, null), normalizeName(longest ++ "a", &buf));
}

test "an empty file is valid and has no names" {
    const r = try parseOk("# nothing yet\n");
    defer r.destroy();
    try testing.expectEqual(@as(u32, 0), r.count());
}

test "install swaps the live generation and frees the old one" {
    const io = testing.io;
    var live = LocalRecords.init(try parseOk("10.0.0.1 old.lan\n"));
    defer live.deinit();

    var out: [max_per_family]Answer = undefined;
    try testing.expect((try live.plan(io, "old.lan", 1, 1, &out)) != null);

    try live.install(io, try parseOk("10.0.0.2 new.lan\n"));

    // Both directions: `new` answering proves the swap landed, and `old` not
    // answering proves it replaced rather than merged. The testing allocator
    // checks the old generation was freed.
    try testing.expect((try live.plan(io, "new.lan", 1, 1, &out)) != null);
    try testing.expectEqual(@as(?Plan, null), try live.plan(io, "old.lan", 1, 1, &out));
    try testing.expectEqual(@as(u32, 1), try live.count(io));
}

test "the cap keeps the largest local answer inside 512 bytes" {
    const most: [max_per_family]Answer = @splat(.{ .aaaa = @splat(0) });
    var opts: blocked_response.Options = .{
        .answers = &most,
        .soa = false,
        .opt = .{ .udp_size = 1232, .do_bit = false },
    };
    // Header, a 253-character name (255 octets on the wire), QTYPE and QCLASS.
    const longest_question_end = 12 + 255 + 4;
    try testing.expect(blocked_response.wireLen(longest_question_end, opts) <= 512);
    opts.opt = null;
    try testing.expect(blocked_response.wireLen(longest_question_end, opts) <= 512);
}

// One line of guard per container: `refAllDecls` is shallow.
test "refAllDecls" {
    testing.refAllDecls(@This());
    testing.refAllDecls(Records);
    testing.refAllDecls(LocalRecords);
    testing.refAllDecls(Diagnostic);
}
