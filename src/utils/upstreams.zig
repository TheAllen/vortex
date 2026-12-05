//! Upstream resolvers, their order, and their health (P4.3).
//!
//! `VORTEX_UPSTREAM_HOST` is a comma-separated list, tried in **strict
//! priority order**: every query goes to the first upstream that is not marked
//! down, and the others only see traffic when it is. A home network wants to
//! know which resolver sees its queries, and the config says so.
//!
//! **Failover happens inside one client query.** A forwarded query gets
//! `attempt_timeout_ns` per attempt and `query_deadline_ns` in all. When an
//! attempt times out, the sweeper re-sends the same bytes, with the same proxy
//! ID, to the next upstream `pick` chooses, so a dead primary costs the client
//! one attempt's wait rather than a SERVFAIL. With one upstream the re-send goes
//! back to it, which covers a lost datagram.
//!
//! **Health is learned from timeouts, not probes.** `down_after` consecutive
//! timeouts mark an upstream down for `down_for_ns`, during which new queries
//! start on the next one. When that passes, the next query tries it again, and
//! that query is the probe: a reply brings it back, and another timeout marks it
//! down at once, since its count was never reset. Upstream SERVFAIL is relayed
//! as an answer and says nothing about health: it is often legitimate (a
//! domain with broken DNSSEC), and asking a second resolver would only double
//! the wait for the same answer.
//!
//! No sockets here, so the whole policy is testable without one. main.zig's
//! dispatcher and sweeper feed it outcomes and act on its choices.

const std = @import("std");

const IpAddress = std.Io.net.IpAddress;

/// Most upstreams a list may name. Also the width of `Mask`, which records
/// which ones a query has been sent to.
pub const max_upstreams = 8;

/// One bit per upstream index.
pub const Mask = u8;

comptime {
    std.debug.assert(@bitSizeOf(Mask) >= max_upstreams);
}

pub fn bit(i: u8) Mask {
    return @as(Mask, 1) << @intCast(i);
}

/// How long one attempt waits for a reply before the query moves on. Short
/// enough that a failover fits inside a stub resolver's own first timeout
/// (glibc's is 5 s), long enough that a slow but working upstream, which can
/// take a second on a cold recursive lookup, is not abandoned mid-answer.
pub const attempt_timeout_ns: i64 = 1500 * std.time.ns_per_ms;

/// The whole budget for one forwarded query, every attempt included. The
/// sweeper SERVFAILs a query still unanswered at this point. Unchanged from
/// before P4.3, so a single silent upstream fails exactly as it always did.
pub const query_deadline_ns: i64 = 5 * std.time.ns_per_s;

/// Attempts per query: at 0, 1.5 and 3.0 s, inside the 5 s deadline. With two
/// upstreams and a dead primary that is primary, secondary, primary.
pub const max_attempts: u8 = 3;

/// Consecutive timeouts that mark an upstream down. More than one, so a single
/// lost datagram does not move all traffic off a healthy primary.
pub const down_after: u32 = 3;

/// How long a down upstream is skipped before the next query tries it again.
pub const down_for_ns: i64 = 30 * std.time.ns_per_s;

/// When the attempt numbered `attempts` (1 for the first send) should give up
/// and hand over, or never, if it is the last: the overall deadline ends it.
pub fn retryAt(attempts: u8, now: i64) i64 {
    return if (attempts >= max_attempts) std.math.maxInt(i64) else now + attempt_timeout_ns;
}

/// The configured upstreams, in priority order. A value with no allocation,
/// so `Settings` can hold it and still own nothing.
pub const List = struct {
    addrs: [max_upstreams]IpAddress = undefined,
    len: u8 = 0,

    pub const ParseError = error{
        /// An item that is not an address, `ipv4:port` or `[ipv6]:port`.
        InvalidUpstream,
        /// More than `max_upstreams` items.
        TooManyUpstreams,
        /// Nothing but separators.
        EmptyList,
    };

    pub fn one(addr: IpAddress) List {
        var self: List = .{};
        self.addrs[0] = addr;
        self.len = 1;
        return self;
    }

    pub fn slice(self: *const List) []const IpAddress {
        return self.addrs[0..self.len];
    }

    /// Parses a comma-separated list. Each item is an address, which uses
    /// `default_port`, or one with its own port: `1.1.1.1:5353`,
    /// `[2606:4700::1111]:5353`. A bare IPv6 address needs no brackets, since
    /// without a port nothing is ambiguous. Whitespace around items and empty
    /// items are ignored.
    ///
    /// On error, `bad` (when given) is set to the offending item.
    pub fn parse(raw: []const u8, default_port: u16, bad: ?*[]const u8) ParseError!List {
        var self: List = .{};
        var it = std.mem.splitScalar(u8, raw, ',');
        while (it.next()) |item_raw| {
            const item = std.mem.trim(u8, item_raw, " \t");
            if (item.len == 0) continue;
            errdefer if (bad) |b| {
                b.* = item;
            };
            if (self.len == max_upstreams) return error.TooManyUpstreams;
            self.addrs[self.len] = try parseItem(item, default_port);
            self.len += 1;
        }
        if (self.len == 0) return error.EmptyList;
        return self;
    }

    fn parseItem(item: []const u8, default_port: u16) ParseError!IpAddress {
        if (item[0] == '[') {
            const close = std.mem.indexOfScalar(u8, item, ']') orelse return error.InvalidUpstream;
            const port: u16 = if (close == item.len - 1)
                default_port
            else if (item[close + 1] == ':')
                try parsePort(item[close + 2 ..])
            else
                return error.InvalidUpstream;
            return IpAddress.parseIp6(item[1..close], port) catch error.InvalidUpstream;
        }
        // Exactly one colon is IPv4 with a port. Two or more is a bare IPv6
        // address, which `parse` below takes as a whole.
        if (std.mem.indexOfScalar(u8, item, ':')) |colon| {
            if (std.mem.indexOfScalarPos(u8, item, colon + 1, ':') == null) {
                return IpAddress.parseIp4(item[0..colon], try parsePort(item[colon + 1 ..])) catch
                    error.InvalidUpstream;
            }
        }
        return IpAddress.parse(item, default_port) catch error.InvalidUpstream;
    }

    /// 0 is refused: it is not a port anything listens on, and as a
    /// destination it would fail every send.
    fn parsePort(text: []const u8) ParseError!u16 {
        const port = std.fmt.parseInt(u16, text, 10) catch return error.InvalidUpstream;
        if (port == 0) return error.InvalidUpstream;
        return port;
    }

    /// True when every upstream is in `family`. The upstream socket is bound to
    /// one family, and a send to the other fails on every attempt.
    pub fn allIn(self: *const List, family: IpAddress.Family) bool {
        for (self.slice()) |a| if (@as(IpAddress.Family, a) != family) return false;
        return true;
    }
};

/// What `recordTimeout` changed, so the caller can log a transition once
/// rather than every timeout.
pub const Transition = enum { none, marked_down };

/// The upstream list plus what has been learned about each one. Shared by every
/// handler, the dispatcher and the sweeper; the state is atomics, and a race
/// between two of them at worst sends one more query to an upstream on its way
/// down.
pub const Upstreams = struct {
    list: List,
    health: [max_upstreams]Health = @splat(.{}),

    const Health = struct {
        /// Timeouts since this upstream last answered.
        consecutive: std.atomic.Value(u32) = .init(0),
        /// `.boot` nanoseconds until which it is skipped. 0 means never marked
        /// down, or answered since; a time in the past means the down period is
        /// over and the next query is its probe.
        down_until: std.atomic.Value(i64) = .init(0),
    };

    pub fn init(list: List) Upstreams {
        std.debug.assert(list.len >= 1);
        return .{ .list = list };
    }

    pub fn len(self: *const Upstreams) u8 {
        return self.list.len;
    }

    pub fn addr(self: *const Upstreams, i: u8) *const IpAddress {
        return &self.list.addrs[i];
    }

    /// The index `from` is configured at, or null for a stranger. The
    /// dispatcher drops a reply from anywhere else, as it always has.
    pub fn indexOf(self: *const Upstreams, from: *const IpAddress) ?u8 {
        for (self.list.slice(), 0..) |*a, i| if (a.eql(from)) return @intCast(i);
        return null;
    }

    pub fn isHealthy(self: *const Upstreams, i: u8, now: i64) bool {
        return self.health[i].down_until.load(.monotonic) <= now;
    }

    /// Where the next attempt goes, given the upstreams this query has already
    /// been sent to. In order of preference:
    ///
    ///   1. the first healthy upstream not yet tried,
    ///   2. the first not yet tried, healthy or not: a query that has run out
    ///      of healthy ones is better off asking a down one than none,
    ///   3. the first healthy one, tried or not: a re-send,
    ///   4. the primary.
    ///
    /// `pick(0, now)` is where a new query starts.
    pub fn pick(self: *const Upstreams, tried: Mask, now: i64) u8 {
        const n = self.list.len;
        var i: u8 = 0;
        while (i < n) : (i += 1) if (tried & bit(i) == 0 and self.isHealthy(i, now)) return i;
        i = 0;
        while (i < n) : (i += 1) if (tried & bit(i) == 0) return i;
        i = 0;
        while (i < n) : (i += 1) if (self.isHealthy(i, now)) return i;
        return 0;
    }

    /// An attempt sent to `i` got no reply in time.
    ///
    /// With a single upstream nothing is marked down: there is nowhere else
    /// for traffic to go, so it would change nothing but the log.
    pub fn recordTimeout(self: *Upstreams, i: u8, now: i64) Transition {
        const h = &self.health[i];
        const count = h.consecutive.fetchAdd(1, .monotonic) +| 1;
        if (self.list.len == 1 or count < down_after) return .none;
        const was = h.down_until.swap(now + down_for_ns, .monotonic);
        return if (was <= now) .marked_down else .none;
    }

    /// `i` answered a query. True when it had been marked down, so the
    /// recovery can be logged once.
    pub fn recordSuccess(self: *Upstreams, i: u8) bool {
        const h = &self.health[i];
        h.consecutive.store(0, .monotonic);
        // A load first, so the common case, a healthy upstream answering,
        // reads the line rather than writing it on every reply.
        if (h.down_until.load(.monotonic) == 0) return false;
        return h.down_until.swap(0, .monotonic) != 0;
    }
};

// ── Tests ─────────────────────────────────────────────────────────────────

const testing = std.testing;

fn ip4(a: u8, b: u8, c: u8, d: u8, port: u16) IpAddress {
    return .{ .ip4 = .{ .bytes = .{ a, b, c, d }, .port = port } };
}

test "parse takes addresses with and without ports, in order" {
    const list = try List.parse(" 192.168.1.1 , 1.1.1.1:5353,[::1]:54, 2606:4700::1111 ,", 53, null);
    try testing.expectEqual(@as(u8, 4), list.len);

    try testing.expect(list.addrs[0].eql(&ip4(192, 168, 1, 1, 53)));
    try testing.expect(list.addrs[1].eql(&ip4(1, 1, 1, 1, 5353)));
    try testing.expectEqual(@as(u16, 54), list.addrs[2].getPort());
    try testing.expect(list.addrs[2] == .ip6);
    // A bare IPv6 address takes the default port, not its last group.
    try testing.expectEqual(@as(u16, 53), list.addrs[3].getPort());
    try testing.expect(list.addrs[3] == .ip6);

    // A bracketed address with no port also takes the default.
    const bracketed = try List.parse("[::1]", 5300, null);
    try testing.expectEqual(@as(u16, 5300), bracketed.addrs[0].getPort());
}

test "parse names the item it rejects" {
    const cases = [_]struct { raw: []const u8, bad: []const u8, err: List.ParseError }{
        .{ .raw = "1.1.1.1,dns.google", .bad = "dns.google", .err = error.InvalidUpstream },
        .{ .raw = "1.1.1.1:0", .bad = "1.1.1.1:0", .err = error.InvalidUpstream },
        .{ .raw = "1.1.1.1:70000", .bad = "1.1.1.1:70000", .err = error.InvalidUpstream },
        .{ .raw = "[::1", .bad = "[::1", .err = error.InvalidUpstream },
        .{ .raw = "[::1]53", .bad = "[::1]53", .err = error.InvalidUpstream },
        .{ .raw = "1.1.1.1:", .bad = "1.1.1.1:", .err = error.InvalidUpstream },
        .{ .raw = "1,2,3,4,5,6,7,8,9", .bad = "9", .err = error.TooManyUpstreams },
    };
    for (cases) |c| {
        // Valid-looking filler so the TooMany case reaches its ninth item
        // before any other check can fail.
        const raw = if (c.err == error.TooManyUpstreams)
            "1.1.1.1,1.1.1.2,1.1.1.3,1.1.1.4,1.1.1.5,1.1.1.6,1.1.1.7,1.1.1.8,1.1.1.9"
        else
            c.raw;
        const want_bad = if (c.err == error.TooManyUpstreams) "1.1.1.9" else c.bad;
        var bad: []const u8 = "";
        try testing.expectError(c.err, List.parse(raw, 53, &bad));
        try testing.expectEqualStrings(want_bad, bad);
    }
    try testing.expectError(error.EmptyList, List.parse(" , ,", 53, null));
}

test "allIn checks every upstream's family" {
    const v4 = try List.parse("1.1.1.1,9.9.9.9", 53, null);
    try testing.expect(v4.allIn(.ip4));
    try testing.expect(!v4.allIn(.ip6));
    const mixed = try List.parse("1.1.1.1,::1", 53, null);
    try testing.expect(!mixed.allIn(.ip4));
    try testing.expect(!mixed.allIn(.ip6));
}

fn threeUpstreams() Upstreams {
    var list: List = .{};
    list.addrs[0] = ip4(10, 0, 0, 1, 53);
    list.addrs[1] = ip4(10, 0, 0, 2, 53);
    list.addrs[2] = ip4(10, 0, 0, 3, 53);
    list.len = 3;
    return .init(list);
}

test "pick is strict priority, then untried, then a re-send" {
    var u = threeUpstreams();
    const now: i64 = 1_000 * std.time.ns_per_s;

    // All healthy: always the primary, never spread.
    try testing.expectEqual(@as(u8, 0), u.pick(0, now));
    // A query that has tried the primary moves down the list in order.
    try testing.expectEqual(@as(u8, 1), u.pick(bit(0), now));
    try testing.expectEqual(@as(u8, 2), u.pick(bit(0) | bit(1), now));
    // Every one tried: back to the first healthy one.
    try testing.expectEqual(@as(u8, 0), u.pick(bit(0) | bit(1) | bit(2), now));

    // Primary down: new queries start on the secondary...
    u.health[0].down_until.store(now + down_for_ns, .monotonic);
    try testing.expectEqual(@as(u8, 1), u.pick(0, now));
    // ...a query that tried both healthy ones still asks the down one before
    // giving up on untried upstreams altogether...
    try testing.expectEqual(@as(u8, 0), u.pick(bit(1) | bit(2), now));
    // ...and a re-send after all three skips the down one.
    try testing.expectEqual(@as(u8, 1), u.pick(bit(0) | bit(1) | bit(2), now));

    // Everything down and tried: the primary, rather than nothing.
    u.health[1].down_until.store(now + down_for_ns, .monotonic);
    u.health[2].down_until.store(now + down_for_ns, .monotonic);
    try testing.expectEqual(@as(u8, 0), u.pick(bit(0) | bit(1) | bit(2), now));

    // The down period ending is what lets the primary be tried again.
    try testing.expectEqual(@as(u8, 0), u.pick(0, now + down_for_ns));
}

test "down after consecutive timeouts, probed after the down period, back on a reply" {
    var u = threeUpstreams();
    var now: i64 = 1_000 * std.time.ns_per_s;

    // One short of the threshold: still healthy. A lost datagram or two must
    // not move traffic off a working primary.
    for (0..down_after - 1) |_| try testing.expectEqual(Transition.none, u.recordTimeout(0, now));
    try testing.expectEqual(@as(u8, 0), u.pick(0, now));

    // The threshold marks it down, once: the transition is reported a single
    // time, so the log gets one line per outage rather than one per timeout.
    try testing.expectEqual(Transition.marked_down, u.recordTimeout(0, now));
    try testing.expectEqual(Transition.none, u.recordTimeout(0, now));
    try testing.expectEqual(@as(u8, 1), u.pick(0, now));

    // After the down period the primary is tried again. Its count was never
    // reset, so the probe timing out marks it down at once, and that is a new
    // outage worth a line.
    now += down_for_ns + 1;
    try testing.expectEqual(@as(u8, 0), u.pick(0, now));
    try testing.expectEqual(Transition.marked_down, u.recordTimeout(0, now));
    try testing.expectEqual(@as(u8, 1), u.pick(0, now));

    // A reply brings it straight back, reports the recovery once, and resets
    // the count: it takes `down_after` fresh timeouts to go down again.
    try testing.expect(u.recordSuccess(0));
    try testing.expect(!u.recordSuccess(0));
    try testing.expectEqual(@as(u8, 0), u.pick(0, now));
    try testing.expectEqual(Transition.none, u.recordTimeout(0, now));
    try testing.expectEqual(@as(u8, 0), u.pick(0, now));
}

test "a single upstream is never marked down" {
    var u = Upstreams.init(List.one(ip4(10, 0, 0, 1, 53)));
    const now: i64 = 1_000 * std.time.ns_per_s;
    for (0..down_after * 2) |_| try testing.expectEqual(Transition.none, u.recordTimeout(0, now));
    try testing.expect(u.isHealthy(0, now));
    try testing.expectEqual(@as(u8, 0), u.pick(bit(0), now));
    try testing.expect(!u.recordSuccess(0));
}

test "indexOf matches address and port" {
    const u = threeUpstreams();
    try testing.expectEqual(@as(?u8, 1), u.indexOf(&ip4(10, 0, 0, 2, 53)));
    try testing.expectEqual(@as(?u8, null), u.indexOf(&ip4(10, 0, 0, 2, 54)));
    try testing.expectEqual(@as(?u8, null), u.indexOf(&ip4(10, 0, 0, 9, 53)));
}

test "retryAt schedules every attempt but the last" {
    const now: i64 = 42;
    try testing.expectEqual(now + attempt_timeout_ns, retryAt(1, now));
    try testing.expectEqual(now + attempt_timeout_ns, retryAt(max_attempts - 1, now));
    try testing.expectEqual(std.math.maxInt(i64), retryAt(max_attempts, now));
    // The attempts fit inside the deadline, or the last one would be cut short
    // before it could time out on its own terms.
    try testing.expect(@as(i64, max_attempts - 1) * attempt_timeout_ns < query_deadline_ns);
}

test "refAllDecls" {
    testing.refAllDecls(@This());
    testing.refAllDecls(List);
    testing.refAllDecls(Upstreams);
}
