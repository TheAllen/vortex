const std = @import("std");

const edns = @import("../dns/edns.zig");
const Name = @import("../dns/name_reader.zig").Name;
const upstreams = @import("upstreams.zig");

pub const PendingQuery = struct {
    client_id: u16,
    client_addr: std.Io.net.IpAddress,

    /// Seeded hash of the query's question section, and its length on the wire.
    ///
    /// Together these let the dispatcher confirm a reply answers *this* query
    /// before it is forwarded: the upstream echoes the question verbatim, so the
    /// bytes at the same offset in the reply must hash identically. Storing the
    /// length as well means the reply path never re-parses — it slices a known
    /// range and hashes it, so a malformed or hostile question in a forged reply
    /// gets no parser to attack.
    ///
    /// A hash rather than the bytes: 10 bytes per in-flight query instead of up
    /// to 259, and matching is all we need. See `hashQuestion` for why the seed
    /// is per-process.
    question_hash: u64,
    question_len: u16,
    /// The requester's EDNS class, so the dispatcher can file the reply under
    /// the cache partition it was shaped for (P3.5). The reply alone cannot
    /// say: a plain client's query and a DO client's query for the same name
    /// get different answers, and both come back from upstream looking alike.
    edns: edns.Class,
    /// Nanoseconds on the **`.boot` clock** (`std.Io.Timestamp.now(io, .boot)`),
    /// the same clock and unit `sweepExpiredQueries` compares against.
    ///
    /// Two things this must not be. Not milliseconds: a unit mismatch here is
    /// exactly what bug B1 was, and it meant nothing ever expired. And not the
    /// `.real` wall clock, which is settable — an NTP step backwards would let
    /// entries outlive their deadline, a step forwards would evict every
    /// in-flight query at once. `.boot` is monotonic and counts time the machine
    /// spends suspended, so a query outstanding across a laptop sleep is
    /// correctly treated as long dead.
    expires_at: i64,

    /// The query as sent, proxy ID included, so the sweeper can re-send it to
    /// another upstream when an attempt times out (P4.3). `appendQuery` stores
    /// its own copy and the table frees it whenever the entry leaves, so an
    /// entry handed back by `complete` or a sweep carries an empty slice. The
    /// caller's buffer is never kept.
    query: []const u8 = &.{},
    /// The upstream the latest attempt went to, and every one this query has
    /// been sent to. The dispatcher accepts a reply from any upstream in
    /// `tried`: a slow first upstream answering after the re-send is still an
    /// answer.
    upstream: u8 = 0,
    tried: upstreams.Mask = 1,
    /// Sends so far, the first included.
    attempts: u8 = 1,
    /// When the latest attempt gives up and the sweeper re-sends, on the same
    /// clock as `expires_at`. Defaults to never, which is a query that only
    /// the deadline ends.
    retry_at: i64 = std.math.maxInt(i64),

    /// For the query's record, written when the reply arrives or the deadline
    /// passes (P2.3). Defaulted, so a test building an entry need not care.
    started_ns: i96 = 0,
    qname: Name = .{},
    qtype: u16 = 0,
};

/// Hashes a DNS message's question section — the `question_len` bytes starting
/// at offset 12 — returning null if the message is too short to hold them.
///
/// `seed` is drawn once per process rather than fixed at zero. An off-path
/// attacker forging a reply must already guess the 16-bit proxy ID and spoof the
/// upstream's source address; a fixed seed would additionally let them
/// precompute a colliding question offline, and a random one costs nothing.
/// Queries whose attempt has timed out, copied out of the table by
/// `dueRetries` so the sweeper can re-send them without holding the lock.
///
/// Copies rather than slices into the entries: the dispatcher may complete an
/// entry, and free its bytes, the moment the lock is released.
pub const Retries = struct {
    items: std.ArrayList(Item) = .empty,
    /// Every item's query bytes, back to back.
    bytes: std.ArrayList(u8) = .empty,

    pub const Item = struct {
        proxy_id: u16,
        /// Where the attempt that timed out was sent.
        upstream: u8,
        tried: upstreams.Mask,
        attempts: u8,
        start: usize,
        len: usize,
    };

    pub fn query(self: *const Retries, item: Item) []const u8 {
        return self.bytes.items[item.start..][0..item.len];
    }

    pub fn clearRetainingCapacity(self: *Retries) void {
        self.items.clearRetainingCapacity();
        self.bytes.clearRetainingCapacity();
    }

    pub fn deinit(self: *Retries, gpa: std.mem.Allocator) void {
        self.items.deinit(gpa);
        self.bytes.deinit(gpa);
    }
};

pub fn hashQuestion(seed: u64, msg: []const u8, question_len: u16) ?u64 {
    const end = 12 + @as(usize, question_len);
    if (msg.len < end) return null;
    return std.hash.Wyhash.hash(seed, msg[12..end]);
}

/// PendingTable is responsible for holding DNS queries that have been sent to upstream resolver.
/// It serves as a source of truth for DNS queries inflight.
/// It serves for DNS packet spoofing.
pub const PendingTable = struct {
    map: std.AutoHashMap(u16, PendingQuery),
    mutex: std.Io.Mutex,
    rng: std.Random.DefaultPrng,
    gpa: std.mem.Allocator,
    io: std.Io,

    /// Most entries the table will hold; `appendQuery` refuses past it (P1.5).
    /// At most the 16-bit ID space, so a free proxy ID always exists below it.
    max_pending: usize,
    /// Queries refused at the cap since the last `takeShed`. Guarded by
    /// `mutex`, like everything else here — it only changes inside
    /// `appendQuery`'s critical section anyway.
    shed: u64 = 0,

    pub fn init(gpa: std.mem.Allocator, io: std.Io, seed: u64, max_pending: usize) PendingTable {
        std.debug.assert(max_pending >= 1 and max_pending <= std.math.maxInt(u16) + 1);
        return PendingTable{
            .map = std.AutoHashMap(u16, PendingQuery).init(gpa),
            .mutex = std.Io.Mutex.init,
            .rng = std.Random.DefaultPrng.init(seed),
            .gpa = gpa,
            .io = io,
            .max_pending = max_pending,
        };
    }

    pub fn deinit(self: *PendingTable) void {
        var it = self.map.valueIterator();
        while (it.next()) |q| self.gpa.free(q.query);
        self.map.deinit();
    }

    /// Frees an entry's copy of its query on the way out of the table.
    fn release(self: *PendingTable, q: PendingQuery) PendingQuery {
        self.gpa.free(q.query);
        var out = q;
        out.query = &.{};
        return out;
    }

    /// Appends a query to the pending table and generate a random u16 integer value
    /// as the proxy_id. Provides mechanism to retry if deduping proxy_id.
    ///
    /// Returns `error.TableFull` once `max_pending` entries are in flight — the
    /// P1.5 bound. Checked before any ID is drawn, which is what keeps a full
    /// table cheap: the old guard only fired at 65,536 entries, after 16 random
    /// draws and a linear scan of the whole ID space, all under this mutex, for
    /// every query a flood sent.
    ///
    /// `pending_query.query` is copied, and the copy gets the proxy ID written
    /// into its first two bytes, ready to re-send as-is. The caller still owns
    /// its own buffer, and must write the same ID into it before sending.
    pub fn appendQuery(self: *PendingTable, pending_query: PendingQuery) !u16 {
        // Before the lock: an allocation has no business inside the critical
        // section every reply and every forward contends on.
        const copy = try self.gpa.dupe(u8, pending_query.query);
        errdefer self.gpa.free(copy);

        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);

        if (self.map.count() >= self.max_pending) {
            self.shed +|= 1;
            return error.TableFull;
        }

        const proxy_id = try self.claimId();
        if (copy.len >= 2) std.mem.writeInt(u16, copy[0..2], proxy_id, .big);
        var stored = pending_query;
        stored.query = copy;
        self.map.putAssumeCapacity(proxy_id, stored);
        return proxy_id;
    }

    /// Draws a proxy ID not in use and reserves map capacity for it. Holds the
    /// lock's invariants: called only from `appendQuery`, under the mutex.
    fn claimId(self: *PendingTable) !u16 {
        try self.map.ensureUnusedCapacity(1);

        var attempts: u16 = 0;
        while (attempts < 16) : (attempts += 1) {
            const proxy_id: u16 = self.rng.random().int(u16);
            if (!self.map.contains(proxy_id)) return proxy_id;
        }

        // Rare: keep scanning linearly
        const base = self.rng.random().int(u16);
        var id: u32 = 0;
        while (id <= std.math.maxInt(u16)) : (id += 1) {
            const proxy_id: u16 = base +% @as(u16, @truncate(id));
            if (!self.map.contains(proxy_id)) return proxy_id;
        }

        return error.IdSpaceExhausted;
    }

    /// Returns and resets the number of queries refused at the cap.
    ///
    /// A count rather than a log line per refusal, because the refusals arrive
    /// at flood rate: logging each one would turn a shed datagram into a write
    /// to stderr, which is the resource the cap exists to protect. The sweeper
    /// reports this once a tick instead.
    pub fn takeShed(self: *PendingTable) u64 {
        self.mutex.lock(self.io) catch return 0;
        defer self.mutex.unlock(self.io);

        const shed = self.shed;
        self.shed = 0;
        return shed;
    }

    /// Looks up an entry **without** removing it.
    ///
    /// The dispatcher needs this to validate a reply before consuming the entry.
    /// If it used `complete` first, a forged packet that guessed the proxy ID
    /// would delete the pending query as a side effect of being rejected —
    /// denying service to the real reply that arrives moments later, and leaving
    /// nothing for the sweeper to SERVFAIL. Peek, verify, then complete.
    pub fn peek(self: *PendingTable, proxy_id: u16) ?PendingQuery {
        self.mutex.lock(self.io) catch {
            std.log.err("Failed to acquire lock while peeking pending query...", .{});
            return null;
        };
        defer self.mutex.unlock(self.io);

        return self.map.get(proxy_id);
    }

    /// Attempts to acquire a mutex then fetchRemove a entry by proxy_id
    pub fn complete(self: *PendingTable, proxy_id: u16) ?PendingQuery {
        self.mutex.lock(self.io) catch {
            std.log.err("Failed to acquire lock while completing pending query...", .{});
            return null;
        };
        defer self.mutex.unlock(self.io);

        if (self.map.fetchRemove(proxy_id)) |query| {
            return self.release(query.value);
        }

        return null;
    }

    /// Copies out every entry whose current attempt has timed out but whose
    /// deadline has not passed, for the sweeper to re-send (P4.3).
    ///
    /// Reports and changes nothing: an entry stays due, and is reported again
    /// next sweep, until `noteResend` moves its `retry_at`. So a re-send the
    /// sweeper could not make is retried rather than forgotten.
    pub fn dueRetries(self: *PendingTable, now: i64, out: *Retries) void {
        self.mutex.lock(self.io) catch return;
        defer self.mutex.unlock(self.io);

        var it = self.map.iterator();
        while (it.next()) |entry| {
            const q = entry.value_ptr;
            if (q.retry_at > now or q.expires_at <= now) continue;
            const start = out.bytes.items.len;
            out.bytes.appendSlice(self.gpa, q.query) catch return;
            out.items.append(self.gpa, .{
                .proxy_id = entry.key_ptr.*,
                .upstream = q.upstream,
                .tried = q.tried,
                .attempts = q.attempts,
                .start = start,
                .len = q.query.len,
            }) catch {
                out.bytes.shrinkRetainingCapacity(start);
                return;
            };
        }
    }

    /// Records that a query is being re-sent to `upstream`, and schedules the
    /// attempt after it. Called **before** the send, so a reply quick enough
    /// to beat the sweeper back is already from an upstream in `tried`.
    ///
    /// Returns false when the entry is gone — answered, or swept, since
    /// `dueRetries` copied it — and then there is nothing to send.
    pub fn noteResend(self: *PendingTable, proxy_id: u16, upstream: u8, retry_at: i64) bool {
        self.mutex.lock(self.io) catch return false;
        defer self.mutex.unlock(self.io);

        const q = self.map.getPtr(proxy_id) orelse return false;
        q.upstream = upstream;
        q.tried |= upstreams.bit(upstream);
        q.attempts +|= 1;
        q.retry_at = retry_at;
        return true;
    }

    /// Removes every entry past its deadline, appending each evicted
    /// `PendingQuery` to `evicted` so the caller can answer the clients whose
    /// queries were abandoned.
    ///
    /// The table deliberately does **not** send anything itself. It holds no
    /// socket, and keeping it that way is what lets the whole suite below run
    /// without a live one — the reporting/sending split is the same shape as
    /// pulling logic out of `handleQuery` to make it testable.
    ///
    /// `evicted` must use the same allocator the table was built with. It is
    /// appended to, never cleared, so the caller controls reuse:
    /// `clearRetainingCapacity` between sweeps avoids reallocating every second.
    pub fn sweepExpiredQueries(self: *PendingTable, evicted: *std.ArrayList(PendingQuery)) void {
        self.mutex.lock(self.io) catch {
            std.log.err("Failed to acquire lock on sweeper loop...", .{});
            return;
        };
        defer self.mutex.unlock(self.io);

        const now: i64 = @intCast(std.Io.Timestamp.now(self.io, std.Io.Clock.boot).nanoseconds);
        var dead_queries = std.ArrayList(u16).initCapacity(self.gpa, 64) catch {
            std.log.err("Failed to initialize dead query array list...", .{});
            return;
        };
        defer dead_queries.deinit(self.gpa);

        var pending_iter = self.map.iterator();
        while (pending_iter.next()) |entry| {
            if (entry.value_ptr.expires_at <= now) {
                dead_queries.append(self.gpa, entry.key_ptr.*) catch break;
            }
        }
        for (dead_queries.items) |id| {
            const kv = self.map.fetchRemove(id) orelse continue;
            // If the report can't be recorded the entry is still evicted.
            // Holding a slot open because we failed to allocate a notification
            // would turn a transient OOM into a permanently leaked proxy ID.
            evicted.append(self.gpa, self.release(kv.value)) catch {};
        }
    }
};

const testing = std.testing;

/// Every proxy ID — the largest cap the table accepts, and what the tests that
/// are not about the cap use so it never interferes.
const id_space: usize = std.math.maxInt(u16) + 1;

/// A `PendingQuery` expiring `offset_ns` from now — negative for already-expired.
/// Deliberately reads the *same clock and unit* the sweeper does: if the two
/// ever drift apart — different unit (bug B1) or different clock — the sweep
/// tests below fail instead of the table quietly never expiring anything.
fn queryExpiringIn(io: std.Io, client_id: u16, offset_ns: i64) PendingQuery {
    const now: i64 = @intCast(std.Io.Timestamp.now(io, std.Io.Clock.boot).nanoseconds);
    return .{
        .client_id = client_id,
        .client_addr = std.Io.net.IpAddress.parse("127.0.0.1", 5354) catch unreachable,
        .question_hash = 0,
        .question_len = 0,
        .edns = .none,
        .expires_at = now + offset_ns,
    };
}

/// A 12-byte header followed by `question` — the shape `hashQuestion` slices.
fn msgWithQuestion(comptime question: []const u8) [12 + question.len]u8 {
    var msg: [12 + question.len]u8 = @splat(0);
    @memcpy(msg[12..], question);
    return msg;
}

test "hashQuestion matches only on identical question bytes" {
    const a = msgWithQuestion("\x03ads\x07example\x03com\x00\x00\x01\x00\x01");
    const qlen: u16 = a.len - 12;

    // Same bytes, same seed -> same hash. This is the whole mechanism: the
    // upstream echoes our question, so a genuine reply hashes identically.
    try testing.expectEqual(
        hashQuestion(99, &a, qlen).?,
        hashQuestion(99, &a, qlen).?,
    );

    // A different question must not match — this is the forged-reply case.
    const b = msgWithQuestion("\x03ads\x07example\x03net\x00\x00\x01\x00\x01");
    try testing.expect(hashQuestion(99, &a, qlen).? != hashQuestion(99, &b, qlen).?);

    // Trailing answer records must not disturb the hash: only the question
    // range is covered, so a real reply (question + answers) still matches.
    var with_answers: [a.len + 32]u8 = @splat(0xAB);
    @memcpy(with_answers[0..a.len], &a);
    try testing.expectEqual(hashQuestion(99, &a, qlen).?, hashQuestion(99, &with_answers, qlen).?);

    // Per-process seed: the same question under a different seed differs, so a
    // collision cannot be precomputed offline.
    try testing.expect(hashQuestion(1, &a, qlen).? != hashQuestion(2, &a, qlen).?);

    // Too short to hold the claimed question -> null, never a bogus match. A
    // forged reply truncated mid-question hits this.
    try testing.expect(hashQuestion(99, &a, qlen + 1) == null);
    try testing.expect(hashQuestion(99, a[0..12], qlen) == null);
}

test "appendQuery then complete round trips, and complete is idempotent" {
    var table = PendingTable.init(testing.allocator, testing.io, 0x5EED, id_space);
    defer table.deinit();

    const proxy_id = try table.appendQuery(queryExpiringIn(testing.io, 0xABCD, std.time.ns_per_s));
    try testing.expectEqual(@as(u32, 1), table.map.count());

    // The proxy ID is what goes on the wire; the client ID is what must come
    // back out, or the dispatcher restores the wrong ID onto the reply.
    const entry = table.complete(proxy_id).?;
    try testing.expectEqual(@as(u16, 0xABCD), entry.client_id);
    try testing.expectEqual(@as(u32, 0), table.map.count());

    // Completing twice must not resurrect or double-report the entry: the
    // upstream can legitimately send a duplicate reply.
    try testing.expect(table.complete(proxy_id) == null);
    try testing.expect(table.complete(0xFFFF) == null);
}

test "sweep removes expired entries and leaves live ones (B1 regression)" {
    var table = PendingTable.init(testing.allocator, testing.io, 1, id_space);
    defer table.deinit();

    // One entry a second past its deadline, one a full hour out.
    const dead = try table.appendQuery(queryExpiringIn(testing.io, 1, -std.time.ns_per_s));
    const live = try table.appendQuery(queryExpiringIn(testing.io, 2, 3600 * std.time.ns_per_s));
    try testing.expectEqual(@as(u32, 2), table.map.count());

    var evicted: std.ArrayList(PendingQuery) = .empty;
    defer evicted.deinit(testing.allocator);
    table.sweepExpiredQueries(&evicted);

    // The sweeper must hand back what it evicted, or the caller cannot SERVFAIL
    // the abandoned client — the entry would vanish as silently as before.
    try testing.expectEqual(@as(usize, 1), evicted.items.len);
    try testing.expectEqual(@as(u16, 1), evicted.items[0].client_id);

    // This is the assertion B1 failed. The writer stored nanoseconds and the
    // sweeper compared milliseconds, so `expires_at <= now` was never true and
    // *nothing* was ever swept — the table just filled until every query
    // errored. If the two sides ever drift apart in unit again, `dead` survives
    // and this fails.
    try testing.expectEqual(@as(u32, 1), table.map.count());
    try testing.expect(table.complete(dead) == null);
    try testing.expect(table.complete(live) != null);
}

test "sweep is a no-op when nothing has expired" {
    var table = PendingTable.init(testing.allocator, testing.io, 2, id_space);
    defer table.deinit();

    for (0..8) |i| {
        _ = try table.appendQuery(queryExpiringIn(testing.io, @intCast(i), 3600 * std.time.ns_per_s));
    }
    var evicted: std.ArrayList(PendingQuery) = .empty;
    defer evicted.deinit(testing.allocator);
    table.sweepExpiredQueries(&evicted);

    try testing.expectEqual(@as(u32, 8), table.map.count());
    // Nothing expired, so nothing to notify: a spurious SERVFAIL to a client
    // whose query is still in flight would be worse than staying quiet.
    try testing.expectEqual(@as(usize, 0), evicted.items.len);
}

test "appendQuery hands out distinct proxy IDs" {
    var table = PendingTable.init(testing.allocator, testing.io, 0xC0FFEE, id_space);
    defer table.deinit();

    // A reused proxy ID would silently overwrite an in-flight query, so the
    // collision retry has to actually work. 4096 draws from a 16-bit space is
    // enough for the birthday problem to make repeats near-certain if the
    // retry were broken.
    var seen = std.AutoHashMap(u16, void).init(testing.allocator);
    defer seen.deinit();

    for (0..4096) |i| {
        const id = try table.appendQuery(queryExpiringIn(testing.io, @intCast(i), std.time.ns_per_s));
        try testing.expect(!seen.contains(id));
        try seen.put(id, {});
    }
    try testing.expectEqual(@as(u32, 4096), table.map.count());
}

test "appendQuery refuses at max_pending, counts the refusals, and recovers" {
    var table = PendingTable.init(testing.allocator, testing.io, 11, 3);
    defer table.deinit();

    var ids: [3]u16 = undefined;
    for (&ids, 0..) |*id, i| {
        id.* = try table.appendQuery(queryExpiringIn(testing.io, @intCast(i), 3600 * std.time.ns_per_s));
    }

    // At the cap: refused, and refused without touching what is in flight.
    try testing.expectError(error.TableFull, table.appendQuery(
        queryExpiringIn(testing.io, 0xBAD, 3600 * std.time.ns_per_s),
    ));
    try testing.expectError(error.TableFull, table.appendQuery(
        queryExpiringIn(testing.io, 0xBAD, 3600 * std.time.ns_per_s),
    ));
    try testing.expectEqual(@as(u32, 3), table.map.count());
    for (ids, 0..) |id, i| try testing.expectEqual(@as(u16, @intCast(i)), table.peek(id).?.client_id);

    // Every refusal is counted, and reading the count resets it — the sweeper
    // reports a per-tick figure, not a running total.
    try testing.expectEqual(@as(u64, 2), table.takeShed());
    try testing.expectEqual(@as(u64, 0), table.takeShed());

    // A completed query frees its slot for the next one: the cap bounds
    // occupancy, not the total ever admitted.
    try testing.expect(table.complete(ids[1]) != null);
    _ = try table.appendQuery(queryExpiringIn(testing.io, 3, 3600 * std.time.ns_per_s));
    try testing.expectEqual(@as(u64, 0), table.takeShed());
}

test "appendQuery fails cleanly once the 16-bit ID space is full" {
    var table = PendingTable.init(testing.allocator, testing.io, 7, id_space);
    defer table.deinit();

    // Fill every one of the 65,536 possible proxy IDs. The tail of this loop
    // exercises the linear-scan fallback with only a handful of free slots left.
    const capacity = @as(usize, std.math.maxInt(u16)) + 1;
    for (0..capacity) |i| {
        _ = try table.appendQuery(queryExpiringIn(testing.io, @truncate(i), 3600 * std.time.ns_per_s));
    }
    try testing.expectEqual(@as(u32, capacity), table.map.count());

    // Full table must return an error rather than hang, spin, or overwrite a
    // live entry. Note this pins the *behavior*, not the guard: the old
    // `>= maxInt(u32)` guard (bug B5) also ended up here, just after a futile
    // 65k-entry scan under the mutex. What B5 cost was time, which a test
    // cannot assert on without being flaky. Since P1.5 the ID space is simply
    // the largest cap, so a full one is `TableFull` like any other.
    try testing.expectError(error.TableFull, table.appendQuery(
        queryExpiringIn(testing.io, 0, 3600 * std.time.ns_per_s),
    ));
    try testing.expectEqual(@as(u32, capacity), table.map.count());

    // And the table is still usable once something frees up.
    const freed = table.complete(0x1234);
    try testing.expect(freed != null);
    _ = try table.appendQuery(queryExpiringIn(testing.io, 0, 3600 * std.time.ns_per_s));
}

test "peek does not consume the entry" {
    var table = PendingTable.init(testing.allocator, testing.io, 3, id_space);
    defer table.deinit();

    const id = try table.appendQuery(queryExpiringIn(testing.io, 0x4242, std.time.ns_per_s));

    // Repeated peeks must all succeed. The dispatcher rejects a forged reply by
    // peeking and walking away; if that removed the entry, one guessed proxy ID
    // would be enough to kill a legitimate in-flight query.
    try testing.expectEqual(@as(u16, 0x4242), table.peek(id).?.client_id);
    try testing.expectEqual(@as(u16, 0x4242), table.peek(id).?.client_id);
    try testing.expectEqual(@as(u32, 1), table.map.count());

    // And the real reply can still complete it afterwards.
    try testing.expectEqual(@as(u16, 0x4242), table.complete(id).?.client_id);
    try testing.expect(table.peek(id) == null);
}

test "appendQuery keeps its own copy, stamped with the proxy ID" {
    var table = PendingTable.init(testing.allocator, testing.io, 21, id_space);
    // Entries left in the table at `deinit` are freed there; the testing
    // allocator fails this test if any copy leaks.
    defer table.deinit();

    var caller = [_]u8{ 0xAB, 0xCD, 1, 2, 3 };
    var q = queryExpiringIn(testing.io, 0xABCD, std.time.ns_per_s);
    q.query = &caller;
    const id = try table.appendQuery(q);

    // The caller's buffer is untouched: it is the caller's to rewrite and send.
    try testing.expectEqualSlices(u8, &.{ 0xAB, 0xCD, 1, 2, 3 }, &caller);
    caller[2] = 0xFF;

    const stored = table.peek(id).?.query;
    try testing.expectEqual(id, std.mem.readInt(u16, stored[0..2], .big));
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, stored[2..]);

    // `complete` frees the copy and hands back an entry that no longer
    // points at it.
    try testing.expectEqual(@as(usize, 0), table.complete(id).?.query.len);

    // Left for `deinit` to free.
    _ = try table.appendQuery(q);
}

test "a refused append frees its copy" {
    var table = PendingTable.init(testing.allocator, testing.io, 22, 1);
    defer table.deinit();

    var q = queryExpiringIn(testing.io, 1, std.time.ns_per_s);
    q.query = &.{ 0, 0, 9 };
    _ = try table.appendQuery(q);
    // The testing allocator catches the leak if the copy is not freed on
    // this path.
    try testing.expectError(error.TableFull, table.appendQuery(q));
}

test "dueRetries reports timed-out attempts until noteResend reschedules them" {
    var table = PendingTable.init(testing.allocator, testing.io, 23, id_space);
    defer table.deinit();
    var retries: Retries = .{};
    defer retries.deinit(testing.allocator);

    const now: i64 = @intCast(std.Io.Timestamp.now(testing.io, std.Io.Clock.boot).nanoseconds);
    const hour = 3600 * std.time.ns_per_s;

    var due = queryExpiringIn(testing.io, 1, hour);
    due.query = &.{ 0, 0, 0xD1 };
    due.retry_at = now - 1;
    const due_id = try table.appendQuery(due);

    var waiting = queryExpiringIn(testing.io, 2, hour);
    waiting.query = &.{ 0, 0, 0xD2 };
    waiting.retry_at = now + hour;
    _ = try table.appendQuery(waiting);

    // Past its deadline: the sweep's to SERVFAIL, never re-sent.
    var dead = queryExpiringIn(testing.io, 3, -std.time.ns_per_s);
    dead.retry_at = now - 1;
    _ = try table.appendQuery(dead);

    table.dueRetries(now, &retries);
    try testing.expectEqual(@as(usize, 1), retries.items.items.len);
    const item = retries.items.items[0];
    try testing.expectEqual(due_id, item.proxy_id);
    try testing.expectEqual(@as(u8, 1), item.attempts);
    // The copy is the stored query, proxy ID and all.
    const bytes = retries.query(item);
    try testing.expectEqual(due_id, std.mem.readInt(u16, bytes[0..2], .big));
    try testing.expectEqual(@as(u8, 0xD1), bytes[2]);

    // Not rescheduled: still due, so a re-send that failed is tried again.
    retries.clearRetainingCapacity();
    table.dueRetries(now, &retries);
    try testing.expectEqual(@as(usize, 1), retries.items.items.len);

    // Rescheduled: recorded on the entry, and no longer due.
    try testing.expect(table.noteResend(due_id, 2, now + hour));
    const after = table.peek(due_id).?;
    try testing.expectEqual(@as(u8, 2), after.upstream);
    try testing.expectEqual(upstreams.bit(0) | upstreams.bit(2), after.tried);
    try testing.expectEqual(@as(u8, 2), after.attempts);
    retries.clearRetainingCapacity();
    table.dueRetries(now, &retries);
    try testing.expectEqual(@as(usize, 0), retries.items.items.len);

    // Answered in the meantime: nothing to re-send.
    _ = table.complete(due_id);
    try testing.expect(!table.noteResend(due_id, 1, now + hour));
}

// One line of guard per container. `refAllDecls` is shallow and 0.16.0 has no
// recursive variant, so a type that is not named here has its methods left
// unanalysed — see resource_record.zig, where exactly that let a `pub fn` ship
// broken through four merged PRs and CI.
test "refAllDecls" {
    testing.refAllDecls(@This());
    testing.refAllDecls(PendingQuery);
    testing.refAllDecls(PendingTable);
    testing.refAllDecls(Retries);
}
