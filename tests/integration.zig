//! End-to-end cases against a running `vortex`, over real UDP sockets.
//!
//! These are the coverage `zig build test`'s unit suite structurally cannot
//! provide: `handleQuery`, `dispatcherLoop` and the ingress loop are socket
//! plumbing, and everything in them that could be extracted into a pure
//! function over bytes already has been. See next_steps.md P2.5, and
//! [harness.zig](harness.zig) for how a case gets its Vortex.
//!
//! Each case is one scenario from the table in that document — the manual `dig`
//! runs that were, until now, the only evidence this layer worked at all. Two
//! of them (`upstream reply overflows our buffer`, `upstream echoes the right
//! ID with the wrong question`) found real bugs that the entire unit suite
//! passed straight through, which is the argument for the harness existing.
//!
//! **Conventions.**
//!
//! * Expectations are built by [wire.zig](wire.zig), which shares no code with
//!   `src/dns`. Two independent encoders agreeing is evidence; one encoder
//!   checked against itself is not.
//! * Every case gets its own Vortex, so nothing leaks between them — not a
//!   cache entry, not a pending-table slot, not a port.
//! * The cache is off unless the case is about the cache. It would otherwise
//!   turn "did the query reach upstream?" into a question about test ordering.
//! * Names come from RFC 2606 / RFC 6761 reserved space, so a case that
//!   somehow escaped to a real resolver still could not hit a real domain.
//!
//! **Runtime.** Two cases wait out Vortex's 5-second upstream deadline, so the
//! suite takes ~13s wall. That is the price of covering the timeout path, and
//! the timeout path is where the P1.3/P1.4 interaction bug lived.

const std = @import("std");

const harness = @import("harness.zig");
const wire = @import("wire.zig");

const testing = std.testing;
const Instance = harness.Instance;

/// Vortex SERVFAILs a query its upstream never answered after a 5s deadline,
/// swept on a 1s tick — so up to 6s, and no less than 5.
const upstream_deadline_ms = 5_000;
const sweep_interval_ms = 1_000;

// ── Forwarding ────────────────────────────────────────────────────────────

test "a forwarded query returns with the client's transaction ID restored" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // Deliberately not the ID that goes on the wire upstream: the whole point
    // of the pending table is that Vortex substitutes a random proxy ID and
    // puts this one back on the way out.
    const client_id: u16 = 0xAB12;

    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, client_id, "forward.example.com", .{});
    try vortex.sendQuery(query);

    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);

    // The question must arrive byte for byte — the dispatcher hashes exactly
    // these bytes to decide whether the answer belongs to this query.
    const q_end = try wire.questionEnd(query);
    try testing.expectEqualSlices(u8, query[12..q_end], forwarded.data[12..q_end]);

    // And the ID must *not* be ours. If Vortex forwarded the client's ID
    // verbatim, an off-path attacker who saw the client's query would know the
    // ID to forge a reply with.
    try testing.expect(wire.id(forwarded.data) != client_id);

    var reply_buf: [wire.max_message]u8 = undefined;
    const reply = try wire.reply(&reply_buf, forwarded.data, .{
        .addresses = &.{.{ 203, 0, 113, 7 }},
        .ttl = 300,
    });
    try vortex.sendUpstreamReply(&forwarded.from, reply);

    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);

    try testing.expectEqual(client_id, wire.id(answer));
    try testing.expect(wire.isResponse(answer));
    try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(answer));
    try testing.expectEqual(@as(u16, 1), wire.ancount(answer));

    // The payload is relayed untouched, which is the other half of "restored
    // ID": rewriting two bytes must not disturb anything after them.
    const answer_q_end = try wire.questionEnd(answer);
    try testing.expectEqual(
        [4]u8{ 203, 0, 113, 7 },
        try wire.firstAnswerAddress(answer, answer_q_end),
    );
}

// ── Blocking ──────────────────────────────────────────────────────────────

test "under VORTEX_BLOCK_RESPONSE=nxdomain, an exact-blocked name gets NXDOMAIN and an SOA" {
    // The pre-P4.1 answer, now one strategy of three. Its byte-level checks
    // are kept: the SOA shape below is shared by `nodata`.
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .block_response = "nxdomain" });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // Mixed case on purpose. The C1 regression was that the *parsed* copy used
    // for the lookup was not lowercased, so `AdS.Example.COM` sailed past a
    // blocklist holding `ads.example.com`.
    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, 0x1234, "AdS.Example.COM", .{});
    try vortex.sendQuery(query);

    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);

    try testing.expectEqual(@as(u16, 0x1234), wire.id(answer));
    try testing.expectEqual(@as(u4, wire.RCode.name_error), wire.rcode(answer));
    try testing.expectEqual(@as(u16, 1), wire.qdcount(answer));
    try testing.expectEqual(@as(u16, 0), wire.ancount(answer));

    // NSCOUNT=1 is what makes the block *cacheable* by the client (RFC 2308).
    // Without the SOA the client re-asks for every lookup, which is the C2 bug.
    try testing.expectEqual(@as(u16, 1), wire.nscount(answer));

    // The question is echoed with its original casing intact — only the copy
    // the filters saw was folded.
    const q_end = try wire.questionEnd(answer);
    try testing.expectEqualSlices(u8, query[12..q_end], answer[12..q_end]);

    // Header + question + exactly one 34-byte SOA, and nothing else.
    try testing.expectEqual(q_end + 34, answer.len);

    const soa = answer[q_end..];
    try testing.expectEqual(@as(u16, 0xC00C), std.mem.readInt(u16, soa[0..2], .big));
    try testing.expectEqual(@as(u16, wire.Type.soa), std.mem.readInt(u16, soa[2..4], .big));
    try testing.expectEqual(@as(u16, wire.class_in), std.mem.readInt(u16, soa[4..6], .big));

    // The datagram never left the process: a synthesized answer that still made
    // an upstream round trip would be a block that leaks the lookup.
    try vortex.expectNoUpstreamQuery(200);
}

test "by default a blocked A gets 0.0.0.0 and a blocked AAAA gets ::, each with a 60 s TTL" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;

    // A: one answer, 0.0.0.0, no SOA, and the question echoed with its case.
    const query = wire.query(&query_buf, 0x4101, "AdS.Example.COM", .{});
    try vortex.sendQuery(query);
    const a = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0x4101), wire.id(a));
    try testing.expect(wire.isNullIpBlock(a));
    const q_end = try wire.questionEnd(a);
    try testing.expectEqualSlices(u8, query[12..q_end], a[12..q_end]);
    try testing.expectEqual(q_end + 16, a.len);
    try testing.expectEqual(@as(u32, 60), try wire.firstAnswerTtl(a, q_end));
    try vortex.expectNoUpstreamQuery(200);

    // AAAA: one answer of type AAAA, 16 zero bytes.
    try vortex.sendQuery(wire.query(&query_buf, 0x4102, "ads.example.com", .{ .qtype = wire.Type.aaaa }));
    const aaaa = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(aaaa));
    try testing.expectEqual(@as(u16, 1), wire.ancount(aaaa));
    try testing.expectEqual(@as(u16, 0), wire.nscount(aaaa));
    const rr = aaaa[try wire.questionEnd(aaaa)..];
    try testing.expectEqual(@as(usize, 28), rr.len);
    try testing.expectEqual(@as(u16, 0xC00C), std.mem.readInt(u16, rr[0..2], .big));
    try testing.expectEqual(@as(u16, wire.Type.aaaa), std.mem.readInt(u16, rr[2..4], .big));
    try testing.expectEqual(@as(u32, 60), std.mem.readInt(u32, rr[6..10], .big));
    try testing.expectEqual(@as(u16, 16), std.mem.readInt(u16, rr[10..12], .big));
    try testing.expectEqualSlices(u8, &@as([16]u8, @splat(0)), rr[12..]);
}

test "by default a blocked HTTPS query gets NODATA, not an address" {
    // Browsers send HTTPS (type 65) next to A and AAAA. An address record in
    // reply to it would be malformed, so it gets the negative answer instead.
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0x4201, "ads.example.com", .{ .qtype = 65 }));
    const answer = try vortex.recvClient(&buf, harness.default_timeout_ms);

    try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(answer));
    try testing.expectEqual(@as(u16, 0), wire.ancount(answer));
    try testing.expectEqual(@as(u16, 1), wire.nscount(answer)); // the SOA, so it caches
    try vortex.expectNoUpstreamQuery(200);
}

test "under VORTEX_BLOCK_RESPONSE=nodata, a blocked A gets NODATA" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .block_response = "nodata" });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0x4301, "ads.example.com", .{}));
    const answer = try vortex.recvClient(&buf, harness.default_timeout_ms);

    try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(answer));
    try testing.expectEqual(@as(u16, 0), wire.ancount(answer));
    try testing.expectEqual(@as(u16, 1), wire.nscount(answer));
    try testing.expectEqual(@as(u16, wire.Type.soa), std.mem.readInt(u16, answer[try wire.questionEnd(answer) + 2 ..][0..2], .big));
}

test "a malformed VORTEX_BLOCK_RESPONSE refuses to start, naming the value" {
    var result = try harness.runUntilExit(testing.io, testing.allocator, .{
        .block_response = "0.0.0.0",
    });
    defer result.deinit(testing.allocator);

    try testing.expect(result.failed());
    try testing.expect(std.mem.indexOf(u8, result.stderr, "VORTEX_BLOCK_RESPONSE") != null);
}

test "a suffix-blocked subdomain is answered locally" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // `adnetwork.example` is in the suffix fixture; this name is three labels
    // below it, so only the parent-label walk can match it.
    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, 0x55AA, "a.b.c.adnetwork.example", .{});
    try vortex.sendQuery(query);

    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);

    try testing.expectEqual(@as(u16, 0x55AA), wire.id(answer));
    try testing.expect(wire.isNullIpBlock(answer));
    try vortex.expectNoUpstreamQuery(200);
}

test "a name under no list is forwarded rather than blocked" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // The counterpart to the two cases above, and the one that would catch a
    // blocklist that matched everything — which is exactly what an over-eager
    // suffix walk produces, and what no unit test of `decide` alone can rule
    // out at the datapath level.
    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, 0x0101, "allowed.example.com", .{});
    try vortex.sendQuery(query);

    var upstream_buf: [wire.max_message]u8 = undefined;
    _ = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);
}

// ── Header validation on ingress ──────────────────────────────────────────

test "a non-standard opcode is answered NOTIMP with every count zeroed" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, 0x7777, "iquery.example.com", .{ .opcode = 1 });
    try vortex.sendQuery(query);

    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);

    try testing.expectEqual(@as(usize, 12), answer.len);
    try testing.expectEqual(@as(u16, 0x7777), wire.id(answer));
    try testing.expectEqual(@as(u4, wire.RCode.not_implemented), wire.rcode(answer));
    try testing.expect(wire.isResponse(answer));

    // The opcode is echoed, so the client can tell which of its outstanding
    // requests was refused.
    try testing.expectEqual(@as(u4, 1), wire.opcode(answer));

    // No question is echoed: for an IQUERY there may not be one to echo, and
    // claiming a section that isn't there is what makes a reply unparseable.
    try testing.expectEqual(@as(u16, 0), wire.qdcount(answer));
    try testing.expectEqual(@as(u16, 0), wire.ancount(answer));
    try testing.expectEqual(@as(u16, 0), wire.nscount(answer));
    try testing.expectEqual(@as(u16, 0), wire.arcount(answer));

    try vortex.expectNoUpstreamQuery(200);
}

test "QDCOUNT other than 1 is answered FORMERR" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, 0x2222, "two.example.com", .{ .qdcount = 2 });
    try vortex.sendQuery(query);

    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);

    try testing.expectEqual(@as(usize, 12), answer.len);
    try testing.expectEqual(@as(u16, 0x2222), wire.id(answer));
    try testing.expectEqual(@as(u4, wire.RCode.format_error), wire.rcode(answer));
    try testing.expectEqual(@as(u16, 0), wire.qdcount(answer));
    try vortex.expectNoUpstreamQuery(200);
}

test "a datagram with QR=1 is dropped, never answered (C3 regression)" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // This is the reflector case, and it is the one rejection that must stay
    // silent. Answering a *response* turns Vortex into an amplifier: an
    // attacker spoofs a victim's source address, and every packet they send
    // produces one from us to the victim.
    //
    // Note what makes this testable end to end at all — a unit test can assert
    // `validateQuery` returns `.is_response`, but only a live socket can prove
    // nothing was put on the wire.
    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, 0x3333, "reflect.example.com", .{ .response = true });
    try vortex.sendQuery(query);

    try vortex.expectNoClientReply(500);
    try vortex.expectNoUpstreamQuery(200);
}

test "a query larger than the ingress buffer gets a 12-byte FORMERR and is not forwarded" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // Vortex receives into a 4096-byte buffer, so this datagram arrives with
    // its tail already gone. Parsing the prefix would mean acting on a question
    // only half of which was received.
    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, 0x4444, "huge.example.com", .{ .padding = 5000 });
    try testing.expect(query.len > 4096);
    try vortex.sendQuery(query);

    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);

    try testing.expectEqual(@as(usize, 12), answer.len);
    try testing.expectEqual(@as(u16, 0x4444), wire.id(answer));
    try testing.expectEqual(@as(u4, wire.RCode.format_error), wire.rcode(answer));

    // The reply is two orders of magnitude smaller than the query, so this
    // path carries no amplification value — which is why it is safe to answer
    // at all rather than drop.
    try testing.expect(answer.len < query.len);

    try vortex.expectNoUpstreamQuery(200);
}

// ── The dispatcher's reply path ───────────────────────────────────────────

test "an upstream reply larger than the buffer is relayed with TC=1" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, 0x5151, "big.example.com", .{});
    try vortex.sendQuery(query);

    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);

    // Past Vortex's 4096-byte dispatcher buffer, so the tail is discarded on
    // receive and what reaches the client is a prefix of a DNS message.
    var reply_buf: [wire.max_message]u8 = undefined;
    const reply = try wire.reply(&reply_buf, forwarded.data, .{
        .addresses = &.{.{ 198, 51, 100, 1 }},
        .min_len = 5000,
    });
    try testing.expect(reply.len > 4096);
    try vortex.sendUpstreamReply(&forwarded.from, reply);

    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);

    // This is the bug the manual run caught: without TC the client parses a
    // silently corrupt message and has no way to know. TC=1 makes it an honest
    // failure the client can act on by retrying over TCP.
    try testing.expect(wire.isTruncated(answer));
    try testing.expectEqual(@as(u16, 0x5151), wire.id(answer));
    try testing.expect(answer.len <= 4096);
    try testing.expect(answer.len < reply.len);
}

test "a silent upstream produces SERVFAIL rather than silence" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, 0x6161, "silent.example.com", .{});

    const started = std.Io.Clock.boot.now(testing.io);
    try vortex.sendQuery(query);

    // Received and deliberately not answered. Reading it matters: it proves
    // the SERVFAIL below came from the *deadline*, not from a send that failed
    // outright, which would arrive far too fast and mean nothing.
    var upstream_buf: [wire.max_message]u8 = undefined;
    _ = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);

    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(
        &client_buf,
        upstream_deadline_ms + sweep_interval_ms + harness.default_timeout_ms,
    );
    const elapsed_ms: u64 = @intCast(started.untilNow(testing.io, .boot).toMilliseconds());

    try testing.expectEqual(@as(u16, 0x6161), wire.id(answer));
    try testing.expectEqual(@as(u4, wire.RCode.server_failure), wire.rcode(answer));
    try testing.expect(wire.isResponse(answer));

    // Not before the deadline, which is what separates "the sweeper did its
    // job" from "something else failed fast and happened to produce SERVFAIL".
    try testing.expect(elapsed_ms >= upstream_deadline_ms);
}

test "a reply with the right ID but the wrong question is discarded, and the client still gets SERVFAIL" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, 0x7171, "victim.example.com", .{});

    const started = std.Io.Clock.boot.now(testing.io);
    try vortex.sendQuery(query);

    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);

    // A forgery that guessed the proxy ID — here handed to us, which is
    // strictly more than an off-path attacker gets — but could not reproduce
    // the question. The question hash is what stops it.
    var forged_query_buf: [wire.max_message]u8 = undefined;
    const forged_query = wire.query(
        &forged_query_buf,
        wire.id(forwarded.data),
        "attacker.example.com",
        .{},
    );
    var forged_buf: [wire.max_message]u8 = undefined;
    const forged = try wire.reply(&forged_buf, forged_query, .{
        .addresses = &.{.{ 6, 6, 6, 6 }},
    });
    try vortex.sendUpstreamReply(&forwarded.from, forged);

    // Half one: the forgery is not relayed.
    try vortex.expectNoClientReply(500);

    // Half two, and the half that is the actual regression. Rejecting the
    // forgery must not *consume* the pending entry — an earlier version
    // completed the entry before verifying it, so a forged packet that merely
    // guessed the ID killed the real query as a side effect of being rejected.
    // The attacker failed to inject an answer and still denied service, and the
    // sweeper was left with nothing to SERVFAIL. Both units were correct in
    // isolation; only the interaction was wrong.
    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(
        &client_buf,
        upstream_deadline_ms + sweep_interval_ms + harness.default_timeout_ms,
    );
    const elapsed_ms: u64 = @intCast(started.untilNow(testing.io, .boot).toMilliseconds());

    try testing.expectEqual(@as(u16, 0x7171), wire.id(answer));
    try testing.expectEqual(@as(u4, wire.RCode.server_failure), wire.rcode(answer));
    try testing.expect(elapsed_ms >= upstream_deadline_ms);
}

// ── The cache ─────────────────────────────────────────────────────────────

test "a repeated query is served from cache without a second upstream round trip" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .cache_max_entries = 100 });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    const name = "cached.example.com";

    var query_buf: [wire.max_message]u8 = undefined;
    const first = wire.query(&query_buf, 0x8181, name, .{});
    try vortex.sendQuery(first);

    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);

    var reply_buf: [wire.max_message]u8 = undefined;
    const reply = try wire.reply(&reply_buf, forwarded.data, .{
        .addresses = &.{.{ 192, 0, 2, 55 }},
        .ttl = 300,
    });
    try vortex.sendUpstreamReply(&forwarded.from, reply);

    var client_buf: [wire.max_message]u8 = undefined;
    const miss = try vortex.recvClient(&client_buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0x8181), wire.id(miss));

    // Same question, different transaction ID — the case a cache keyed on the
    // ID would get wrong in both directions.
    var second_buf: [wire.max_message]u8 = undefined;
    const second = wire.query(&second_buf, 0x9292, name, .{});
    try vortex.sendQuery(second);

    // The assertion that makes this a cache test rather than a "did it answer"
    // test: nothing reaches the upstream the second time.
    try vortex.expectNoUpstreamQuery(500);

    var hit_buf: [wire.max_message]u8 = undefined;
    const hit = try vortex.recvClient(&hit_buf, harness.default_timeout_ms);

    // Served from one stored entry, but carrying *this* client's ID.
    try testing.expectEqual(@as(u16, 0x9292), wire.id(hit));
    try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(hit));
    try testing.expectEqual(@as(u16, 1), wire.ancount(hit));

    const q_end = try wire.questionEnd(hit);
    try testing.expectEqual(
        [4]u8{ 192, 0, 2, 55 },
        try wire.firstAnswerAddress(hit, q_end),
    );

    // Aged on the way out, per RFC 2181 §5.2. A hit that handed back the
    // original 300 would tell the client the record is fresher than it is, and
    // a client that re-cached it would hold it past the authoritative expiry.
    try testing.expect(try wire.firstAnswerTtl(hit, q_end) <= 300);
}

// ── Blocklist resilience (P2.2) ───────────────────────────────────────────
//
// These cases are about *acquiring* the lists rather than about answering
// queries, so they assert on whether a name is blocked or forwarded — the only
// evidence of which list generation is live that is visible from outside the
// process.
//
// Note what they deliberately do not need: an HTTP server. The retry, cache and
// fail-policy code is the same for a `.path` source as for a URL, and a path
// can be rewritten mid-test from three lines of setup. What is left uncovered
// out here is HTTP status handling, which `acquire.retryableStatus` and the
// cache-header tests cover as pure functions.

/// A URL with nothing behind it. Port 1 is `tcpmux`, which nothing serves, so a
/// connection is refused immediately rather than hanging until a timeout.
const dead_url = "http://127.0.0.1:1/hosts";

test "P2.2 fail-open: an unreachable list source still starts, blocking nothing" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{
        .blocklist_source = dead_url,
        .suffix_blocklist_source = dead_url,
        // The default, stated explicitly: this case is about what the default
        // does, so a change to it should fail here rather than skip past.
        .on_failure = "open",
        .readiness = .forwarded_probe,
    });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // `blocked.test` is on the fixture list, so under a *loaded* blocklist this
    // is answered locally with NXDOMAIN and never reaches the upstream. Running
    // fail-open it must be forwarded instead — which is what makes this case
    // discriminating rather than just "the process started".
    var query_buf: [wire.max_message]u8 = undefined;
    const query = wire.query(&query_buf, 0x0F01, "blocked.test", .{});
    try vortex.sendQuery(query);

    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);

    var reply_buf: [wire.max_message]u8 = undefined;
    const reply = try wire.reply(&reply_buf, forwarded.data, .{ .addresses = &.{.{ 192, 0, 2, 7 }} });
    try vortex.sendUpstreamReply(&forwarded.from, reply);

    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);

    // NOERROR with a real answer, not the NXDOMAIN a loaded blocklist gives.
    try testing.expectEqual(@as(u16, 0x0F01), wire.id(answer));
    try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(answer));
}

test "P2.2 fail-closed: an unreachable list source refuses to start" {
    var result = try harness.runUntilExit(testing.io, testing.allocator, .{
        .blocklist_source = dead_url,
        .suffix_blocklist_source = dead_url,
        .on_failure = "closed",
    });
    defer result.deinit(testing.allocator);

    // Exited by itself with a failure status — not killed, not a clean exit.
    try testing.expect(result.failed());

    // And said why. A resolver that dies silently at boot is the case an
    // operator spends an hour on; the exit status alone does not rule it out.
    try testing.expect(std.mem.indexOf(u8, result.stderr, "refusing to start") != null);
}

test "P2.2 refresh swaps the live list without a restart" {
    const gpa = testing.allocator;

    // The list this case rewrites underneath the running child. Its own scratch
    // file, not the shared fixture, so a failure here cannot corrupt every
    // other case in the suite.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "hosts", .data = "0.0.0.0 alpha.test\n" });
    const hosts_path = try tmp.dir.realPathFileAlloc(testing.io, "hosts", gpa);
    defer gpa.free(hosts_path);

    var vortex = try Instance.start(testing.io, gpa, .{
        .blocklist_source = hosts_path,
        .refresh_secs = 1,
        .readiness = .forwarded_probe,
    });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // Before: alpha is on the list, beta is not.
    try expectBlocked(&vortex, "alpha.test", 0x0A01);
    try expectForwarded(&vortex, "beta.test", 0x0B01);

    // Swap the file the child is refreshing from. Written whole rather than
    // appended, so the generation that lands is unambiguous.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "hosts", .data = "0.0.0.0 beta.test\n" });

    // Both directions, and both are necessary: `beta` blocking proves the new
    // generation is live, and `alpha` no longer blocking proves the old one was
    // *replaced* rather than merged into it. A swap that leaked the previous
    // list would pass the first assertion and fail the second.
    try waitUntilBlocked(&vortex, "beta.test");
    try expectForwarded(&vortex, "alpha.test", 0x0A02);
}

test "P2.4 SIGHUP refreshes the blocklist at once, long before the interval" {
    const gpa = testing.allocator;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "hosts", .data = "0.0.0.0 alpha.test\n" });
    const hosts_path = try tmp.dir.realPathFileAlloc(testing.io, "hosts", gpa);
    defer gpa.free(hosts_path);

    // An hour between refreshes, so only the signal can explain a swap within
    // the case's ten-second poll.
    var vortex = try Instance.start(testing.io, gpa, .{
        .blocklist_source = hosts_path,
        .refresh_secs = 3600,
        .readiness = .forwarded_probe,
        .log_level = "info",
    });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    try expectBlocked(&vortex, "alpha.test", 0x0E01);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "hosts", .data = "0.0.0.0 beta.test\n" });
    try vortex.signal(.HUP);

    try waitUntilBlocked(&vortex, "beta.test");
    try expectForwarded(&vortex, "alpha.test", 0x0E02);

    // And SIGHUP did not do what its default action would: the process is
    // still here to be stopped cleanly.
    const term = try vortex.signalAndWait(.TERM);
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
    try testing.expect(std.mem.indexOf(u8, vortex.childLog(), "refresh requested by SIGHUP") != null);
}

test "P2.4 SIGHUP with refresh disabled is logged and ignored, not fatal" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .log_level = "info" });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    try vortex.signal(.HUP);

    // Still serving after the signal had time to land.
    try sleepMs(300);
    try expectBlocked(&vortex, "ads.example.com", 0x0E11);

    const term = try vortex.signalAndWait(.TERM);
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
    try testing.expect(std.mem.indexOf(u8, vortex.childLog(), "SIGHUP ignored") != null);
}

test "P2.2 refresh refuses to install an empty list" {
    const gpa = testing.allocator;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "hosts", .data = "0.0.0.0 keeper.test\n" });
    const hosts_path = try tmp.dir.realPathFileAlloc(testing.io, "hosts", gpa);
    defer gpa.free(hosts_path);

    var vortex = try Instance.start(testing.io, gpa, .{
        .blocklist_source = hosts_path,
        .refresh_secs = 1,
        .readiness = .forwarded_probe,
    });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    try expectBlocked(&vortex, "keeper.test", 0x0C01);

    // What a 200 OK serving an error page, or a truncated download, looks like
    // by the time it reaches the parser: a body with no entries in it.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "hosts", .data = "# everything went away\n" });

    // Several refresh intervals have to actually elapse, or this case passes
    // without the child having attempted a single refresh — the assertion would
    // hold for the trivial reason that nothing happened. Three seconds against
    // the one-second interval configured above.
    var round: usize = 0;
    while (round < 3) : (round += 1) {
        try sleepMs(1_100);

        // The list must still be the old one: installing the empty generation
        // would silently disarm every block while leaving the process looking
        // perfectly healthy, which is the worst available outcome and the whole
        // reason for the guard.
        try expectBlocked(&vortex, "keeper.test", @intCast(0x0C10 + round));
    }
}

test "an upstream reply with TC=1 is relayed but never cached" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .cache_max_entries = 100 });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    const name = "truncated.example.com";

    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0xA1A1, name, .{}));

    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);

    // What upstream sends a client whose answer did not fit: TC=1 in the header.
    // A real record in the answer and a long TTL, so every *other* cache rule
    // says yes — the header bit is the only thing that can refuse it.
    var reply_buf: [wire.max_message]u8 = undefined;
    const reply = try wire.reply(&reply_buf, forwarded.data, .{
        .addresses = &.{.{ 192, 0, 2, 77 }},
        .ttl = 3600,
    });
    reply[2] |= 0x02; // TC=1
    try vortex.sendUpstreamReply(&forwarded.from, reply);

    // Relayed as-is: the client is told it is truncated, and can retry.
    var client_buf: [wire.max_message]u8 = undefined;
    try testing.expect(wire.isTruncated(try vortex.recvClient(&client_buf, harness.default_timeout_ms)));

    // But not stored. Before this was fixed the second query was answered from
    // cache — TC bit included — for the whole hour, so a client that *could*
    // have taken the full answer was handed the truncated one instead.
    try expectForwarded(&vortex, name, 0xA1A2);
}

test "a cache hit echoes the asking client's question casing" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .cache_max_entries = 100 });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // Fill the entry with one casing...
    var first_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&first_buf, 0xB1B1, "Cased.Example.COM", .{}));
    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);
    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.sendUpstreamReply(&forwarded.from, try wire.reply(&reply_buf, forwarded.data, .{
        .addresses = &.{.{ 192, 0, 2, 88 }},
    }));
    var client_buf: [wire.max_message]u8 = undefined;
    _ = try vortex.recvClient(&client_buf, harness.default_timeout_ms);

    // ...and ask again with another, the way a 0x20 client randomizes it.
    var second_buf: [wire.max_message]u8 = undefined;
    const second = wire.query(&second_buf, 0xB1B2, "cASED.eXAMPLE.com", .{});
    try vortex.sendQuery(second);
    try vortex.expectNoUpstreamQuery(500);

    var hit_buf: [wire.max_message]u8 = undefined;
    const hit = try vortex.recvClient(&hit_buf, harness.default_timeout_ms);

    // The question section is exactly what *this* client sent. The query has
    // nothing after its question, so everything past the header is question.
    const question = second[12..];
    try testing.expectEqualSlices(u8, question, hit[12..][0..question.len]);
}

// ── Helpers for the resilience cases ──────────────────────────────────────

/// Waits `ms` on the same clock Vortex schedules its own timers against.
fn sleepMs(ms: u64) !void {
    try testing.io.sleep(std.Io.Duration.fromMilliseconds(@intCast(ms)), std.Io.Clock.boot);
}

/// Asserts `name` is answered locally as blocked and never forwarded.
fn expectBlocked(vortex: *Instance, name: []const u8, id: u16) !void {
    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, id, name, .{}));

    var buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expectEqual(id, wire.id(answer));
    try testing.expect(wire.isNullIpBlock(answer));
}

/// Asserts `name` reaches the fake upstream, and answers it so the query does
/// not linger in the pending table.
fn expectForwarded(vortex: *Instance, name: []const u8, id: u16) !void {
    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, id, name, .{}));

    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);

    var reply_buf: [wire.max_message]u8 = undefined;
    const reply = try wire.reply(&reply_buf, forwarded.data, .{});
    try vortex.sendUpstreamReply(&forwarded.from, reply);

    var client_buf: [wire.max_message]u8 = undefined;
    _ = try vortex.recvClient(&client_buf, harness.default_timeout_ms);
}

/// Polls until `name` comes back blocked, or gives up.
///
/// A poll rather than one timed wait because the refresh happens on the child's
/// own schedule: the case knows a swap is coming, not exactly when. Each round
/// answers from the upstream if the query is still being forwarded, so the
/// polling itself leaves no pending entries behind.
///
/// **The pause is the point.** Without it a round costs a couple of
/// milliseconds, so forty of them elapse in well under a second and the loop
/// gives up before the child's one-second timer has fired even once — a
/// "refresh never landed" failure that says nothing about refresh. The budget
/// below is `rounds × pause`, and it has to comfortably exceed the refresh
/// interval the case configured.
fn waitUntilBlocked(vortex: *Instance, name: []const u8) !void {
    const deadline_rounds = 40;
    const round_pause_ms = 250; // 10s total against a 1s refresh interval

    var round: usize = 0;
    while (round < deadline_rounds) : (round += 1) {
        if (round > 0) try sleepMs(round_pause_ms);
        var query_buf: [wire.max_message]u8 = undefined;
        try vortex.sendQuery(wire.query(&query_buf, @intCast(0xD000 + round), name, .{}));

        // Whichever arrives first tells us which generation is live.
        var upstream_buf: [wire.max_message]u8 = undefined;
        if (vortex.recvUpstream(&upstream_buf, 200)) |forwarded| {
            // Still the old list. Answer it, then try again.
            var reply_buf: [wire.max_message]u8 = undefined;
            const reply = try wire.reply(&reply_buf, forwarded.data, .{});
            try vortex.sendUpstreamReply(&forwarded.from, reply);

            var client_buf: [wire.max_message]u8 = undefined;
            _ = vortex.recvClient(&client_buf, harness.default_timeout_ms) catch {};
            continue;
        } else |err| switch (err) {
            error.Timeout => {},
            else => return err,
        }

        var client_buf: [wire.max_message]u8 = undefined;
        const answer = vortex.recvClient(&client_buf, 200) catch continue;
        if (wire.isNullIpBlock(answer)) return;
    }

    std.debug.print("'{s}' was never blocked after {d} rounds\n", .{ name, deadline_rounds });
    return error.RefreshNeverLanded;
}

// ── Runtime ───────────────────────────────────────────────────────────────

test "with no handler threads to spare, every background loop still gets its own" {
    const gpa = testing.allocator;

    // The runtime's async limit is what a small host has: `Io.Threaded` sizes it
    // at CPUs − 1, and at the limit `async` runs a task inline on the caller
    // instead of queueing it. The background loops used to be spawned that way,
    // so on a host with three or fewer CPUs one of them ran inline in `main`,
    // never returned, and the ingress loop never started. 0 handler threads
    // reproduces that host on any machine: no slot for anything but the loops.
    //
    // Refresh is enabled — a long interval, so it never actually fires — because
    // the refresher is the third loop, and three loops against two slots was the
    // shape of the original hang.
    var vortex = try Instance.start(testing.io, gpa, .{
        .handler_threads = 0,
        .refresh_secs = 3600,
    });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // Readiness already proved the ingress loop runs. A forwarded round trip
    // proves the dispatcher does too: with no handler threads the handler runs
    // inline on the ingress thread, so the reply can only come back through a
    // dispatcher running on a thread of its own.
    try expectForwarded(&vortex, "loops.test", 0x1001);
}

// ── The pending cap (P1.5) ────────────────────────────────────────────────

/// Sends a query and asserts it reaches the fake upstream, leaving it
/// unanswered so it keeps its pending-table slot. Returns the forwarded copy so
/// a case can answer it later.
fn forwardAndHold(vortex: *Instance, buf: []u8, name: []const u8, id: u16) !Instance.Forwarded {
    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, id, name, .{}));
    return vortex.recvUpstream(buf, harness.default_timeout_ms);
}

test "at the pending cap a forwarded query is dropped, and a blocked one is still answered" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .max_pending = 4 });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // Fill the table: four queries reach the upstream and are never answered.
    // Everything below happens well inside their 5 s deadline, so the sweeper
    // cannot free a slot mid-case.
    var held: [4][wire.max_message]u8 = undefined;
    for (&held, 0..) |*buf, i| {
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "fill{d}.test", .{i});
        _ = try forwardAndHold(&vortex, buf, name, @intCast(0x2000 + i));
    }

    // The fifth is shed: never forwarded, and never answered — a drop, not a
    // SERVFAIL, so a flood with spoofed sources reflects nothing.
    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0x2100, "over.test", .{}));
    try vortex.expectNoUpstreamQuery(500);
    try vortex.expectNoClientReply(500);

    // And the half that pins *where* the cap sits. A blocked name never takes
    // a slot, so it is answered while the table is full. A cap checked at
    // ingress — before the policy verdict — would shed this too, and a flood of
    // forwarded names would switch the blocklist off for everyone.
    try expectBlocked(&vortex, "ads.example.com", 0x2200);
}

test "a slot freed by an upstream reply is reused by the next query" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .max_pending = 1 });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var held_buf: [wire.max_message]u8 = undefined;
    const held = try forwardAndHold(&vortex, &held_buf, "first.test", 0x3001);

    // Full at one: the second is shed.
    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0x3002, "second.test", .{}));
    try vortex.expectNoUpstreamQuery(500);

    // Answering the first completes its entry and relays the reply...
    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.sendUpstreamReply(&held.from, try wire.reply(&reply_buf, held.data, .{}));
    var client_buf: [wire.max_message]u8 = undefined;
    try testing.expectEqual(@as(u16, 0x3001), wire.id(try vortex.recvClient(&client_buf, harness.default_timeout_ms)));

    // ...and the slot it held goes to the next query. The cap bounds what is
    // in flight, not how many queries the process ever forwards.
    try expectForwarded(&vortex, "third.test", 0x3003);
}

// ── EDNS0 (P3.5) ──────────────────────────────────────────────────────────

test "a blocked name queried with EDNS gets our OPT back, and without EDNS gets none" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;

    // RFC 6891 §7: an OPT in the query means one in the reply — ours, carrying
    // *our* payload size (1232), not the client's 4096 echoed back, with DO
    // copied across.
    try vortex.sendQuery(wire.query(&query_buf, 0xE001, "ads.example.com", .{
        .edns = .{ .udp_size = 4096, .do_bit = true },
    }));
    const with = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expect(wire.isNullIpBlock(with));
    try testing.expectEqual(@as(u16, 1), wire.arcount(with));
    const opt = wire.trailingOpt(with) orelse return error.NoOptInReply;
    try testing.expectEqual(@as(u16, 1232), opt.udp_size);
    try testing.expect(opt.do_bit);
    try testing.expectEqual(@as(u8, 0), opt.ext_rcode);

    // And no OPT for a client that did not send one: it would not know what
    // to do with a record it never asked for.
    try vortex.sendQuery(wire.query(&query_buf, 0xE002, "ads.example.com", .{}));
    const without = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0), wire.arcount(without));
}

test "a forwarded query's EDNS payload size is clamped to 1232" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0xE101, "big.example.com", .{
        .edns = .{ .udp_size = 8192, .do_bit = true },
    }));

    // Upstream sizes its reply to what the query advertises. 1232 is what
    // Vortex will relay unfragmented, and the DO bit rides through unchanged.
    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);
    const opt = wire.trailingOpt(forwarded.data) orelse return error.NoOptForwarded;
    try testing.expectEqual(@as(u16, 1232), opt.udp_size);
    try testing.expect(opt.do_bit);

    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.sendUpstreamReply(&forwarded.from, try wire.reply(&reply_buf, forwarded.data, .{}));
    var client_buf: [wire.max_message]u8 = undefined;
    _ = try vortex.recvClient(&client_buf, harness.default_timeout_ms);
}

test "with TCP disabled the clamp is 4096, not 1232" {
    // 1232 produces more TC=1, and TC=1 is only an honest answer when there is
    // a TCP listener to retry against. Without one, only our buffer bounds it.
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .max_tcp_conns = 0 });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0xE201, "notcp.example.com", .{
        .edns = .{ .udp_size = 8192 },
    }));
    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 4096), (wire.trailingOpt(forwarded.data) orelse return error.NoOptForwarded).udp_size);

    // And the listener really is absent.
    try testing.expectError(error.ConnectionRefused, vortex.tcpConnect());
}

test "an unsupported EDNS version is answered BADVERS and never forwarded" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0xE301, "future.example.com", .{
        .edns = .{ .version = 1 },
    }));

    var buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&buf, harness.default_timeout_ms);
    // BADVERS is RCODE 16: 0 in the header's four bits, 1 in the OPT's
    // extended-RCODE byte — and the reply states the version we do speak.
    try testing.expectEqual(@as(u16, 0xE301), wire.id(answer));
    try testing.expectEqual(@as(u4, 0), wire.rcode(answer));
    const opt = wire.trailingOpt(answer) orelse return error.NoOptInReply;
    try testing.expectEqual(@as(u8, 1), opt.ext_rcode);
    try testing.expectEqual(@as(u8, 0), opt.version);
    try vortex.expectNoUpstreamQuery(300);
}

test "a query carrying two OPT records is FORMERR" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0xE401, "twice.example.com", .{
        .edns = .{ .count = 2 },
    }));
    var buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u4, wire.RCode.format_error), wire.rcode(answer));
    try vortex.expectNoUpstreamQuery(300);
}

test "the cache keeps EDNS and plain answers apart" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .cache_max_entries = 100 });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    const name = "split.example.com";

    // A plain client fills an entry. With an address in it: an answer with no
    // records has no TTL to cache by.
    var fill_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&fill_buf, 0xE501, name, .{}));
    var fill_up: [wire.max_message]u8 = undefined;
    const filled = try vortex.recvUpstream(&fill_up, harness.default_timeout_ms);
    var fill_reply: [wire.max_message]u8 = undefined;
    try vortex.sendUpstreamReply(&filled.from, try wire.reply(&fill_reply, filled.data, .{
        .addresses = &.{.{ 192, 0, 2, 8 }},
    }));
    var fill_client: [wire.max_message]u8 = undefined;
    _ = try vortex.recvClient(&fill_client, harness.default_timeout_ms);

    // An EDNS client asking the same name must not be handed that answer — it
    // was shaped for a requester that sent no OPT. So it goes upstream.
    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0xE502, name, .{ .edns = .{} }));
    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);
    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.sendUpstreamReply(&forwarded.from, try wire.reply(&reply_buf, forwarded.data, .{
        .addresses = &.{.{ 192, 0, 2, 9 }},
    }));
    var client_buf: [wire.max_message]u8 = undefined;
    _ = try vortex.recvClient(&client_buf, harness.default_timeout_ms);

    // And the plain entry is still there for the next plain client.
    try vortex.sendQuery(wire.query(&query_buf, 0xE503, name, .{}));
    try vortex.expectNoUpstreamQuery(300);
    try testing.expectEqual(@as(u16, 0xE503), wire.id(try vortex.recvClient(&client_buf, harness.default_timeout_ms)));
}

test "a cached answer larger than the client can take over UDP is fetched again, not cut" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .cache_max_entries = 100 });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    const name = "wide.example.com";

    // An EDNS client with a 1232-byte buffer caches a 900-byte answer.
    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0xE601, name, .{ .edns = .{ .udp_size = 1232 } }));
    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);
    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.sendUpstreamReply(&forwarded.from, try wire.reply(&reply_buf, forwarded.data, .{
        .addresses = &.{.{ 192, 0, 2, 10 }},
        .min_len = 900,
    }));
    var client_buf: [wire.max_message]u8 = undefined;
    try testing.expect((try vortex.recvClient(&client_buf, harness.default_timeout_ms)).len >= 900);

    // Same partition (EDNS, no DO), but this client advertises 512. The entry
    // does not fit, so it is a miss — forwarded, never sent oversize or cut.
    try vortex.sendQuery(wire.query(&query_buf, 0xE602, name, .{ .edns = .{ .udp_size = 512 } }));
    _ = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);
}

// ── TCP (P3.6) ────────────────────────────────────────────────────────────

test "a blocked name is answered over TCP" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    const conn = try vortex.tcpConnect();
    defer conn.close(testing.io);

    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.tcpSend(conn, wire.query(&query_buf, 0xF001, "ads.example.com", .{}));
    var buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.tcpRecv(conn, &buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0xF001), wire.id(answer));
    try testing.expect(wire.isNullIpBlock(answer));
}

test "a forwarded name over TCP goes upstream over TCP and comes back whole" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    const conn = try vortex.tcpConnect();
    defer conn.close(testing.io);

    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.tcpSend(conn, wire.query(&query_buf, 0xF101, "tcp.example.com", .{}));

    // Not the UDP socket: a TCP client's query stays on TCP end to end.
    const up = try vortex.acceptUpstreamTcp(harness.default_timeout_ms);
    defer up.close(testing.io);
    var up_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.tcpRecv(up, &up_buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0xF101), wire.id(forwarded));

    // Larger than any UDP reply Vortex would relay — the reason TCP exists.
    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.tcpSend(up, try wire.reply(&reply_buf, forwarded, .{
        .addresses = &.{.{ 192, 0, 2, 11 }},
        .min_len = 5000,
    }));

    var buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.tcpRecv(conn, &buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0xF101), wire.id(answer));
    try testing.expect(answer.len >= 5000);
    try testing.expect(!wire.isTruncated(answer));
    try vortex.expectNoUpstreamQuery(200);
}

test "pipelined queries on one TCP connection are all answered, in order" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    const conn = try vortex.tcpConnect();
    defer conn.close(testing.io);

    // Three frames in one burst, before reading anything back (RFC 7766 §6.2.1.1).
    var query_buf: [wire.max_message]u8 = undefined;
    for ([_]u16{ 0xF201, 0xF202, 0xF203 }) |qid| {
        try vortex.tcpSend(conn, wire.query(&query_buf, qid, "ads.example.com", .{}));
    }
    var buf: [wire.max_message]u8 = undefined;
    for ([_]u16{ 0xF201, 0xF202, 0xF203 }) |qid| {
        try testing.expectEqual(qid, wire.id(try vortex.tcpRecv(conn, &buf, harness.default_timeout_ms)));
    }
}

test "past the TCP connection cap a new connection is closed, and a freed slot is reused" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .max_tcp_conns = 1 });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;

    // Occupy the only slot, and prove it is being served.
    const first = try vortex.tcpConnect();
    try vortex.tcpSend(first, wire.query(&query_buf, 0xF301, "ads.example.com", .{}));
    _ = try vortex.tcpRecv(first, &buf, harness.default_timeout_ms);

    // The second is accepted by the kernel and closed by Vortex on arrival.
    const second = try vortex.tcpConnect();
    defer second.close(testing.io);
    try testing.expectError(error.EndOfStream, vortex.tcpRecv(second, &buf, harness.default_timeout_ms));

    // Once the first hangs up, its slot goes to a later connection. Polled,
    // not assumed: the slot is freed when the first connection's task has
    // seen the EOF and returned, which is shortly after the close — and a
    // connection arriving in between is, correctly, refused at the cap.
    first.close(testing.io);
    var attempt: usize = 0;
    while (attempt < 40) : (attempt += 1) {
        const next = try vortex.tcpConnect();
        defer next.close(testing.io);
        // A refused connection may already be reset by the time we write.
        vortex.tcpSend(next, wire.query(&query_buf, 0xF302, "ads.example.com", .{})) catch {
            try sleepMs(50);
            continue;
        };
        // Refused shows up as EOF, or as a reset when the kernel discards the
        // query we already wrote into a socket Vortex closed unread.
        const answer = vortex.tcpRecv(next, &buf, harness.default_timeout_ms) catch |err| switch (err) {
            error.EndOfStream, error.ConnectionResetByPeer => {
                try sleepMs(50);
                continue;
            },
            else => return err,
        };
        try testing.expectEqual(@as(u16, 0xF302), wire.id(answer));
        return;
    }
    return error.SlotNeverFreed;
}

test "a TCP connection that stalls mid-message is closed after the idle timeout" {
    // The slow case in this file: ~10 s of idle timeout plus up to 1 s of sweep.
    // It is the one path that ends a connection from outside — by cancelling
    // its task — so it is worth the wait.
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    const conn = try vortex.tcpConnect();
    defer conn.close(testing.io);

    // One byte of a two-byte length prefix, then nothing. A timeout counted per
    // read would never fire on a client that trickles; this one counts per
    // whole message.
    var w = conn.writer(testing.io, &.{});
    try w.interface.writeAll(&.{0});

    var buf: [wire.max_message]u8 = undefined;
    const started = std.Io.Clock.boot.now(testing.io);
    try testing.expectError(error.EndOfStream, vortex.tcpRecv(conn, &buf, 15_000));
    const elapsed_ms: u64 = @intCast(started.untilNow(testing.io, .boot).toMilliseconds());
    try testing.expect(elapsed_ms >= 9_000);
}

// ── Listener address family (P2.6) ────────────────────────────────────────

/// One query down each path a listener's address family can break: a blocked
/// name answered by the handler, a forwarded name answered by the *dispatcher*
/// — which replies to the client address it saved in the pending table, so a
/// family mix-up there loses the reply rather than failing loudly — and a
/// blocked name over TCP, which is a separate socket bound by a separate call.
fn expectAnsweredOnEveryPath(vortex: *Instance) !void {
    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;

    try vortex.sendQuery(wire.query(&query_buf, 0x6001, "ads.example.com", .{}));
    const blocked = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0x6001), wire.id(blocked));
    try testing.expect(wire.isNullIpBlock(blocked));

    try vortex.sendQuery(wire.query(&query_buf, 0x6002, "family.example.com", .{}));
    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);
    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.sendUpstreamReply(&forwarded.from, try wire.reply(&reply_buf, forwarded.data, .{
        .addresses = &.{.{ 192, 0, 2, 60 }},
    }));
    const answer = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0x6002), wire.id(answer));
    try testing.expectEqual(@as(u16, 1), wire.ancount(answer));

    const conn = try vortex.tcpConnect();
    defer conn.close(testing.io);
    try vortex.tcpSend(conn, wire.query(&query_buf, 0x6003, "ads.example.com", .{}));
    const over_tcp = try vortex.tcpRecv(conn, &buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0x6003), wire.id(over_tcp));
    try testing.expect(wire.isNullIpBlock(over_tcp));
}

test "an IPv6 listener answers an IPv6 client over UDP and TCP" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .listen = .ip6_loopback });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    try expectAnsweredOnEveryPath(&vortex);
}

test "listening on :: also answers IPv4 clients, over UDP and TCP" {
    // What the shipped systemd configuration does: one socket per transport on
    // the IPv6 wildcard, with IPv4 clients arriving v4-mapped. Relies on the
    // kernel default (Linux `net.ipv6.bindv6only=0`, which macOS matches); if
    // this fails on a host where it is 1, that host needs the listener on
    // 0.0.0.0 instead.
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .listen = .dual_stack });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    try expectAnsweredOnEveryPath(&vortex);
}

// ── Client allowlist (P2.7) ───────────────────────────────────────────────

/// Sends `msg` to Vortex from a fresh `::1` socket and returns the reply, or
/// `error.Timeout`. The case's own client is in the listener's IPv4 family, so
/// this is the second source address a P2.7 case needs: one inside the list
/// and one outside it, against the same running Vortex.
fn queryFromIp6Loopback(vortex: *Instance, msg: []const u8, buf: []u8) ![]u8 {
    const sock = try (std.Io.net.IpAddress{ .ip6 = .loopback(0) }).bind(testing.io, .{ .mode = .dgram, .protocol = .udp });
    defer sock.close(testing.io);
    const target: std.Io.net.IpAddress = .{ .ip6 = .loopback(vortex.listen_addr.getPort()) };
    try sock.send(testing.io, &target, msg);
    const got = try sock.receiveTimeout(testing.io, buf, .{ .duration = .{
        .raw = .fromMilliseconds(harness.default_timeout_ms),
        .clock = .boot,
    } });
    return got.data;
}

test "a client outside VORTEX_ALLOW_CLIENTS gets nothing over UDP, and its TCP connection is closed" {
    // Listening on `::` with only `::1` allowed: the case's IPv4 client arrives
    // as `::ffff:127.0.0.1`, which is outside the list. Readiness is probed
    // from `::1`, so the instance is proven up before any negative is asserted.
    var vortex = try Instance.start(testing.io, testing.allocator, .{
        .listen = .dual_stack,
        .allow_clients = "::1/128",
        .readiness = .ip6_blocked_probe,
    });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;

    // A blocked name would be answered locally, so no reply means the check
    // ran before the policy.
    try vortex.sendQuery(wire.query(&query_buf, 0x7001, "ads.example.com", .{}));
    try vortex.expectNoClientReply(500);

    // A forwarded name must not reach upstream either.
    try vortex.sendQuery(wire.query(&query_buf, 0x7002, "denied.example.com", .{}));
    try vortex.expectNoUpstreamQuery(500);

    // An oversized query would get a FORMERR, which is sent before any parsing.
    // No reply means the check runs before that too: nothing at all is sent to
    // a client outside the list.
    try vortex.sendQuery(wire.query(&query_buf, 0x7003, "huge.example.com", .{ .padding = 5000 }));
    try vortex.expectNoClientReply(500);

    // Over TCP the kernel completes the handshake, and Vortex closes the
    // connection unread. EOF, or a reset if the query was already in the
    // socket when it closed.
    const conn = try vortex.tcpConnect();
    defer conn.close(testing.io);
    vortex.tcpSend(conn, wire.query(&query_buf, 0x7004, "ads.example.com", .{})) catch {};
    if (vortex.tcpRecv(conn, &buf, harness.default_timeout_ms)) |got| {
        std.debug.print("expected the connection closed, got {d} bytes\n", .{got.len});
        return error.UnexpectedClientReply;
    } else |err| switch (err) {
        error.EndOfStream, error.ConnectionResetByPeer => {},
        else => return err,
    }

    // Still serving the client that is allowed, so none of the silence above
    // was a dead process.
    const answer = try queryFromIp6Loopback(&vortex, wire.query(&query_buf, 0x7005, "ads.example.com", .{}), &buf);
    try testing.expectEqual(@as(u16, 0x7005), wire.id(answer));
    try testing.expect(wire.isNullIpBlock(answer));
}

test "an IPv4 range matches an IPv4 client on a dual-stack listener, and nothing else" {
    // The other direction: only `127.0.0.1` allowed. The case's client arrives
    // on `::` as `::ffff:127.0.0.1` and must match the IPv4 range, while `::1`,
    // a different address, must not.
    var vortex = try Instance.start(testing.io, testing.allocator, .{
        .listen = .dual_stack,
        .allow_clients = "127.0.0.1",
    });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;

    try vortex.sendQuery(wire.query(&query_buf, 0x7101, "ads.example.com", .{}));
    const answer = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0x7101), wire.id(answer));

    try testing.expectError(
        error.Timeout,
        queryFromIp6Loopback(&vortex, wire.query(&query_buf, 0x7102, "ads.example.com", .{}), &buf),
    );
}

test "a malformed VORTEX_ALLOW_CLIENTS refuses to start, naming the bad item" {
    // Falling back to a default here could mean answering clients the
    // operator meant to exclude, so it is fatal like every other bad setting.
    var result = try harness.runUntilExit(testing.io, testing.allocator, .{
        .allow_clients = "local, 192.168.1.0/33",
    });
    defer result.deinit(testing.allocator);

    try testing.expect(result.failed());
    try testing.expect(std.mem.indexOf(u8, result.stderr, "192.168.1.0/33") != null);
}

test "P2.4 SIGTERM shuts down cleanly: exit 0, and the cleanup ran to the end" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .log_level = "info" });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // Serving first, with a TCP connection held open, so the shutdown has a
    // connection thread to cancel as well as the loops.
    try expectBlocked(&vortex, "ads.example.com", 0x0F11);
    const conn = try vortex.tcpConnect();
    defer conn.close(testing.io);

    const term = try vortex.signalAndWait(.TERM);
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);

    // Both lines, in order. "stopped" is logged by the first `defer` in
    // `main`, so it appears only once every other deferred cleanup has run.
    const log = vortex.childLog();
    const shutting = std.mem.indexOf(u8, log, "shutting down signal=TERM") orelse return error.MissingShutdownLine;
    const stopped = std.mem.indexOf(u8, log, "msg=\"stopped\"") orelse return error.MissingStoppedLine;
    try testing.expect(shutting < stopped);
}

test "P2.4 SIGINT shuts down cleanly too" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .log_level = "info" });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    const term = try vortex.signalAndWait(.INT);
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
    try testing.expect(std.mem.indexOf(u8, vortex.childLog(), "shutting down signal=INT") != null);
}

// ── P2.3: the per-query record ────────────────────────────────────────────

/// Lines of `log` that contain every one of `parts`.
fn countLines(log: []const u8, parts: []const []const u8) usize {
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, log, '\n');
    while (it.next()) |line| {
        for (parts) |part| {
            if (std.mem.indexOf(u8, line, part) == null) break;
        } else n += 1;
    }
    return n;
}

test "P2.3 a blocked, a forwarded and a cached query each get exactly one record, in real fields" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{
        .cache_max_entries = 100,
        .log_level = "debug",
    });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;

    // Blocked, answered locally.
    try vortex.sendQuery(wire.query(&query_buf, 0x5101, "ads.example.com", .{}));
    _ = try vortex.recvClient(&buf, harness.default_timeout_ms);

    // Forwarded, with a cacheable answer...
    try vortex.sendQuery(wire.query(&query_buf, 0x5102, "fwd.example.com", .{}));
    var upstream_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);
    var reply_buf: [wire.max_message]u8 = undefined;
    const reply = try wire.reply(&reply_buf, forwarded.data, .{ .addresses = &.{.{ 192, 0, 2, 1 }} });
    try vortex.sendUpstreamReply(&forwarded.from, reply);
    _ = try vortex.recvClient(&buf, harness.default_timeout_ms);

    // ...so asking again is a hit, with no second trip upstream.
    try vortex.sendQuery(wire.query(&query_buf, 0x5103, "fwd.example.com", .{}));
    _ = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try vortex.expectNoUpstreamQuery(200);

    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try vortex.signalAndWait(.TERM));
    const log = vortex.childLog();

    // One record each, every field present and top-level.
    const common = [_][]const u8{ "scope=query", "client=\"127.0.0.1:", "transport=udp", "qtype=1", "rcode=0", "latency_us=" };
    try testing.expectEqual(@as(usize, 1), countLines(log, &(common ++ [_][]const u8{ "qname=\"ads.example.com\"", "verdict=block" })));
    try testing.expectEqual(@as(usize, 1), countLines(log, &(common ++ [_][]const u8{ "qname=\"fwd.example.com\"", "verdict=forward" })));
    try testing.expectEqual(@as(usize, 1), countLines(log, &(common ++ [_][]const u8{ "qname=\"fwd.example.com\"", "verdict=hit" })));
    // And no query record is a formatted `msg`: the fields are the record.
    try testing.expectEqual(@as(usize, 0), countLines(log, &.{ "scope=query", "msg=" }));

    // The forward's latency is measured from when the query arrived, carried
    // through the pending table, so it is the round trip and not the uptime.
    const latency = try fieldInt(log, &.{ "qname=\"fwd.example.com\"", "verdict=forward" }, "latency_us=");
    try testing.expect(latency < 5 * std.time.us_per_s);
}

/// The integer value of `key` on the one line of `log` matching `parts`.
fn fieldInt(log: []const u8, parts: []const []const u8, key: []const u8) !u64 {
    var it = std.mem.splitScalar(u8, log, '\n');
    while (it.next()) |line| {
        for (parts) |part| {
            if (std.mem.indexOf(u8, line, part) == null) break;
        } else {
            const at = (std.mem.indexOf(u8, line, key) orelse return error.MissingField) + key.len;
            var end = at;
            while (end < line.len and std.ascii.isDigit(line[end])) end += 1;
            return std.fmt.parseInt(u64, line[at..end], 10);
        }
    }
    return error.MissingRecord;
}

test "P2.3 a forward with no reply is recorded as a timeout, with SERVFAIL" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .log_level = "debug" });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0x5201, "slow.example.com", .{ .qtype = wire.Type.aaaa }));
    var upstream_buf: [wire.max_message]u8 = undefined;
    _ = try vortex.recvUpstream(&upstream_buf, harness.default_timeout_ms);

    // Unanswered: the sweeper SERVFAILs it once the 5 s deadline passes.
    const answer = try vortex.recvClient(&buf, 8_000);
    try testing.expectEqual(@as(u4, wire.RCode.server_failure), wire.rcode(answer));

    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try vortex.signalAndWait(.TERM));
    try testing.expectEqual(@as(usize, 1), countLines(vortex.childLog(), &.{
        "scope=query", "qname=\"slow.example.com\"", "qtype=28", "verdict=timeout", "rcode=2",
    }));
}

test "P2.3 queries over TCP are recorded with transport=tcp, blocked and forwarded" {
    // Both paths, because they are recorded in different places: a block in
    // `decide`, a forward in the TCP connection handler once upstream answers.
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .log_level = "debug" });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;
    const conn = try vortex.tcpConnect();
    defer conn.close(testing.io);
    try vortex.tcpSend(conn, wire.query(&query_buf, 0x5301, "ads.example.com", .{}));
    _ = try vortex.tcpRecv(conn, &buf, harness.default_timeout_ms);

    try vortex.tcpSend(conn, wire.query(&query_buf, 0x5302, "tcpfwd.example.com", .{}));
    const up = try vortex.acceptUpstreamTcp(harness.default_timeout_ms);
    defer up.close(testing.io);
    var up_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.tcpRecv(up, &up_buf, harness.default_timeout_ms);
    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.tcpSend(up, try wire.reply(&reply_buf, forwarded, .{ .addresses = &.{.{ 192, 0, 2, 12 }} }));
    _ = try vortex.tcpRecv(conn, &buf, harness.default_timeout_ms);

    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try vortex.signalAndWait(.TERM));
    const log = vortex.childLog();
    try testing.expectEqual(@as(usize, 1), countLines(log, &.{
        "scope=query", "transport=tcp", "qname=\"ads.example.com\"", "verdict=block",
    }));
    try testing.expectEqual(@as(usize, 1), countLines(log, &.{
        "scope=query", "transport=tcp", "qname=\"tcpfwd.example.com\"", "verdict=forward", "rcode=0",
    }));
}

test "P2.3 at the default info level no per-query record is written" {
    // The record names which device asked for which site. It must not reach
    // the journal unless the operator turns it on.
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .log_level = "info" });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0x5401, "ads.example.com", .{}));
    _ = try vortex.recvClient(&buf, harness.default_timeout_ms);

    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try vortex.signalAndWait(.TERM));
    const log = vortex.childLog();
    // The level really was info, so the absence below means something.
    try testing.expect(std.mem.indexOf(u8, log, "shutting down signal=TERM") != null);
    try testing.expectEqual(@as(usize, 0), countLines(log, &.{"scope=query"}));
}

// ── Upstream failover (P4.3) ──────────────────────────────────────────────

/// One attempt's timeout, `upstreams.attempt_timeout_ns` in the binary.
const attempt_timeout_ms = 1_500;
/// The sweeper's tick: an attempt is re-sent within one of these of its
/// timeout.
const sweep_tick_ms = 250;

fn elapsedMs(since: std.Io.Timestamp) u64 {
    return @intCast(since.untilNow(testing.io, .boot).toMilliseconds());
}

test "P4.3 a silent primary fails over to the secondary inside one query" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .secondary_upstream = true });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    const started = std.Io.Clock.boot.now(testing.io);
    try vortex.sendQuery(wire.query(&query_buf, 0xFA01, "failover.example.com", .{}));

    // Strict priority: the primary is asked first, and is left silent.
    var primary_buf: [wire.max_message]u8 = undefined;
    const first = try vortex.recvUpstream(&primary_buf, harness.default_timeout_ms);

    var secondary_buf: [wire.max_message]u8 = undefined;
    const second = try vortex.recvSecondary(&secondary_buf, attempt_timeout_ms + sweep_tick_ms + harness.default_timeout_ms);
    // Not before the attempt timed out, which separates a failover from
    // fanning every query out to both.
    try testing.expect(elapsedMs(started) >= attempt_timeout_ms);
    // The same bytes, proxy ID included, so a reply to either attempt is an
    // answer to the query.
    try testing.expectEqualSlices(u8, first.data, second.data);

    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.sendSecondaryReply(&second.from, try wire.reply(&reply_buf, second.data, .{
        .addresses = &.{.{ 192, 0, 2, 77 }},
    }));

    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0xFA01), wire.id(answer));
    try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(answer));
    try testing.expectEqual(@as(u16, 1), wire.ancount(answer));
    // The point of failing over inside the query: an answer, well before the
    // deadline that used to be the only way out, and SERVFAIL with it.
    try testing.expect(elapsedMs(started) < upstream_deadline_ms);
}

test "P4.3 with one upstream, an unanswered attempt is re-sent to it" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{});
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0xFA11, "lost.example.com", .{}));

    // The first datagram is "lost": received and never answered.
    var lost_buf: [wire.max_message]u8 = undefined;
    const lost = try vortex.recvUpstream(&lost_buf, harness.default_timeout_ms);
    var resent_buf: [wire.max_message]u8 = undefined;
    const resent = try vortex.recvUpstream(&resent_buf, attempt_timeout_ms + sweep_tick_ms + harness.default_timeout_ms);
    try testing.expectEqualSlices(u8, lost.data, resent.data);

    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.sendUpstreamReply(&resent.from, try wire.reply(&reply_buf, resent.data, .{
        .addresses = &.{.{ 192, 0, 2, 78 }},
    }));
    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0xFA11), wire.id(answer));
    try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(answer));
}

test "P4.3 a late reply from the primary still answers, and the secondary's is then ignored" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .secondary_upstream = true });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0xFA21, "slow.example.com", .{}));

    var primary_buf: [wire.max_message]u8 = undefined;
    const first = try vortex.recvUpstream(&primary_buf, harness.default_timeout_ms);
    var secondary_buf: [wire.max_message]u8 = undefined;
    const second = try vortex.recvSecondary(&secondary_buf, attempt_timeout_ms + sweep_tick_ms + harness.default_timeout_ms);

    // The primary was slow, not dead: its answer arrives after the re-send,
    // and is still an answer.
    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.sendUpstreamReply(&first.from, try wire.reply(&reply_buf, first.data, .{
        .addresses = &.{.{ 192, 0, 2, 1 }},
    }));
    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0xFA21), wire.id(answer));
    try testing.expectEqual(@as(u16, 1), wire.ancount(answer));

    // The secondary answering too must not reach the client a second time.
    var late_buf: [wire.max_message]u8 = undefined;
    try vortex.sendSecondaryReply(&second.from, try wire.reply(&late_buf, second.data, .{
        .addresses = &.{ .{ 192, 0, 2, 2 }, .{ 192, 0, 2, 3 } },
    }));
    try vortex.expectNoClientReply(500);
}

test "P4.3 a reply from an upstream the query was never sent to is discarded" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .secondary_upstream = true });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0xFA31, "asked-once.example.com", .{}));

    var primary_buf: [wire.max_message]u8 = undefined;
    const first = try vortex.recvUpstream(&primary_buf, harness.default_timeout_ms);

    // From a configured upstream, with the right proxy ID and question, but
    // before the query was ever sent there. Configured is not enough: the
    // dispatcher only accepts an answer from an upstream that was asked.
    var forged_buf: [wire.max_message]u8 = undefined;
    try vortex.sendSecondaryReply(&first.from, try wire.reply(&forged_buf, first.data, .{
        .addresses = &.{ .{ 6, 6, 6, 6 }, .{ 6, 6, 6, 7 } },
    }));
    // Well inside the attempt timeout, so this is not the re-send's window.
    try vortex.expectNoClientReply(500);

    // And rejecting it left the query in flight for the real answer.
    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.sendUpstreamReply(&first.from, try wire.reply(&reply_buf, first.data, .{
        .addresses = &.{.{ 192, 0, 2, 31 }},
    }));
    var client_buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.recvClient(&client_buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0xFA31), wire.id(answer));
    try testing.expectEqual(@as(u16, 1), wire.ancount(answer));
}

test "P4.3 consecutive timeouts mark the primary down, and new queries start on the secondary" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .secondary_upstream = true });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    // Three queries the primary never answers: `upstreams.down_after`. Sent
    // together, so their attempts time out in the same window.
    const ids = [_]u16{ 0xFA41, 0xFA42, 0xFA43 };
    var query_buf: [wire.max_message]u8 = undefined;
    for (ids) |qid| try vortex.sendQuery(wire.query(&query_buf, qid, "down.example.com", .{}));

    var buf: [wire.max_message]u8 = undefined;
    for (ids) |_| _ = try vortex.recvUpstream(&buf, harness.default_timeout_ms);
    for (ids) |_| {
        const fwd = try vortex.recvSecondary(&buf, attempt_timeout_ms + sweep_tick_ms + harness.default_timeout_ms);
        var reply_buf: [wire.max_message]u8 = undefined;
        try vortex.sendSecondaryReply(&fwd.from, try wire.reply(&reply_buf, fwd.data, .{}));
    }
    var client_buf: [wire.max_message]u8 = undefined;
    for (ids) |_| try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(try vortex.recvClient(&client_buf, harness.default_timeout_ms)));

    // The next query goes straight to the secondary: no attempt wasted on a
    // primary known to be down.
    const started = std.Io.Clock.boot.now(testing.io);
    try vortex.sendQuery(wire.query(&query_buf, 0xFA44, "after.example.com", .{}));
    const fwd = try vortex.recvSecondary(&buf, harness.default_timeout_ms);
    try testing.expect(elapsedMs(started) < attempt_timeout_ms);
    try vortex.expectNoUpstreamQuery(200);
    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.sendSecondaryReply(&fwd.from, try wire.reply(&reply_buf, fwd.data, .{}));
    try testing.expectEqual(@as(u16, 0xFA44), wire.id(try vortex.recvClient(&client_buf, harness.default_timeout_ms)));

    // One line for the outage, not one per timeout.
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try vortex.signalAndWait(.TERM));
    try testing.expectEqual(@as(usize, 1), countLines(vortex.childLog(), &.{"marked down after 3 consecutive timeouts"}));
}

test "P4.3 a TCP query fails over when the primary refuses the connection" {
    var vortex = try Instance.start(testing.io, testing.allocator, .{ .secondary_upstream = true });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    vortex.closeUpstreamTcp();

    const conn = try vortex.tcpConnect();
    defer conn.close(testing.io);
    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.tcpSend(conn, wire.query(&query_buf, 0xFA51, "tcp-failover.example.com", .{}));

    const up = try vortex.acceptSecondaryTcp(harness.default_timeout_ms);
    defer up.close(testing.io);
    var up_buf: [wire.max_message]u8 = undefined;
    const forwarded = try vortex.tcpRecv(up, &up_buf, harness.default_timeout_ms);
    var reply_buf: [wire.max_message]u8 = undefined;
    try vortex.tcpSend(up, try wire.reply(&reply_buf, forwarded, .{ .addresses = &.{.{ 192, 0, 2, 51 }} }));

    var buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.tcpRecv(conn, &buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0xFA51), wire.id(answer));
    try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(answer));
}

// ── P4.4: local records ───────────────────────────────────────────────────

/// A local records file in the case's own scratch directory. Returns its
/// absolute path, caller-owned: sentinel-terminated, because freeing it as a
/// plain slice returns one byte fewer than `realPathFileAlloc` took.
fn writeLocalRecords(tmp: *testing.TmpDir, data: []const u8) ![:0]u8 {
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "local.hosts", .data = data });
    return tmp.dir.realPathFileAlloc(testing.io, "local.hosts", testing.allocator);
}

test "P4.4 a local name gets its addresses for A, NODATA for AAAA, and never goes upstream" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try writeLocalRecords(&tmp, "192.168.1.10 nas.lan\n192.168.1.11 nas.lan\n");
    defer testing.allocator.free(path);

    var vortex = try Instance.start(testing.io, testing.allocator, .{ .local_records = path });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;

    // A, asked in mixed case: both addresses in file order, a 60 s TTL, no
    // SOA, and the question echoed as it was sent.
    const query = wire.query(&query_buf, 0x6101, "NAS.Lan", .{});
    try vortex.sendQuery(query);
    const a = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0x6101), wire.id(a));
    try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(a));
    try testing.expectEqual(@as(u16, 2), wire.ancount(a));
    try testing.expectEqual(@as(u16, 0), wire.nscount(a));
    const q_end = try wire.questionEnd(a);
    try testing.expectEqualSlices(u8, query[12..q_end], a[12..q_end]);
    try testing.expectEqual(q_end + 32, a.len);
    try testing.expectEqual([4]u8{ 192, 168, 1, 10 }, try wire.firstAnswerAddress(a, q_end));
    try testing.expectEqual([4]u8{ 192, 168, 1, 11 }, try wire.firstAnswerAddress(a, q_end + 16));
    try testing.expectEqual(@as(u32, 60), try wire.firstAnswerTtl(a, q_end));

    // AAAA: the name is ours and has no IPv6 address, so NODATA with the SOA.
    // Forwarding it would ask the internet about a LAN name.
    try vortex.sendQuery(wire.query(&query_buf, 0x6102, "nas.lan", .{ .qtype = wire.Type.aaaa }));
    const aaaa = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u4, wire.RCode.no_error), wire.rcode(aaaa));
    try testing.expectEqual(@as(u16, 0), wire.ancount(aaaa));
    try testing.expectEqual(@as(u16, 1), wire.nscount(aaaa));

    try vortex.expectNoUpstreamQuery(200);

    // Exact match only: a name under it is not local, and goes upstream.
    try expectForwarded(&vortex, "media.nas.lan", 0x6103);
}

test "P4.4 a local record wins over the blocklist, and is logged as local" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // `ads.example.com` is on the fixture blocklist.
    const path = try writeLocalRecords(&tmp, "10.0.0.5 ads.example.com\n");
    defer testing.allocator.free(path);

    var vortex = try Instance.start(testing.io, testing.allocator, .{
        .local_records = path,
        .log_level = "debug",
    });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    var query_buf: [wire.max_message]u8 = undefined;
    var buf: [wire.max_message]u8 = undefined;
    try vortex.sendQuery(wire.query(&query_buf, 0x6201, "ads.example.com", .{}));
    const answer = try vortex.recvClient(&buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 1), wire.ancount(answer));
    try testing.expectEqual([4]u8{ 10, 0, 0, 5 }, try wire.firstAnswerAddress(answer, try wire.questionEnd(answer)));

    // Another name on the same list is still blocked: the override is the
    // name, not the list.
    try expectBlocked(&vortex, "tracker.example.com", 0x6202);

    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try vortex.signalAndWait(.TERM));
    try testing.expectEqual(@as(usize, 1), countLines(vortex.childLog(), &.{
        "scope=query", "qname=\"ads.example.com\"", "verdict=local", "rcode=0",
    }));
}

test "P4.4 a local name is answered over TCP too" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try writeLocalRecords(&tmp, "192.168.1.20 printer.lan\n");
    defer testing.allocator.free(path);

    var vortex = try Instance.start(testing.io, testing.allocator, .{ .local_records = path });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    const conn = try vortex.tcpConnect();
    defer conn.close(testing.io);

    var query_buf: [wire.max_message]u8 = undefined;
    try vortex.tcpSend(conn, wire.query(&query_buf, 0x6301, "printer.lan", .{}));
    var buf: [wire.max_message]u8 = undefined;
    const answer = try vortex.tcpRecv(conn, &buf, harness.default_timeout_ms);
    try testing.expectEqual(@as(u16, 0x6301), wire.id(answer));
    try testing.expectEqual(@as(u16, 1), wire.ancount(answer));
    try testing.expectEqual([4]u8{ 192, 168, 1, 20 }, try wire.firstAnswerAddress(answer, try wire.questionEnd(answer)));
}

/// Polls until `name` is answered locally with `addr`, or gives up. Each round
/// answers from the upstream if the query was forwarded instead, so polling
/// leaves nothing pending.
fn waitUntilLocal(vortex: *Instance, name: []const u8, addr: [4]u8) !void {
    const rounds = 40;
    var round: usize = 0;
    while (round < rounds) : (round += 1) {
        if (round > 0) try sleepMs(100);
        var query_buf: [wire.max_message]u8 = undefined;
        try vortex.sendQuery(wire.query(&query_buf, @intCast(0xD100 + round), name, .{}));

        var upstream_buf: [wire.max_message]u8 = undefined;
        if (vortex.recvUpstream(&upstream_buf, 200)) |forwarded| {
            var reply_buf: [wire.max_message]u8 = undefined;
            const reply = try wire.reply(&reply_buf, forwarded.data, .{});
            try vortex.sendUpstreamReply(&forwarded.from, reply);
            var client_buf: [wire.max_message]u8 = undefined;
            _ = vortex.recvClient(&client_buf, harness.default_timeout_ms) catch {};
            continue;
        } else |err| switch (err) {
            error.Timeout => {},
            else => return err,
        }

        var client_buf: [wire.max_message]u8 = undefined;
        const answer = vortex.recvClient(&client_buf, 200) catch continue;
        if (wire.ancount(answer) != 1) continue;
        const got = wire.firstAnswerAddress(answer, try wire.questionEnd(answer)) catch continue;
        if (std.mem.eql(u8, &got, &addr)) return;
    }
    std.debug.print("'{s}' was never answered locally after {d} rounds\n", .{ name, rounds });
    return error.ReloadNeverLanded;
}

fn rewriteLocalRecords(tmp: *testing.TmpDir, data: []const u8) !void {
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "local.hosts", .data = data });
}

test "P4.4 SIGHUP reloads the local records, and a broken file keeps the live ones" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try writeLocalRecords(&tmp, "10.0.0.1 alpha.lan\n");
    defer testing.allocator.free(path);

    // Blocklist refresh off, the harness default: SIGHUP must reload the
    // local records on its own, not only alongside a blocklist refresh.
    var vortex = try Instance.start(testing.io, testing.allocator, .{
        .local_records = path,
        .log_level = "info",
    });
    defer vortex.deinit();
    errdefer vortex.reportChildLog();

    try waitUntilLocal(&vortex, "alpha.lan", .{ 10, 0, 0, 1 });

    try rewriteLocalRecords(&tmp, "10.0.0.2 beta.lan\n");
    try vortex.signal(.HUP);

    // Both directions: `beta` answering proves the new file is live, and
    // `alpha` going upstream proves it replaced the old one.
    try waitUntilLocal(&vortex, "beta.lan", .{ 10, 0, 0, 2 });
    try expectForwarded(&vortex, "alpha.lan", 0x6401);

    // A typo saved mid-edit: the reload is refused, and `beta` still answers.
    try rewriteLocalRecords(&tmp, "10.0.0.3 gamma.lan\n10.0.0 broken.lan\n");
    try vortex.signal(.HUP);
    try sleepMs(500);
    try waitUntilLocal(&vortex, "beta.lan", .{ 10, 0, 0, 2 });
    try expectForwarded(&vortex, "gamma.lan", 0x6402);

    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try vortex.signalAndWait(.TERM));
    const log = vortex.childLog();
    try testing.expect(std.mem.indexOf(u8, log, "local records reloaded: 1 names") != null);
    try testing.expect(std.mem.indexOf(u8, log, "line 2: not an IPv4 or IPv6 address") != null);
    try testing.expect(std.mem.indexOf(u8, log, "keeping 1 names") != null);
    // With local records configured, SIGHUP did something, so it was not
    // reported as ignored.
    try testing.expect(std.mem.indexOf(u8, log, "SIGHUP ignored") == null);
}

test "P4.4 a malformed local records file refuses to start, naming the line" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try writeLocalRecords(&tmp, "192.168.1.10 nas.lan\n192.168.1.11 bad..lan\n");
    defer testing.allocator.free(path);

    var result = try harness.runUntilExit(testing.io, testing.allocator, .{ .local_records = path });
    defer result.deinit(testing.allocator);

    try testing.expect(result.failed());
    try testing.expect(std.mem.indexOf(u8, result.stderr, "line 2: not a valid hostname") != null);
    try testing.expect(std.mem.indexOf(u8, result.stderr, "refusing to start") != null);
}

test "P4.4 a missing local records file refuses to start" {
    var result = try harness.runUntilExit(testing.io, testing.allocator, .{
        .local_records = "/nonexistent/vortex-local.hosts",
    });
    defer result.deinit(testing.allocator);

    try testing.expect(result.failed());
    try testing.expect(std.mem.indexOf(u8, result.stderr, "cannot read local records") != null);
}
