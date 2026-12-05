# Changelog — what landed, and why it is shaped that way

Split out of [next_steps.md](next_steps.md) on 2026-08-19, which had grown to the point
where the history crowded out the board. **Nothing here is a to-do.** Entries are kept in
full because each records *why* a fix is shaped the way it is and what now keeps it that
way — the reasoning is the reason these are worth keeping, not the fact that they happened.

Newest first. Open work lives in [next_steps.md](next_steps.md).

---

## Landed 2026-12-04 — P4.4: local records, first slice

**`VORTEX_LOCAL_RECORDS` names a file of LAN names, in `/etc/hosts` format.** An address,
then one or more names, `#` comments to the end of the line. Unset by default. Scoped on
2026-12-04 to A/AAAA only. PTR, conditional forwarding and CNAMEs stay open under P4.4.

**A listed name is ours for every type** (`dns/local_records.zig`). A and AAAA get every
address listed for the name in that family, in file order, with the same 60 s TTL as a
null-IP block. Any other type, and a family the name has no address in, gets NODATA with the
synthetic SOA. Forwarding those instead would send a LAN name to the internet and bring back
NXDOMAIN, which some clients take as a reason to drop the A they already have. Matching is
exact: `nas.lan` answers neither `media.nas.lan` nor `lan`.

**Local records come before the allowlist and both blocklists.** `decide` consults them right
after the OPT checks. A name the operator wrote down resolves to what they wrote, even if a
list they do not control blocks it. The override is the name, not the list: other names on
the same list stay blocked.

**Strict parsing.** A bad address (including a port, brackets or a `%zone`), a name that is
not a hostname (labels 1–63 of letters, digits, `-`, `_`; 253 in all), an address with no
name, or a ninth address for one name in one family is an error naming the line. At startup
that refuses to start, before the sockets and the blocklist download, so a typo fails in
milliseconds. A missing file does the same. The file is the operator's own, so a mistake in
it is reported, not skipped. Names are lowercased and lose one trailing root dot, so they
compare equal to a parsed QNAME. An exact repeat of an address is dropped.

**Why 8 per family.** It keeps every local answer inside 512 bytes with no EDNS, so one is
never truncated: the longest question (271 bytes with its header) plus 8 AAAA (224) plus our
OPT (11) is 506. A unit test pins the arithmetic against `wireLen`.

**SIGHUP re-reads the file**, on the main thread, before it wakes the refresher. Reading a
few kilobytes off local disk does not need the refresher, and a reload has to work with
blocklist refresh disabled too. A file that no longer parses is refused, and the names
already loaded stay (`err`: "local records reload failed: …; keeping N names"), so a typo
saved mid-edit does not make every LAN name vanish. A generation is one arena behind a
pointer swapped under an `RwLock`, the same shape as the blocklist `Policy`. A lookup copies
its answers out under the shared lock, so the reply never points into a freed generation.
"SIGHUP ignored" is now logged only when there is neither refresh nor local records.

**What else changed.** `blocked_response.Options.answer` became `answers`, a slice, so one
reply can carry several records. `Plan` moved with it, and gained `Plan.nodata`. The query
log has a new verdict, `local`, and the `stats` event a `local` count.

**Tests:** 13 unit tests (11 in `local_records.zig`, including its `refAllDecls` guard: hosts
grammar with tabs, CRLF, comments and aliases; NODATA for the missing family, other types and
non-IN classes; exact matching; file order and dedupe; the cap per family; every rejection,
with its line number; name limits; an empty file; the generation swap; the 512-byte bound.
Plus multi-answer `buildInto` and the setting) and 6 integration cases:

- a local name: both addresses in order for A, NODATA with SOA for AAAA, nothing upstream,
  and a name under it forwarded
- a local record overriding the blocklist, logged as `verdict=local`, with another listed
  name still blocked
- the same answer over TCP
- SIGHUP: a new file replaces the old (both directions), then a broken file is refused and
  the live names keep answering, with refresh disabled
- a malformed file refuses to start, naming line 2
- a missing file refuses to start

**Mutation-checked, 12 of 12 killed.** Each rule broken on purpose, one at a time:

| Mutation | Caught by |
|---|---|
| Another type forwarded instead of NODATA | unit (NODATA) + integration (A/AAAA case) |
| NODATA without the SOA | unit (NODATA) + integration (A/AAAA case) |
| Names not lowercased | unit (grammar, `normalizeName`) |
| An exact repeat kept | unit (file order and dedupe) |
| Only the first address answered | unit ×2 + integration (A/AAAA case) |
| ANCOUNT always 1 | unit (multi-answer `buildInto`) + integration (A/AAAA case) |
| SIGHUP never installs | integration (SIGHUP) |
| SIGHUP reloads only with refresh on | integration (SIGHUP) |
| An unreadable file starts with no records | integration (malformed, missing) |
| The trailing root dot kept | unit (grammar, `normalizeName`) |
| A bad line skipped, not refused | unit (rejections) + integration (SIGHUP) |
| Blocklist consulted before local records | integration (override) |

## Landed 2026-12-04 — P4.3: upstream failover

**`VORTEX_UPSTREAM_HOST` is a list, tried in strict priority order.** `192.168.1.1, 1.1.1.1`
sends every query to the router while it answers. Items take `VORTEX_UPSTREAM_PORT` unless they
carry their own (`1.1.1.1:5353`, `[2606:4700::1111]:5353`). A single host means what it always
did. Up to 8, all in the family of `VORTEX_UPSTREAM_BIND_HOST`: one socket serves them all, so
a mismatch is now a startup error rather than a send that fails on every query. Strict
priority over round-robin, because a home network should know from its config which resolver
sees its queries. Decided 2026-12-04.

**Failover happens inside one client query.** Each attempt gets 1.5 s. When it passes, the
sweeper re-sends the same bytes, with the same proxy ID, to the next upstream: up to three
attempts (0, 1.5, 3.0 s) inside the unchanged 5 s deadline. A dead primary now costs a query
1.5 s instead of a SERVFAIL. With one upstream the re-send goes back to it, which covers a
lost datagram. A reply is accepted from **any upstream the query was sent to**, so a slow
primary answering after the re-send is still an answer. A reply from a configured upstream
that was never asked is discarded, like a forgery.

**What it took.** `PendingQuery` now keeps a copy of the query, stamped with its proxy ID,
plus `upstream`, `tried`, `attempts` and `retry_at`. The table owns the copy: duped before the
lock in `appendQuery`, freed whenever the entry leaves. `dueRetries` copies out the due
entries, so re-sends happen without holding the lock. `noteResend` reschedules the entry
**before** the send, so a fast reply already comes from an upstream in `tried`. The sweeper
ticks every 250 ms instead of every second, so an attempt times out within a quarter second
of its 1.5 s. Its log lines and idle-TCP check still run once a second. A failed upstream send
no longer drops the query. It is an attempt that will time out and be re-sent.

**Health comes from timeouts, not probes** (`utils/upstreams.zig`, pure and socket-free). Three
consecutive timeouts mark an upstream down for 30 s, and new queries start on the next one.
When the 30 s pass, the next query is the probe. A reply brings the upstream back (`info`:
"answering again"), and a timeout marks it down again at once, because its count was never
reset. Each outage is logged once at `warn`. The `stats` event gained `retried`, a count
that climbs when an upstream is dropping queries even while every query still gets answered.
A single upstream is never marked down: there is nowhere else for its traffic to go.

**Upstream SERVFAIL is relayed, not retried.** It is often legitimate (broken DNSSEC), and a
second resolver would usually just double the wait for the same answer. Decided 2026-12-04.

**TCP fails over on errors, not on hangs.** `tcpForward` tries each upstream once in `pick`
order, moving on after a refused connection or a bad reply. `std.Io` streams have no timeout,
so an upstream that accepts and never answers still holds the connection until the 10 s idle
cancel. TCP outcomes do not feed health: an upstream that refuses only TCP is still a working
UDP resolver.

**Tests:** 12 unit tests, plus a `refAllDecls` guard (list parsing in every form and every rejection, family check,
`pick`'s four-tier order, down/probe/recovery, single upstream never down, `indexOf`, the
attempt schedule fitting the deadline, the table's stamped copy and its freeing,
`dueRetries`/`noteResend`, settings) and 6 integration cases against a real child with two
fake upstreams:
- a silent primary fails over to the secondary inside one query, with identical bytes, no
  earlier than the attempt timeout and well before the deadline
- with one upstream, an unanswered attempt is re-sent to it
- a late reply from the primary still answers, and the secondary's then reaches no one
- a reply from an upstream never asked is discarded, and the real answer still lands
- three timeouts mark the primary down, the next query goes straight to the secondary, and
  the outage is logged exactly once
- a TCP query fails over when the primary refuses the connection

*270/270 — 214 unit, 56 integration*, on Zig 0.16.0 and 0.17.1. The existing 50 cases pass
unchanged with re-sends going to their single fake upstream.

**Mutation-checked: 8 mutations, 8 killed**, each run against the full suite and reverted:

| Rule broken | Killed by |
|---|---|
| No re-send is ever scheduled | the schedule unit test and four integration cases |
| The dispatcher accepts a reply from any configured upstream | the never-asked case |
| Nothing is ever marked down | the health unit test and the marked-down case (the first form of this mutation did not compile; rerun as `count < 1000`) |
| `pick` ignores health | both `pick` unit tests and the marked-down case |
| TCP tries only the primary | the TCP case |
| Only the latest attempt's upstream may answer | the late-reply case |
| The stored copy is not stamped with the proxy ID | two table unit tests and three integration cases |
| The timeout behind a re-send is not counted | the marked-down case |

**Not done here:** configurable timings (P2.1), a TCP hang timeout, per-upstream counters, and
DoT/DoH (P3.7). Not yet run against real upstreams. That belongs with step 1, the live host.

---

## Landed 2026-11-22 — P2.3 phase 2: the per-query record and counters

**Every query now gets exactly one record, with real fields.**

```
ts=… level=debug scope=query client="192.168.1.20:51734" transport=udp qname="ads.example.com" qtype=1 verdict=block rcode=0 latency_us=41
```

`verdict` is `block`, `hit`, `forward`, `reject`, `timeout` or `servfail`. Before this, the
`query` scope carried `verdict=… qname=…` as text inside `msg`, with no client, type or latency,
and an allowed name logged twice (once at the policy, again at the cache).

**At `debug`, because it is personal data.** The record says which device looked up which
site. Under the shipped `info` it is never written. What `info` gets instead is a `stats` event
once a minute, skipped when idle, with no per-device data: `queries`, then one count per
verdict, plus `dropped` (datagrams that got neither a reply nor a record) and `shed` (forwards
refused at the pending cap). Decided 2026-11-22.

**Written where a query's fate is known, once.** A local answer (block, cache hit, rejection)
is recorded in `decide`, which now takes a `Meta` with the client and the receive time. A
forward carries its qname, qtype and start time in `Forward`, and over UDP in `PendingQuery`.
Its record is written by whatever completes it: the dispatcher (`forward`), the sweeper's
deadline (`timeout`), or the TCP path (`forward` or `servfail`). A shed forward gets a count and
no record. One line per refused datagram is exactly what P1.5 avoids during a flood.

**`log.zig` gained events.** `event(.debug, .query, .{ … })` writes each field of a struct
literal as a logfmt pair. Integers and enum tags are written bare. Strings and anything with a
`format` method, such as an `IpAddress`, are quoted and go through the same `EscapingWriter` as
`msg`, so a hostile qname still cannot forge a record or a field. The text format writes the
same pairs after `level(scope):`. `scope=query` now means only these records: the one other
line in that scope, an upstream record dump, moved to `scope=upstream`.

**Two 0.16/0.17 differences, both at compile time.** `std.meta.fields` is a compile error in
0.17, and `std.builtin.Type.Struct` changed shape, so `@typeInfo(T).@"struct".fields` fails
there. `std.meta.fieldNames` is the spelling both accept.

**Tests:** 7 unit tests (exact event bytes; a hostile qname rendered to the exact escaped
bytes; an address quoted; the text form; every counter and `take`; latency clamped; `rcodeOf`)
and 4 integration cases against a real child at `debug`:
- a blocked, a forwarded and a cached query get exactly one record each, with every field
  present, none as `msg`, and the forward's latency the round trip rather than the uptime
- an unanswered forward is recorded as `timeout` with rcode 2
- a blocked and a forwarded TCP query are each recorded with `transport=tcp`
- at `info`, no `scope=query` line is written at all

*251/251 — 201 unit, 50 integration*, on Zig 0.16.0 and 0.17.1.

**Mutation-checked: 14 mutations, 13 killed, 1 equivalent**, each run against the full suite
and reverted:

| Rule broken | Killed by |
|---|---|
| The block record / the cache-hit record is not written | the three-query case (and the TCP case, for the block) |
| A forward recorded under the wrong verdict, or with an rcode not read from the reply | the three-query case |
| A timeout recorded as a forward | the timeout case |
| A TCP forward recorded as UDP | **survived at first.** The TCP case only sent a blocked query, which `decide` records, never reaching the TCP handler's own record. It now forwards one too |
| Records written at `info` | the `info`-level case |
| Strings written unescaped | the hostile-qname unit test |
| Numbers quoted | the exact-bytes unit test, and every integration case that matches `qtype=1` |
| A hit counted as a block / `take` not resetting | the counters unit test |
| The start time / the qname not carried into the pending entry | the three-query case (latency bound, qname match) and the timeout case |
| Latency clamp `<=` → `<` | **equivalent**: at equal times the subtraction already gives 0, so no test can tell them apart |

**Not done here:** counters for orphan replies and cache evictions, a separate upstream-latency
figure, and any way to read the counters other than the log (a metrics endpoint). The
`stats` event itself is checked by the unit tests on its parts, not end to end, since its
one-minute window is too long for an integration case.

---

## Landed 2026-11-22 — P2.4: graceful shutdown and SIGHUP refresh

**SIGTERM and SIGINT now shut Vortex down cleanly.** Before this, the only exit was a crash or
a signal's default action, which ends the process mid-write. Now the process logs
`shutting down signal=TERM`, cancels every loop and connection, frees everything, logs
`stopped`, and exits 0. `stopped` comes from the first `defer` in `main`, so it is written only
after every other deferred cleanup has run.

**SIGHUP refreshes the blocklists at once.** `systemctl reload vortex` sends it, through a new
`ExecReload` in the unit. It does not re-read settings, which still need a restart. With refresh
disabled (`VORTEX_BLOCKLIST_REFRESH_SECS=0`), SIGHUP is logged and ignored. Before this,
SIGHUP's default action killed the process.

**Shape.** [signals.zig](../src/utils/signals.zig) installs one handler for all three signals.
**The handler only stores to atomics**, because a signal can land on any thread mid-anything,
including inside a `std.Io` call that holds a lock. Logging, cancelling and waking the refresher
all happen on the main thread, which `main` gave a new job: the UDP ingress loop, formerly the
tail of `main`, is now a task in the group like every other loop. The main thread polls the
signal flags every 100 ms. On stop it returns, and the existing deferred `group.cancel` ends the
blocked `receive` along with everything else. The handler is installed before the blocklist
fetch, so a SIGHUP during a slow startup no longer kills it. A SIGTERM there is held until the
first poll.

**Queries in flight are dropped, not drained.** A client retries a lost datagram in about a
second, and a restart stays instant. Decided 2026-11-22.

**The 0.16 trap.** The refresher first waited on an `Io.Event` with a timeout, which SIGHUP set.
The suite passed under 0.17.1 and hung under 0.16.0, the CI pin. Under 0.16,
`Event.waitTimeout` honoured neither its timeout nor cancellation, so `group.cancel` waited for
the refresher forever. The refresher now sleeps in 250 ms steps against an atomic flag, and
`io.sleep` is cancellable on both. **Run the suite under the CI toolchain, not only the local
one:** this would have shipped green.

**The harness trap.** `Child.kill`, which every case's teardown used, sends SIGTERM and then
waits. Until now that was a kill. After P2.4 it is a request Vortex handles, so a broken
shutdown would hang every case's teardown, not just the shutdown cases: the mutation that
ignores a stop request hung the whole suite exactly this way. `stopChild` now sends SIGKILL by
pid first. Shutdown is tested by `signalAndWait`, which is bounded, not by teardown.

**Tests:** 2 unit tests in `signals.zig` (calling the handler directly, since a real SIGTERM to
the test runner would kill it) and 4 integration cases, which signal a real child:
- SIGTERM with a TCP connection open: exit 0, both lines, in order
- SIGINT: exit 0
- SIGHUP with an hour-long interval: the new list is live within the poll, and the process is
  still there to stop
- SIGHUP with refresh disabled: logged, ignored, still serving

The harness gained `signal`, `signalAndWait` (drains stderr while it waits, bounded like
`runUntilExit`), a per-case `log_level`, and a SIGKILL in teardown (below). *239/239 — 193 unit, 46 integration*, on Zig
0.16.0 and 0.17.1.

**Mutation-checked: 10 mutations, all killed**, each run against the full suite and reverted:

| Rule broken | Killed by |
|---|---|
| The handler is never installed | all four signal cases (SIGTERM and SIGINT end the process by their default action, SIGHUP kills it) |
| The main loop ignores a stop request | all four signal cases, once `stopChild` stopped relying on SIGTERM; before that fix, this mutation hung the suite |
| SIGHUP not recorded | both SIGHUP cases and the `signals` unit test |
| SIGINT not mapped to stop | the SIGINT case and the `signals` unit test |
| A stop request is not sticky | both shutdown cases and the `signals` unit test |
| The main thread never raises the reload flag / the refresher ignores it | the SIGHUP-refresh case |
| `stopped` is never logged | the SIGTERM case |
| Shutdown exits non-zero | all four signal cases |
| The shutdown line names no signal | the SIGTERM case and the `signals` unit test |

**Not done here:** draining queries in flight, re-reading settings on SIGHUP, and sd_notify,
which still pairs with running the unit on a real host (P2.6).

---

## Landed 2026-11-22 — P4.1: blocked-response strategy

**A blocked name now gets an answer chosen by query type.** `VORTEX_BLOCK_RESPONSE` picks
one of three strategies:

| Query type | `null_ip` (default) | `nodata` | `nxdomain` |
|---|---|---|---|
| A | NOERROR, `0.0.0.0`, TTL 60 | NOERROR, no answer, SOA | NXDOMAIN, SOA |
| AAAA | NOERROR, `::`, TTL 60 | the same | the same |
| any other type, or a class other than IN | NOERROR, no answer, SOA | the same | the same |

Before this, every block was NXDOMAIN. That claims the name does not exist, which some apps
treat as a hard failure and retry. **`null_ip` is the default** because an app trying to connect
to `0.0.0.0` fails at once with "connection refused". It is also what the hosts-format lists
Vortex loads literally say. Decided 2026-11-22, together with the TTL.

**HTTPS gets NODATA, not an address.** Browsers send an HTTPS query (type 65) next to A and
AAAA, and an address record in reply to it would be malformed. Only an A or AAAA question in
class IN gets an address.

**The TTL is 60 s, not the SOA's 3600.** It is how long a device keeps a block after the name
is unblocked. Blocked names are answered locally, so a device re-asking costs nothing upstream.
A null-IP answer carries no SOA, because it is a positive answer and the SOA exists so that a
negative one can be cached (RFC 2308).

**Shape.** [blocked_response.zig](../src/dns/blocked_response.zig) gained `Answer`, one record
whose NAME is a compression pointer to the question at offset 12. `buildInto` writes it before
the SOA and OPT, in RFC 1035's section order. The strategy × qtype table is `plan`, a pure
function, so it is tested exhaustively without building a message. `decide` calls `plan` and
passes the result through, so UDP and TCP cannot disagree on it. The startup line now names the
active strategy, and a value that is not one of the three is a startup error.

**Tests:** 6 unit tests (exact bytes for the A and AAAA answers, the AAAA one followed by our
OPT; the one-byte-short buffer; the whole `plan` table; `Strategy.parse`; settings) and 4 new
integration cases (default A and AAAA; HTTPS gets NODATA; `nodata`; a malformed value refuses
to start). The NXDOMAIN case keeps its byte-level checks, now pinned to `nxdomain`. Nine
assertions that only meant "this was blocked" go through one helper, `wire.isNullIpBlock`, so
the next change of default is one edit. *232/232 — 190 unit, 42 integration*, on Zig 0.17.1
and 0.16.0.

**Mutation-checked: 14 mutations, all killed**, each run against the full suite and reverted:

| Rule broken | Killed by |
|---|---|
| ANCOUNT not set / NAME pointer wrong / RDLENGTH wrong | both exact-bytes tests, plus the TCP and EDNS integration cases |
| Answer TYPE wrong | the exact A-answer test |
| A and AAAA addresses swapped | the `plan` table, and every integration case that checks for a blocked name |
| HTTPS and other types get an address | the `plan` table and the HTTPS integration case |
| A non-IN class gets an address | the `plan` table |
| A null-IP answer also carries an SOA | the `plan` table and three integration cases |
| TTL 3600 instead of 60 | both exact-bytes tests and the default A/AAAA case |
| `decide` ignores the setting / the setting never reaches `Context` | the `nodata` and `nxdomain` integration cases |
| A bad value accepted as the default | `Strategy.parse`, settings, and the malformed-value case |
| `nodata` answers NXDOMAIN / `nxdomain` answers NODATA | the `plan` table and the matching integration case |

**Not done here:** any per-list or per-name choice of strategy (one setting covers every block),
and a configurable TTL. Neither has a user yet.

---

## Landed 2026-11-22 — P2.7: client allowlist

**Vortex now enforces "home network only" itself.** `VORTEX_ALLOW_CLIENTS` is a
comma-separated list of `local`, `any`, addresses and `address/prefix-length` ranges. The
default, `local`, is loopback, RFC 1918, link-local (169.254/16, fe80::/10), CGNAT (100.64/10)
and ULA (fc00::/7). Before this, the only guard against a listener reachable from the internet,
most likely over IPv6 where NAT hides nothing, was a comment in the env file. Merged as PR #15,
with two fixes in PR #16.

**One address space.** [allowed_clients.zig](../src/utils/allowed_clients.zig) stores every
range as an IPv6 prefix, with IPv4 ranges held IPv4-mapped (`::ffff:a.b.c.d`, prefix + 96), and
maps an IPv4 client the same way before matching. A dual-stack `::` listener already sees IPv4
clients as `::ffff:a.b.c.d`, so they match the IPv4 ranges with no special case. Parsing and
matching are pure, so they are unit-tested without an `Io`.

**Checked first, and dropped rather than refused.** The UDP check runs in the ingress loop
before anything that can send, including the oversize FORMERR, so no reply of any kind reaches
an address outside the list. Its source may be forged, the same rule P1.5 follows. Over TCP the
check runs at accept, and the connection is closed before it takes a `ConnTable` slot, so
clients outside the list cannot fill the table and lock out the ones inside it. Denials are not
logged one by one. `Gate` counts them and keeps the latest address, and the sweeper logs one
line a second. The address is there so an operator can spot a LAN client the list misses, such
as one querying from a global IPv6 address.

**Fail loud.** A malformed item is a startup error naming that item. `any` logs a warning at
startup. As first merged, the error path logged the item and then *returned the default*, so
Vortex started under `local` instead of refusing to. PR #16 fixed it.

**The harness could not see that bug: it hung instead.** `runUntilExit` read the child's
stderr to EOF before its bounded wait, and a child that never exits never closes stderr. So
the case written for exactly this rule blocked the suite forever, and a filtered run of it from
11-15 was still alive a week later. The drain now runs on a task of its own, concurrently with
`waitBounded`. On timeout the kill closes the pipe and the drain ends. This covers P2.2's
fail-closed case too, which had the same exposure.

**Tests:** 9 unit tests in `allowed_clients.zig`, one in `settings.zig`, and three integration
cases:
- a client outside the list gets nothing over UDP (blocked name, forwarded name, oversized
  query) and its TCP connection is closed, while `::1` is still served
- an IPv4 range matches an IPv4 client on `::`, and `::1` does not
- a malformed list refuses to start, naming the bad item

Readiness for the first case is probed from `::1` (`Readiness.ip6_blocked_probe`), because the
case's own client is deliberately outside the list. *222/222 — 184 unit, 38 integration*, on
Zig 0.17.1 and 0.16.0.

**Mutation-checked: 16 mutations, all killed**, each run against the full suite and reverted:

| Rule broken | Killed by |
|---|---|
| A bad value falls back to `local` (the merged bug) | settings unit test; the malformed-list integration case, which now fails in ~60 s instead of hanging |
| `local` narrowed or missing a range: 172.16/12 → /16, CGNAT dropped, ULA /7 → /8, fe80::/10 → /16 | `local allows every home-network range and nothing public` (each separately) |
| IPv4 clients not mapped into `::ffff:` | four unit tests, and every IPv4 integration case at readiness |
| UDP check removed / moved after the oversize FORMERR | the outside-the-list case (its oversized-query step catches the reordering) |
| TCP check at accept removed | the outside-the-list case |
| Partial-byte bits ignored in `contains` | four unit tests |
| `any` ignored | its unit test and the outside-the-list case |
| `Gate` stops counting | the `Gate` unit test |
| Over-long prefix accepted | parse, settings and malformed-list tests |
| Host bits not masked | **survived at first.** The masking test used `/24`, where the host byte is never compared, so masking made no difference. A `198.51.100.7/20` case, with the boundary inside a byte that carries host bits, now kills it |
| A list without `local` still allows local | four tests, unit and integration |
| An empty list accepted | parse and settings tests |

**Not done here**, and listed under P2.7 in [next_steps.md](next_steps.md): advertising Vortex
by a global IPv6 address, which needs `local` to include the host's own prefixes, and per-client
rate limiting, deferred because inside a LAN it would only be about fairness.

---

## Landed 2026-10-06 — P2.6: deployment surface (Linux/systemd)

**A unit, not just a port.** [deploy/systemd/vortex.service](../deploy/systemd/vortex.service)
runs Vortex as a `DynamicUser` whose only capability, ambient and bounding, is
`CAP_NET_BIND_SERVICE`. It runs under the usual sandbox (`ProtectSystem=strict` via DynamicUser,
private devices, `@system-service` syscall filter minus `@privileged`, INET/UNIX sockets only),
with `StateDirectory=vortex` holding the P2.2 blocklist cache so a boot without network still
starts filtering. `Restart=on-failure` is capped at five tries in five minutes, because a
fail-closed start against a dead list host fails identically every time.

**Config stays in the env file.** The unit sets exactly one variable, `VORTEX_ENV_FILE`, which
also makes the file mandatory. Anything else set with `Environment=` would silently override the
operator's file, since the process environment wins. [vortex.env](../deploy/systemd/vortex.env)
sets only what a service install has to change: `[::]:53`, an upstream other than the home-router
default, the cache path and logfmt.

**IPv6 with no new code path.** `VORTEX_LISTEN_HOST=::` already parsed; what was missing was
evidence. In std 0.16, neither `bind` nor `listen` sets `IPV6_V6ONLY` unless asked, so both
sockets take the kernel default, which on Linux (and macOS) is dual-stack. One `::` listener
therefore serves IPv4 clients too, v4-mapped, over UDP and TCP alike. Two integration cases pin it,
each down the blocked path, the **dispatcher** reply path (the client address saved in
`PendingTable` has to round-trip in its own family) and TCP: one an IPv6 client on `::1`, and one an
IPv4 client on `::`. The second is the one that breaks if anything ever sets V6ONLY. The harness
gained `Options.listen` for this. Deliberately *not* passed: 0.16's `ip6_only = true` clears
V6ONLY instead of setting it, and 0.17 changes the field's type.

**Bind failures say which socket and why.** The old message was `Error: failed to create
socket...`, for every socket and every cause. It now names the socket and address, plus a hint for
the two failures a first port-53 deployment hits. `AddressInUse` points at systemd-resolved's stub
listener. EACCES, which 0.16's bind reports as `Unexpected` because its error set has no
`AccessDenied`, points at `CAP_NET_BIND_SERVICE` when the port is below 1024. The TCP `listen`
gets the same treatment. The startup line prints addresses with `{f}`, so IPv6 reads `[::]:53`.

**Not done here**, and listed under P2.6 in [next_steps.md](next_steps.md): validating the unit
on a live systemd host, reply source-address pinning on multihomed hosts, multiple listen addresses,
and sd_notify.

---

## Landed 2026-09-28 — P3.5/P3.6: EDNS0 and TCP

Phases 2 and 3 of the protocol plan, combined into one branch. Combining them removed the
reason for the planned interim: phase 2 alone would have clamped forwarded OPTs to 4096,
because 1232 produces more TC=1 and TC=1 is only honest with a TCP listener to retry against.
Here the listener and the 1232 clamp land together.

**One `decide` for both transports.** `handleQuery` was split into a transport-agnostic
`decide` (header → question → OPT → policy → cache) returning `drop`, `reply` or `forward`,
and the two things only a transport can do: UDP forwards through `PendingTable` and the
dispatcher; TCP forwards over its own connection. Cache filling moved out of `dispatcherLoop`
into `storeReply`, shared the same way. So a rule about what gets blocked, cached or rejected
cannot drift between UDP and TCP — there is one copy of it.

**EDNS0 ([edns.zig](../src/dns/edns.zig)).**
- `find` walks *every* record after the question: a second OPT is only detectable by
  looking, and a query whose counts do not add up is not one whose OPT can be trusted. Both
  are FORMERR; an OPT outside Additional or with an owner name is too.
- Version > 0 is **BADVERS** — RCODE 16, which is 0 in the header and 1 in the OPT's
  extended-RCODE byte, so it cannot be expressed without an OPT in the reply.
- A blocked name queried with an OPT gets **our** OPT back (payload 1232, DO copied), after
  the SOA. The test that pinned the old drop was rewritten on purpose, as `next_steps.md`
  said it would have to be.
- The forwarded OPT's payload size is **clamped in place** to 1232 (4096 with TCP off), so
  upstream never sends a reply larger than we will relay unfragmented.
- **The cache key gained the requester's EDNS class** — none / plain / DO. An answer is
  shaped by its requester: without the partition, a 1000-byte reply with an OPT and RRSIGs
  fetched for one client would be served to a plain 512-byte client.
- **Hit-time size check, for free:** `cache.get` is handed a buffer exactly as large as this
  client may receive, and `get` already treats an entry that does not fit as a miss. A 900-byte
  entry is forwarded again for a 512-byte client, never cut.

**TCP.**
- A listener on the listen address. The accept loop is a supervised loop like the others;
  **each connection is an `io.concurrent` task**, never `async` — a connection lives as long
  as its client keeps it open, and `async` may run a task inline, which here would stall
  every other accept until it ended. `concurrent` has no limit of its own, so
  [ConnTable](../src/utils/conn_table.zig) is the limit (`VORTEX_MAX_TCP_CONNS`, default 64;
  past it a connection is closed on arrival), and `asyncLimit` reserves a slot per
  connection on top of the handlers' share, as it does for the loops.
- **Idle timeout by cancellation.** `std.Io` streams have no read timeout, and SO_RCVTIMEO
  underneath is not an option: the runtime treats the resulting EAGAIN as a programmer bug
  and panics. So each slot holds its task's `Future`, and the sweeper's 1 s tick cancels
  those that have not completed a message in 10 s. Counted per whole message, so a client
  trickling a byte at a time cannot hold a slot (slowloris), and a stalled upstream TCP
  forward is bounded by the same clock.
- A cancellation arrives at one cancellation point only, and a stream reader reports it as a
  generic `ReadFailed` with the cause on the side. `streamError` digs it back out: a
  connection task that swallowed it would carry on, and the sweeper — waiting on that task
  while holding the table's lock — would wait forever.
- TCP queries are forwarded over a fresh TCP connection. No `PendingTable`: the stream pairs
  reply with query, and an off-path attacker cannot race a reply into it. The ID and the
  question hash are still checked.

**Verified live against 1.1.1.1 with `dig`:** `TXT microsoft.com` comes back TC=1 over UDP
at 1232, `dig` retries over TCP, and all 58 answers arrive through Vortex's listener and its
upstream TCP forward. BADVERS, the blocked-reply OPT, and DO pass-through (RRSIGs returned for
`cloudflare.com`) all behave as specified.

**Found while testing, both fixed:**
- **A restart could fail with AddressInUse.** The TCP listener did not set SO_REUSEADDR, so
  for as long as a previous process's TCP connections sat in TIME_WAIT, a new one could not
  bind. Found as an integration flake: the harness reserves ports by binding UDP, and a port
  free for UDP can still be in TIME_WAIT on TCP from an earlier case. The listener now sets it;
  Zig's option sets SO_REUSEPORT too, which cannot let a second Vortex share the port because
  the UDP socket binds first, without reuse. The harness now checks both protocols.
- **A refused TCP connection can arrive as a reset, not an EOF.** Closing a socket with an
  unread query in it makes the kernel send RST. Correct behavior; the harness now reports the
  real cause instead of a bare `ReadFailed`, and the cap case treats either as "refused".

**Tests:** 206/206 (173 unit, 33 integration). Unit: `edns` (parse, duplicate, misplaced,
counts, clamp, exact OPT bytes), `blocked_response` (our OPT after the SOA, none when not
asked, BADVERS shape, short buffer), the cache key's EDNS class, `ConnTable` (cap, reclaim,
idle cancel, release) with real tasks, and the new setting. Integration, 12 new: OPT on
blocked replies; the 1232 clamp and its 4096 fallback with TCP off; BADVERS; duplicate OPT;
cache partitioning; the size-limited hit; TCP blocked, forwarded (a 5000-byte answer, whole),
pipelined, the connection cap with slot reuse, and a stalled connection closed by the idle
timeout. **Mutation-checked twelve ways**, each removing one rule — every one fails its case.
One first reported as missed was a mutation that only touched `eql` while the hash still
separated the partitions; removing EDNS from the key entirely fails both the integration case
and a unit test.

---

## Landed 2026-09-28 — cache: TC=1 is never stored, and hits echo the client's casing

Phase 1 of the protocol-completeness plan. Two defects in the P3.3 cache, both on the path a
client sees.

**An upstream reply with TC=1 was cached.** `isCacheable`'s documentation listed TC=1 as a
refusal, but `dispatcherLoop` passed it `reply_msg.flags.trunc` — the kernel's flag for *our*
receive buffer overflowing — and nothing read the header's TC bit. So when upstream truncated
an answer to fit one requester's limit (512 bytes for a client without EDNS), that truncated
reply was stored and served, TC bit included, to every client for the full TTL, however large
an answer they could take. Reproduced with a probe case before the fix: the second query was
answered from cache with TC=1. Upstreams that reply to a truncated query with an empty answer
section escaped it, because no TTL could be extracted; ones that send a partial answer did not.
`isCacheable` now refuses either source.

**A hit echoed the first requester's question casing.** The key is the lowercased name, so a
`Cased.Example.COM` entry serves `cASED.eXAMPLE.com` — with the first client's question bytes.
A client using 0x20 (random QNAME casing as extra anti-spoofing entropy; Unbound does this)
compares the echo exactly and drops the reply. This was listed as known residue of P3.3.
`finalizeServed` now takes the asking client's question bytes and writes them over the
stored question, after checking the two are the same name case-insensitively. A mismatch is
`error.QuestionMismatch`, which the existing hit path already turns into a normal upstream
query. Same name means same length, so the compression pointers into offset 12 are untouched,
and the question slice now also fixes the records offset the function used to take separately.

**Tests:** 174/174 (153 unit, 21 integration). Unit: `isCacheable` refuses a header TC=1;
`finalizeServed` writes the client's casing and moves nothing else; a same-length different
name is refused. Integration: a TC=1 reply is relayed to the client but the next query is
forwarded; a hit's question section matches the second client's bytes exactly.
Mutation-checked — dropping the TC check, the casing copy, or the name check each fails a case.

---

## Landed 2026-09-28 — P1.5 pending-table cap

`PendingTable` refuses new entries past `VORTEX_MAX_PENDING` (default 4096, range 1..65536),
and `handleQuery` drops the query without a reply. This is the bound the 09-19 premise
correction called for: the runtime already bounds handlers, but a handler returns right
after the upstream send while its entry lives until the reply or the 5 s sweep, so occupancy
was arrival-rate × 5 s and nothing else.

**What the table did at its old limit.** It was never strictly unbounded — the 16-bit proxy ID
caps it at 65,536 — but reaching that cost 16 random draws plus a linear scan of the whole ID
space, under the mutex, for every query a flood sent, each followed by an `err`-level log
line. The cap is now checked before any ID is drawn, so a full table costs one comparison.

**Decisions:**

- **Drop, not SERVFAIL.** Until P2.7 rate limiting exists, answering every refused packet
  reflects traffic at spoofed sources, even with no amplification. The cost is that when the
  upstream is dead, clients past the cap wait out their own timeout; the ones in the table
  still get the sweeper's SERVFAIL.
- **The check is in `appendQuery`, not at ingress** — a departure from the P1.5 entry, which
  said to shed before the `dupe`. Blocked names and cache hits return before `appendQuery` and
  never hold a slot; an ingress check would shed them too, so a flood of forwarded names would
  switch the blocklist off for everyone. The `dupe` it would have saved is already bounded by
  the runtime. One check, inside the lock, also leaves no window between check and insert.
- **Counted, not logged per refusal.** `takeShed` returns and resets a count under the table's
  mutex; the sweeper logs `shed N queries` at most once a second. A log line per shed
  datagram would spend stderr at flood rate. The count is the first of P2.3's counters.
- **0 is an error**, not "off". Every other `0` in `Settings` disables something; disabling a
  safety bound should not be one typo away.

**Tests:** 170/170 (151 unit, 19 integration). A `settings` test pins the range; a
`PendingTable` test covers refusal at the cap, the shed count and its reset, and slot reuse; the
existing ID-space test now expects `TableFull`. Two integration cases, with the cap at 4 and 1:
the query past the cap is neither forwarded nor answered while a blocked name *is* answered,
and a slot freed by an upstream reply is reused. Mutation-checked four ways — no cap, SERVFAIL
instead of drop, the check moved ahead of the policy verdict, and `complete` not freeing its
entry — each fails at least one case.

---

## Landed 2026-09-27 — background loops get threads of their own

**A startup hang on any host with three or fewer CPUs**, found while planning P1.5 and
reproduced before it was fixed. The dispatcher, sweeper and refresher were spawned with
`group.async`. `Io.Threaded` sizes `async_limit` at CPUs − 1, and at the limit `async` does
not queue — it runs the task **inline on the calling thread** (`std/Io/Threaded.zig`,
`groupAsync` → `groupAsyncEager`). A loop never returns, so whichever loop hit the limit ran
inside `main` forever and the ingress loop never started: bound, silent, unanswering.

| CPUs | Before |
|---|---|
| ≤ 2 | Hung at startup under any config |
| 3 | Hung at startup under the default config (refresh on = three loops, two slots) |
| 4 | Started, but the loops held all three slots for life, so every handler ran inline on the ingress thread — fully serial |

Reproduced on a 10-CPU machine by forcing `async_limit` to 2: with refresh off it served,
with the default refresh it never logged `listening=`.

**The fix is two parts, and they cover different halves:**

- **Loops start with `group.concurrent`** (`spawnLoop` in [main.zig](../src/main.zig)). It gets a
  thread or fails with `error.ConcurrencyUnavailable`, which is now fatal at startup. The inline
  fallback also fires on task-allocation OOM and on `Thread.spawn` failure, so this closes the
  hang for every cause, not just the limit.
- **`async_limit` is raised by the loop count** (`asyncLimit`). `concurrent` tasks still count in
  the same busy counter `async` is compared against, so without this the loops would still eat
  the handlers' slots. This is what needed `main` to own its `Io.Threaded` — `std.process.Init`
  exposes its runtime only as a type-erased `Io`, and `setAsyncLimit` is a method on the
  concrete type.

`VORTEX_HANDLER_THREADS` makes the handler share an operator knob (default CPUs − 1, and `0`
is legal: every handler inline on the ingress thread).

**Two bugs found on the way, both on failure paths:**

- **Owning the runtime broke error exits.** When `main` returns an error, `start.zig` logs it
  through `logFn` *after* `main`'s defers have run — and `obs_log` still pointed at the
  now-deinitialized runtime, so the record deadlocked on its stderr lock. The fail-closed case
  caught it as a hang. `obs_log` is now handed back to `init.io` before the runtime goes.
- **The harness buried "did not start" under a crash.** `Instance.start` copied the spawned
  `Child` into the instance and kept its errdefer on the local. On the not-ready path
  `reportChildLog` killed and reaped the instance's copy, then the errdefer killed the stale
  local — a reaped pid — and panicked with `SRCH`. The errdefer now targets the instance.

**Tests:** 166/166 (was 163/163) — 149 unit plus 17 integration: a `settings` test pinning
`0` as distinct from unset, an `asyncLimit` test, and an integration case that starts with
`VORTEX_HANDLER_THREADS=0` and refresh on, then round-trips a forwarded query. Mutation-checked:
reverting to `async` loops without the extra slots fails it with `VortexDidNotStart`. Reverting
*only* `concurrent` → `async` passes, by design — with the slots reserved the loops fit; what
`concurrent` adds is that the OOM and spawn-failure fallbacks become errors instead of hangs,
which no harness case can provoke.

---

## Landed 2026-09-15 — the cache reclaims expired entries on read

`Cache.get` now removes and frees an entry it finds expired, instead of reporting a miss and
leaving it for the sweeper.

The old behavior was deliberate and its comment gave two reasons, both of which were false:

> *An expired entry reports a miss and is left for the sweeper: reclaiming it here would turn
> every lookup into a writer and serialize the read path for no gain.*

**"Turn every lookup into a writer"** — `get` already takes the cache's `Io.Mutex`, which has
no shared mode. Every lookup was already a writer and the read path was already fully
serialized, so reclaiming inside that critical section costs a hash remove and a free and
changes nothing about concurrency. The sentence describes an `RwLock` the cache does not
have. (`Policy` acquired one on 09-13, which is probably where the intuition came from.)

**"For no gain"** — the gain is a *slot*, not memory. `put` does not evict at capacity; it
undoes the insert and declines to cache. So a dead entry held a live one out until the next
sweep, and the sweeper runs every 30 ticks of the 1 s loop. With 300-second TTLs a cache
sitting at `max_entries` produces expired entries continuously, so the failure mode was a
resolver that had quietly stopped accepting new answers while full of ones it could not
serve — for up to 30 seconds at a time.

The cost lands only on the path where a hit turns out to be stale, not on an ordinary miss
and not on a live hit.

### What the sweeper is now for

It is the backstop rather than the primary reclaimer. Anything still expired at sweep time is
a **cold** key — one that expired and was never asked for again — and nothing else would ever
collect those, so the sweep still has to exist. The split is about what each side may cost:
`get` reclaims exactly one entry under a lock it already holds, while the sweep walks the
whole map and allocates, which is why it stays on a timer.

### One thing that looked like a trap and was not

Removing on `get` means the following `put` for that key no longer finds an existing entry,
so it takes the capacity branch instead of replacing in place. That is still fine: the
removal dropped the count by one, so the insert lands at exactly `max_entries` and the
`count() > max_entries` test does not fire. The only behavioural difference is a narrow
window where another insert takes the freed slot first — which is fairer than a dead entry
reserving it.

### Tests

`zig build test` → **163/163** (162 → 163). The test that pinned the old behaviour was
inverted rather than deleted, since its `map.count()` assertion is exactly what distinguishes
"reclaimed" from "skipped" — the miss alone looks identical either way. A second case builds
a one-entry cache, lets its only entry expire, and checks that a *different* key can then be
cached, which is the capacity argument above stated as a property.

Both are mutation-checked, and the pair covers the two ways to get this wrong: reverting to a
plain `return null` fails both assertions, and removing the key without freeing its bytes
trips the testing allocator's leak check in both.

---

## Landed 2026-09-13 — P2.2 blocklist resilience

A failed blocklist fetch used to be fatal: `error.BlocklistFetchFailed` propagated out of
`main`, so **no blocklist meant no DNS at all**, and a bad minute at GitHub or a tripped
rate limit at oisd.nl took the whole network's resolver down. The lists were also fetched
exactly once, so a process that stayed up for months served the list it fetched on the day
it started.

Four mechanisms, in the order a failure meets them: **retry**, **an on-disk cache**, a
**configurable fail-open/fail-closed** decision, and **periodic refresh**.

`zig build test` → **162/162 pass** (143 → 162): 146 unit tests plus **16 integration cases**.

### The shape: generations, not mutation

Refresh is the reason the rest of this is structured the way it is. The blocklists were
write-once and read-many with a clean phase boundary — built before any coroutine spawned,
never touched again — which is why the README could argue they needed no mutex. Refresh ends
that, and mutating them in place was never an option: each set's keys are slices *into* that
list's `file_body`, so an update would be reallocating the bytes underneath live readers.

So a refresh builds a whole new [`Snapshot`](../src/blocklist/policy.zig) — both lists and
both bodies, owned and freed as one unit — and swaps a pointer.

**The lock is for the freeing, not the swapping.** An atomic pointer swap is the easy half;
knowing when the last reader that loaded the *old* pointer has finished with it is the hard
one, and without an answer the only options are leaking a generation per refresh (~4 MB, on a
process meant to run for months) or freeing after a grace period and calling a timing
argument a proof. An `Io.RwLock` answers it: readers hold it shared across `decide`, and
`install` takes it exclusively, which waits for every existing reader to drain. Past the
swap the old generation is reachable from nothing and no reader still holds it, so the free
after the unlock races with nothing. Readers pay one uncontended compare-exchange.

The allowlist stays outside the snapshot and is checked *before* the lock is taken — it is a
comptime `StaticStringMap` with no state and nothing to swap, so the allow path stays
lock-free.

### Retry, and what is worth retrying

[acquire.zig](../src/blocklist/acquire.zig) is new, and both lists route through it. Three
attempts on the schedule now shared with the supervisor
([utils/backoff.zig](../src/utils/backoff.zig), where `backoffSeconds` moved and grew a
`cap_s` parameter): immediate, +1s, +2s.

Only the transient failures are retried at all. Connection errors, 5xx and **429** retry;
404 and 403 do not, because a list that moved or now needs auth is a configuration problem a
retry cannot fix and a cache can. 429 is on that list for a specific reason recorded in
[progress.md](progress.md): oisd.nl rate-limits per IP, and a handful of quick restarts used
to be enough to leave Vortex unable to start.

The URL is parsed once *before* the loop, so a typo fails immediately and by name instead of
being retried three times on its way to a fallback.

### The cache file, and why it records its source

Written on every success through `createFileAtomic` + `replace`, so a process killed
mid-write leaves the previous copy intact rather than a truncated list — which would load
clean and block a random prefix of what it should.

The first line is a provenance header:

```
# vortex-cache v1 source=https://raw.githubusercontent.com/… fetched=1789277090
```

It is a `#` comment because **both list grammars already skip those**, so the header costs
nothing on the read path and the cache file stays a valid blocklist — one an operator can
point `VORTEX_BLOCKLIST_SOURCE` straight at.

Recording the source is what makes a changed URL safe. Without it, an operator who switches
providers and then restarts while the new URL is down gets handed the *old provider's* list
by a cache keyed only on filename, while the config plainly says otherwise. A mismatch is
treated as a miss and logged.

There is deliberately **no maximum age**. The alternative to a month-old blocklist is no
blocklist; the age is logged so an operator can judge it.

### Fail-open, loudly

When nothing works — no fetch, no usable cache — `VORTEX_BLOCKLIST_ON_FAILURE` decides.
Neither answer is safe, which is why it is a setting rather than a default somebody picked:
`closed` means a transient outage takes DNS down, `open` means the resolver silently blocks
nothing.

`open` is the default, because a resolver that will not start is a worse outage than one that
is not yet filtering. It is not quiet about it: startup logs at `.err`, and the refresher
drops to a **5-minute** retry ceiling instead of the configured daily interval until a list
arrives.

**A missing local file stays fatal regardless of this setting.** An operator who named a path
asked for that path; a missing one is a configuration error, not a transient network
condition, and no amount of retrying or caching makes it right.

### The guard that matters most

A refresh that would **empty a list which currently has entries** is refused rather than
installed. That is what a 200 OK serving an error page, or a truncated download, looks like
by the time it reaches the parser: a body that parses perfectly into a list with no entries.
Installing it disarms every block while the process goes on looking healthy.

**The rule is per list, not on the total** — and it was written on the total first. The
integration case caught it: the two lists come from two different hosts, so one serving an
error page while the other is fine is the ordinary case, and a rule on the sum passes happily
while one of the two lists is wiped out. `Snapshot.wouldDisarm` is pure, so the rule is
checkable without a refresh, a socket or a clock.

An already-empty list may be replaced by another empty one — that is a fail-open startup
waiting for its first real list, and refusing it would mean never recovering.

### Configuration

| Variable | Default | Effect |
|---|---|---|
| `VORTEX_CACHE_DIR` | `.vortex-cache` | On-disk list copies. **Empty disables it** |
| `VORTEX_BLOCKLIST_ON_FAILURE` | `open` | `open` starts unfiltered and loud; `closed` refuses to start |
| `VORTEX_BLOCKLIST_REFRESH_SECS` | `86400` | 0 disables refresh |

`VORTEX_CACHE_DIR` needed a new helper. Every other string setting treats an explicitly
empty value as "unset" and falls back to the default — which is right for a host or a port,
where an empty value says nothing, and wrong here, where an empty *directory* says
"nowhere". Without `envStrAllowEmpty` the setting would have had no off switch at all.

### Tests

19 new: 15 unit and 4 integration.

The pure ones carry the rules that are easiest to get quietly wrong — the cache header
round-trip against **literal bytes**, `retryableStatus`'s truth table (429 retryable, its
numeric neighbours not, which pins the rule to that status rather than a range), and
`wouldDisarm`. `policy.zig` had no tests at all before this pass and now has the chain's
first: that an allowlist entry overrides a name which really is on both blocklists, asserted
against the snapshot underneath so the test proves what the override is overriding.

The four integration cases are fail-open, fail-closed, a refresh swapping the live list, and
the empty-list refusal. They need no HTTP server: acquisition is the same code for a `.path`
source as for a URL, and a path can be rewritten mid-test from three lines of setup, which
keeps every case network-free.

**Two of them were false passes first**, and both failures were in the test rather than the
code. The refresh cases polled with no pause between rounds, so all forty rounds elapsed in
under a second — well before the child's one-second timer had fired once. A case that never
waits for the behavior it is testing passes for the same reason it would if the feature did
not exist.

### The harness could hang, and that was worse than failing

Mutating fail-closed so the child starts anyway made the case **hang for the full build
timeout** instead of failing: `runUntilExit` called `Child.wait` on a child that now never
exits. This is the same lesson [the 09-12 harness](#landed-2026-09-12--p25-integration-harness)
recorded from the other direction — *a diagnostic path that deadlocks is worse than no
diagnostics, because the symptom reads as a slow test rather than a broken one* — and it
matters most during a mutation run, which is precisely when the code under test is supposed
to misbehave. A case that hangs under mutation cannot confirm anything about the rule it was
written for.

`waitBounded` races the wait against a timer with `Io.Select`. The timeout branch signals the
pid directly rather than calling `Child.kill`, which would reap the process itself and race
the `wait` already in flight on it — two reapers, one of which finds the child gone. The
wait task stays the only reaper; the signal just unblocks it.

---

## Landed 2026-09-12 — P2.5 integration harness

The coroutine layer has automated coverage for the first time. `handleQuery`, `dispatcherLoop`
and the ingress loop are exercised end to end by spawning the real binary, driving it with
crafted UDP, and asserting on what comes back — the eight manual `dig` runs from the P2.5
table, written down and made repeatable, plus four more.

`zig build test` → **143/143 pass** (131 → 143): the existing 131 unit tests plus **12
integration cases**. `zig fmt --check` clean, and CI needed no edit — `zig build test`
depends on the new step, so the harness runs on both the Debug and ReleaseSafe jobs.

### Three files, and why `tests/` imports nothing from `src/`

| File | Role |
|---|---|
| [tests/wire.zig](../tests/wire.zig) | A second, independent DNS encoder/decoder |
| [tests/harness.zig](../tests/harness.zig) | Spawns a Vortex, owns both ends of its fake upstream |
| [tests/integration.zig](../tests/integration.zig) | The 12 cases |

`wire.zig` deliberately shares no code with `src/dns`. A harness that built its
expectations with `Header.writeResponseFlags` would agree with a *byte-swapped*
`Header.writeResponseFlags`, and the golden-bytes discipline from C2 exists precisely
because that class of bug survives any test that recomputes its expectation from the
constants the code uses. Two independent encoders agreeing is evidence; one encoder
checked against itself is not.

It is also allowed to be dumb: one question, uncompressed names, A records. When a case
needs more, it grows — it does not reach into `src/dns`.

### One Vortex per case

Each case spawns its own child. That is affordable only because P2.1 landed: startup
against the `testdata/` fixtures is milliseconds rather than the ~25 s two HTTP fetches
used to cost. What it buys is that nothing leaks between cases — not a cache entry, not a
pending-table slot, not a port — so no case depends on the order the runner picks.

The cache is **off** unless the case is about the cache (`VORTEX_CACHE_MAX_ENTRIES=0`).
Otherwise "did this query reach the upstream?" quietly becomes a question about what ran
before it.

**Hermeticity.** The child's environment contains exactly one variable, `VORTEX_ENV_FILE`,
pointing at a scratch file the harness writes into a temp dir. It does not inherit the
developer's environment and never reads the repo's own `.env`, so a `VORTEX_*` export in a
shell cannot change what these tests exercise. Config goes through the file rather than the
environment so the dotenv path in `Settings.load` is covered too — the path an operator
actually uses, and one that had no end-to-end coverage before.

**Readiness is probed through the datapath**, not by matching the `listening=` log line. A
log line says a socket is bound; a reply says the blocklists finished loading and the
ingress loop is running, which is the condition every case actually depends on. The probe
asks for a name the fixtures *block*, so it is answered locally and the fake upstream never
sees it — a probe that had to be forwarded would leave pending-table entries for the case to
trip over. It also gets its own socket, so a late probe reply cannot be mistaken for the
reply a case is asserting on.

**One acknowledged race.** Vortex binds its own listen port and reports the resolved port
nowhere a test can read, so the harness picks one by binding port 0 and releasing it. The
fake upstream has no such problem — it stays bound, and `Socket.address` carries what the OS
chose. Closing the gap properly means having Vortex report its bound port; until then, a
lost race shows up as a clean "did not start", never as a wrong answer.

### The 12 cases

Everything in the P2.5 table except the supervisor backoff, which `backoffSeconds` already
covers as a pure function and which cannot be observed from outside the process:

| Case | Asserts |
|---|---|
| Normal forward | question echoed verbatim upstream, proxy ID ≠ client ID, client ID restored, payload untouched |
| Exact block | NXDOMAIN, NSCOUNT=1, 34-byte SOA at `0xC00C`, original casing echoed, nothing forwarded |
| Suffix block | a name three labels below the fixture entry is blocked |
| Neither list | forwarded rather than blocked |
| `opcode=IQUERY` | 12-byte NOTIMP, opcode echoed, all four counts zero |
| QDCOUNT=2 | 12-byte FORMERR |
| QR=1 | **no reply at all**, and nothing forwarded |
| 5000-byte query | 12-byte FORMERR, smaller than the query, not forwarded |
| 5000-byte upstream reply | TC=1 on the relayed prefix |
| Silent upstream | SERVFAIL, and not before the 5 s deadline |
| Right ID, wrong question | forgery not relayed **and** the client still gets SERVFAIL |
| Repeated query | served from cache, no second upstream trip, this client's ID, TTL aged |

Two of those are the reason the harness exists. The TC case and the wrong-question case each
found a real bug during the manual runs that the entire unit suite passed straight through.

The QR=1 case is worth calling out as a shape: a unit test can assert `validateQuery` returns
`.is_response`, but only a live socket can prove **nothing was put on the wire** — which is
the property that matters, because answering a response is what makes a resolver a reflector.

### Mutation-checked, all 12

Following the rule the cache work established after mutation testing found four assertions
that could not fail: every case was confirmed to fail when the behavior it covers is broken.

| Mutation | Caught by |
|---|---|
| Drop the QR=1 check (C3) | QR=1 |
| Do not restore the client ID | Normal forward |
| Do not set TC on an overflowed reply | 5000-byte upstream reply |
| Write NSCOUNT=0 on a blocked reply (C2) | Exact block |
| `peek` → `complete` before verifying | Right ID, wrong question |
| Make the question-hash check never fire | Right ID, wrong question |
| Disable the response cache | Repeated query |
| Accept a truncated ingress datagram | 5000-byte query |
| Stop lowercasing the parsed qname (C1) | Exact block |
| Never sweep expired queries | Silent upstream |
| Skip the suffix blocklist | Suffix block |
| Block everything | Neither list |

`-Dtest-filter` was added to [build.zig](../build.zig) for exactly this loop — one case runs
in ~0.4 s against the suite's 13 s. Zig's filter is a compile-time property of the test
artifact, not a runtime flag, which is why it is a build option rather than an argument
after `--`.

**One mutation was thrown away rather than counted.** Deleting the question-hash check
outright failed to *compile* (`unused local constant`) — a green-looking "caught" that
proves nothing about the assertion. It was rewritten as a check that compiles and never
fires, and only then did the case catch it. A mutation that does not build is not a
mutation.

### The bug the mutation run found was in the harness

The first attempt did not report failures — it **hung**, five-minute timeouts on every
deliberately-broken build. The cause was `reportChildLog` draining the child's stderr while
the child was still alive: reading a pipe whose write end is open blocks until EOF, and a
server that never exits never produces one.

The obvious fix fails the other way. `Child.kill` closes **and nulls** `child.stderr` as part
of its cleanup, so draining after the kill finds nothing to read. Neither order works alone;
`stopChild` now does all three steps — detach the file from the child, kill, then read the
detached handle to the EOF the child's death produced.

Worth recording because of the failure mode, not the fix: **a diagnostic path that deadlocks
is worse than no diagnostics at all**, since the symptom reads as a slow test rather than a
broken one. It also says something about the harness's own risk profile — this layer has no
harness of its own, and the only thing that exercised its failure path was deliberately
breaking the code under test.

### What this does not cover

* **Concurrency.** Every case is one query at a time. Nothing here exercises many in-flight
  handlers, which is exactly what P1.5 is about — the harness is the natural place to assert
  a concurrency cap once there is one to assert on.
* **The supervisor.** A loop that returns immediately cannot be provoked from outside the
  process.
* **Blocklist refresh, graceful shutdown, EDNS0, TCP** — none of which exist yet.

---

## Landed 2026-09-11 — P2.1 local-file blocklist source

Either blocklist can now be a filesystem path instead of a URL. Small feature, and it was
chosen next for one reason: **it is the hard prerequisite for P2.5**, the integration
harness. Startup blocked on two HTTP fetches that cost ~25 s in every manual run, and a
harness that spawns the binary per case cannot pay that per case. Startup against the
checked-in fixtures is now instant and touches no network at all.

`zig build test` → **131/131 pass** (122 → 131), `zig build` green, `zig fmt --check` clean.

### The config surface: one variable per list, sniffed

`VORTEX_BLOCKLIST_URL` / `VORTEX_SUFFIX_BLOCKLIST_URL` became
`VORTEX_BLOCKLIST_SOURCE` / `VORTEX_SUFFIX_BLOCKLIST_SOURCE`, resolved through a new
`Source` union in [settings.zig](../src/settings.zig):

| Value | Resolves to |
|---|---|
| `https://…`, `http://…` (case-insensitive) | `.url` — fetched, exactly as before |
| `file:///etc/vortex/hosts` | `.path` = `/etc/vortex/hosts` — scheme stripped |
| `./testdata/hosts`, `/etc/hosts` | `.path` — read as written |

The rejected alternative was a second variable per list (`…_PATH` beside `…_URL`), which
buys explicitness at the cost of four variables and a "both set" precedence rule to define
and document. One variable per list has no such case to get wrong.

**`Source.parse` is deliberately total — there is no invalid-source error.** A typo'd
`htps://example.com/hosts` becomes a path and then fails at open time with that exact
string in the message. A dedicated parse error would name the offending value no more
loudly, and would have to somehow distinguish a mistyped scheme from a legitimate bare
path, which is not decidable.

**The rename is enforced, not absorbed.** A `Settings.renamed` table drives a
`checkRenamed` that fails startup with `error.RenamedSetting` naming the replacement. The
alternative — accepting the old name as an alias — was rejected because the failure it
prevents is precisely this project's least favourite kind: a stale `.env` would otherwise
resolve the *default* StevenBlack URL while the file on disk plainly stated something else.
That is the same class of silent failure as listening on 5354 after a typo'd port, and
worse, because the value being ignored is a blocklist. The mutation check made it concrete
— with the guard disabled, the test's failure output shows `blocklist_source` holding the
default URL while `VORTEX_BLOCKLIST_URL` sat in the map.

`checkRenamed` runs from `fromEnviron`, not `load`, so it lives inside the pure `Io`-free
surface the existing tests already cover.

### The seam, and the two files that had no tests at all

`constructBlockList(gpa, http_client, url)` split into:

- **`build(gpa, body)`** — the line loop, pure over a byte slice. No `Io`, no HTTP, no
  filesystem.
- **`load(gpa, io, http_client, source)`** — acquires bytes into `file_body`, then calls
  `build(gpa, self.file_body.written())`.

This is the same move as C2, C3, P2.1's dotenv parser, P1.1, P3.1 and P3.2 — **separate
deciding from doing, and the test needs no `Io`** — and it closes a gap listed separately
on the board: [domain_blocklist.zig](../src/blocklist/domain_blocklist.zig) and
[suffix_blocklist.zig](../src/blocklist/suffix_blocklist.zig) were two of the three logic
files carrying **no `test` blocks at all**. They now have nine between them, over literals.

`build` borrows rather than copies — the set's keys are slices *into* `body`, which is why
the raw body is retained for the process lifetime (P4.5 covers that ownership model). That
contract is what lets a test hand it a string literal: static storage outlives everything.

Four of the new assertions were mutation-checked, per the 2026-09-05 lesson that a fixture
must be built to *discriminate* rather than to look realistic:

| Mutation | Caught by |
|---|---|
| `localhost` skip removed from `parseDomain` | grammar test — `expected .pass, found .block` |
| `file://` prefix not stripped | `Source.parse` test — `slice len 17 vs 24` |
| `checkRenamed` loop emptied | rename test — resolved the default URL instead |
| comment skip removed from `parseSuffixDomain` | key count — `expected 3, found 4` |

The `localhost` case needed care to fail for the *right* reason: the fixture puts
`127.0.0.1 kept.example.com` directly beneath `127.0.0.1 localhost`, so the test proves the
name is what's rejected and not the address in front of it.

The suffix list's documented footgun is now a **checked property** rather than three
paragraphs of prose in `.env`, the README and `Settings`: a test asserts that
`*.example.com` is retained verbatim as a key and blocks nothing, because `decide`'s
parent-label walk never produces a label beginning with `*`. If a future change starts
stripping the prefix, that test fails — correctly, since the three warnings would then all
need to come out with it.

### Two things worth not re-discovering

- **`Writer.Allocating.initOwnedSlice` is not the zero-copy shortcut it looks like.** It
  installs the slice as `buffer` but leaves `writer.end` at 0, so `written()` comes back
  **empty** — a blocklist that loads clean and blocks nothing, silently. The file read uses
  `readFileAlloc` + `writeAll` instead, costing one transient duplicate of the body
  (~3.5 MB for a full StevenBlack list) in exchange for code that cannot fail that way.
- **A multiline string literal cannot contain a tab.** `error: string literal contains
  invalid byte: '\t'`. The tab-separated hosts case lives in an escaped literal alongside
  the CRLF case for that reason, not by preference.

### Fixtures

[testdata/blocklist.hosts](../testdata/blocklist.hosts) and
[testdata/suffix.txt](../testdata/suffix.txt), every name under an RFC 2606 / RFC 6761
reserved domain so none can ever collide with a real lookup. The unit tests parse literals,
not these — the fixtures exist to be *run against*, by hand today and by P2.5's harness
next.

### Verified end to end

Against the fixtures, with `dig`: an exact-list name → NXDOMAIN with the SOA in AUTHORITY;
a *subdomain* of a suffix-list zone → NXDOMAIN with the SOA, exercising the parent-label
walk; an unblocked name → NOERROR, forwarded upstream. `file://` with an absolute path
resolves the same list. All three failure paths abort startup naming the offending value:
a missing file, and each stale `_URL` variable. One run on the untouched defaults confirms
the URL path is unchanged.

---

## Landed 2026-09-08 — housekeeping sweep

The whole Housekeeping backlog, closed in one pass. Individually these are chores; together
they retire a **failure mode that had bitten twice, seven weeks apart** — and the second
time it shipped through four merged PRs and CI without a murmur.

`zig build test` → **122/122 pass** (101 → 122), `zig build` green, both under Debug and
ReleaseSafe. One test artifact now, down from two.

### The guard, and what it caught

`std.testing.refAllDecls` in every module's test block, forcing the compiler to analyse
declarations that nothing calls. **It caught `parseRdata` on its first run** — which is the
whole argument for it, and worth recording precisely because a guard that finds nothing on
the day it lands is indistinguishable from ceremony.

Two corrections to how the fix was specified on 2026-09-05, both found by applying it:

- **It is not "one line per file."** Zig 0.16.0's `std.testing` ships only the *shallow*
  `refAllDecls`; `refAllDeclsRecursive` is a later-Zig API and does not exist here. Shallow
  means `_ = &@field(T, decl.name)` over `T`'s own declarations — referencing a container
  type without analysing anything inside it. Most of this codebase's logic lives in struct
  *methods* (`ResourceRecordIter.next`, `Header.validateQuery`, `Cache.get`), so every
  container has to be named explicitly. [cache.zig](../src/dns/cache.zig) was already doing
  this on 09-05; the reason was not recorded, and the board item was written as if the one
  line sufficed.
- **`std.meta.declarations` yields only `pub` declarations.** A file-private type is never
  reached through `@This()` and must be named directly — `EscapingWriter` in
  [obs/log.zig](../src/obs/log.zig) is the case that matters, since it is the type whose
  escaping no call site can bypass.

### The largest win was `main.zig`, and it retires a documented caveat

Referencing `main` forces analysis of everything reachable from it: `handleQuery`,
`dispatcherLoop`, `sweeperLoop`, `supervise`, and all the wiring. **None of that sits in a
`test` block**, which is why "`zig build test` does not type-check `main`" had been true
since 2026-08-09 and was written into the board as a permanent caveat.

Verified rather than assumed: reintroducing the exact original regression — `backoffSeconds`
returning `u64` where `Io.Duration.fromSeconds` takes `i64` — now fails `zig build test` at
`main.zig:489`, *inside `supervise`*, which no test calls.

**The claim this does and does not support.** The coroutine layer is now **compiled** by
`zig build test`. It is not **tested**. That is a strictly weaker property than the rest of
this file describes, and P2.5's integration harness is still what closes the gap — the two
most recent real bugs in this project were both found by driving sockets, and no amount of
semantic analysis would have caught either.

### `parseRdata`: one compile error hiding two silent bugs

The compile error was the cheap part — `switch` prongs peer-resolved as anonymous struct
literals with no `return` and no `Rdata` coercion target, fixed by `return switch (t) {…}`.
The two defects *behind* it were the ones worth having:

- **`.MX` sliced `rdata[0..2]` as the exchange**, which is the preference field. The name
  starts at `rdata[2..]`. Both are well-formed slices, so this fails silently forever.
- **`.A`/`.AAAA` indexed a fixed width with no length check.** `parseRecord` bounds RDLENGTH
  against the message but *not* against the type's required width, so a well-framed record
  carrying 3 bytes of A RDATA was an out-of-bounds read, reachable from any upstream.

Seven tests, and all three defects mutation-checked per the 09-05 lesson — the fixture has
to fail when the rule is broken. The MX fixture uses a preference of `0x000A` specifically
so it cannot be confused with the name that follows; a realistic preference of `0` with a
name starting `0x00` would have passed either way, which is exactly how the four vacuous
cache assertions happened. Removing the A width check reproduces as a genuine
`index out of bounds: index 4, len 3` panic, not a silent pass.

It still has **no datapath caller** — it is capability for EDNS0 and P4.1, shipping ahead of
its consumer in the same shape as P3.1. What is different is that the guard now keeps it
compiling, which is the only reason that is an acceptable state to leave it in.

### `root.zig` and the second test artifact

Deleted, along with the `addModule("vortex")` that rooted it and the template comment walls
around it in [build.zig](../build.zig). Nothing imported the module, and its only test
asserted `add(3, 7) == 10` — but it was the *first* module a reader met, so it read as the
project's public surface while being template residue. It also cost a whole second test
binary: `zig build test` ran two artifacts, one of which existed to run that one stub.

`Question.question_str_slice` turned out to be already gone from the source; only the board
entry still referenced it.

---

## Landed 2026-09-05 — P3.3 TTL-aware response caching

The last of the **compression → parsing → caching** chain, and the first item in it
that changes what a client receives. [cache.zig](../src/dns/cache.zig) holds the key, the
entry, the map, and the TTL policy; `handleQuery` checks it and `dispatcherLoop` fills it.

`zig build test` → **101/101 pass** (69 → 101, all 32 new ones on the cache), `zig build`
green, both under Debug and ReleaseSafe.

### The key: `(qname, qtype, qclass)`, and why a struct

A named struct rather than a tuple, because `qtype` and `qclass` are both `u16` and
adjacent — a tuple's `key[1]`/`key[2]` lets a transposition compile, hash cleanly, and
simply never hit. The same shape of defect as a byte-reversed SERIAL.

`qname` is an inline `name_reader.Name` (253 bytes) rather than an owned slice. The slice
is ~10× smaller — 384 KB against 4.1 MB of key array at 10k entries, since `std.HashMap`
reserves capacity in powers of two and **empty slots cost a full key each** — but it buys
that with manual key ownership across five sites in a mutex-guarded, TTL-evicting map, and
[memory-review.md](memory-review.md) #5 is an open instance of exactly that bug class. The
inline form also keeps probe and stored keys the same type with the same lifetime rules.
Revisit above ~50k entries.

**`AutoHashMap` cannot be used, and the failure is silent.** `Name` is
`buf: [253]u8 = undefined` plus `len`, so structural hashing walks the uninitialized tail
and structural equality compares it. Two identical questions parsed from two different
datagrams become different keys — a cache with a 0% hit rate that passes any test which
stores and reads back one `CacheKey` value. Hence a hand-written `Context` over
`qname.slice()`.

The context carries a per-process seed, for a **different reason** than `hashQuestion`'s.
There a collision forges a reply, so the seed blocks offline precomputation; here keys are
compared in full on `eql`, so a collision costs only a probe and the seed is against hash
flooding. Same mechanism, different threat.

### The entry, and the TTL rules

`bytes` (the datagram as received), `inserted_at`, `expires_at` — both `.boot` nanoseconds,
the same clock and unit as `PendingQuery.expires_at`, for the same B1 reasons.

`inserted_at` is not redundant. **Serving a reply with its TTLs untouched is the classic
forwarder bug**: a 300-second record handed back 250 seconds later gets cached downstream
for a further 300, and every hit re-extends it (RFC 2181 §5.2). Age is what
`ageTtlsInPlace` subtracts.

Four rules, each pinned by a test:

- **Positive** — minimum TTL across answer and authority. Additional records are hints and
  must not shorten the entry.
- **Negative** — RFC 2308's `min(SOA.TTL, SOA.MINIMUM)`, read from the last four bytes of
  RDATA so MNAME/RNAME lengths do not matter.
- **OPT is never a TTL** — TYPE 41 reuses the field for extended-RCODE/version/DO.
  Excluded from the minimum and skipped by the aging pass.
- **RFC 2181 §8** — a TTL with the top bit set is zero, not ~68 years.

### Where the lookup goes

**After `Policy.decide`, never before.** A name can be cached and then appear in a
refreshed blocklist (P2.2); a cache-first order would keep serving the old answer and
silently defeat the block for up to a TTL. The blocklist wins, always.

The insert sits in `dispatcherLoop` after the record walk and before the transaction-ID
rewrite, so the entry holds upstream's bytes rather than one client's view of them.

### P3.2's two skipped guards landed here

`dispatcherLoop` now skips the walk when TC=1 or QDCOUNT ≠ 1. They were cosmetic while the
walk only logged — a wrong offset cost one bad log line. They are load-bearing now that the
walk's output decides what gets *stored*.

### What actually shipped — two bugs caught during the build

1. **An overlapping `@memcpy`.** The serve path was first written as
   `prepareServed(src, …, dst)` and called as `prepareServed(hit_buf, …, &hit_buf)` —
   `Cache.get` had already copied, so the second copy was both wasted and, with one buffer
   passed twice, undefined behaviour that would very likely have passed a test. Replaced by
   `finalizeServed`, taking **one** mutable slice, which makes the aliasing question
   impossible to ask.
2. **A race between `get` and a separate `ageOf`.** The age was originally a second lookup;
   the sweeper can evict between the two, leaving the caller serving bytes it can no longer
   date. `get` now returns `Hit { len, age_secs }` from one lock acquisition.

### On the tests — four vacuous assertions, found by mutation

Every rule above is pinned, and every pin was checked by mutating the code to break it. Four
assertions initially **could not fail**, which is worth recording because the cause was the
same each time:

| Claimed | Why it was vacuous |
|---|---|
| two parses of a name produce one key | both `keyFromWire` calls reused the same stack slot, so the `undefined` tails were identical |
| minimum TTL "ignoring OPT" | OPT sits in *additional*, already excluded wholesale — the type guard was untested |
| aging skips the OPT | the fixture's OPT TTL was 0, and `0 -| 60` is still 0 |
| additional records excluded | the only additional record in any fixture was that same OPT |

Each needed a fixture built to *discriminate* rather than to be realistic: an explicitly
poisoned `Name` tail, an OPT misplaced in the authority section, an OPT carrying the DO bit,
and a non-OPT glue record with a short TTL. **A realistic fixture is not automatically a
discriminating one** — the OPT TTL was 0 precisely because that is what a plain EDNS0 reply
carries, and that realism is what hid the bug. This is the third testing lesson worth
keeping, alongside "assert against literal bytes" and "test the interaction."

The two leak rules in `Cache` — free the displaced entry, free the refused one — are
enforced by `testing.allocator` and by nothing in the type system.

### Verified by hand, because the datapath has no harness

`handleQuery` and `dispatcherLoop` still have no automated coverage (P2.5), so this was
proven with `dig` against 1.1.1.1: cold miss 11 ms → warm hit 0 ms; TTL counting down
275 → 269 → 263 at 6-second intervals; a 1-second entry correctly missing and re-fetching;
blocked names still NXDOMAIN with the synthetic SOA; upstream NXDOMAIN cached (11 ms → 0 ms);
A and AAAA as separate entries; `dig` accepting every ID; `VORTEX_CACHE_MAX_ENTRIES=0`
disabling and `=lots` failing loud. No warnings across ~90 s and 40 sweeper ticks.

### Explicitly out of scope

- **Request coalescing.** N clients asking for the same uncached name during one upstream
  round trip all miss and all forward. Correct, just wasteful; the fix is a separate
  in-flight set, and it is named in a comment so it is not later read as a cache bug.
- **Eviction policy.** At `max_entries` the cache refuses *new* keys rather than choosing a
  victim — there is no recency data to justify a choice, and refusing cannot serve a stale
  answer. Existing keys stay refreshable.
- **The question-section casing echo.** A hit returns the first requester's qname casing.
  Harmless against normal clients, wrong for one doing 0x20 verification.

---

## Landed 2026-08-30 — P3.2 upstream response record parsing

Planned 2026-08-16 (the plan lived in `next_steps.md` and is folded into this entry), built
2026-08-30, tests 2026-08-31, comments 2026-09-01.
[resource_record.zig](../src/dns/resource_record.zig) walks a reply's Answer/Authority/
Additional sections, and `dispatcherLoop` is the name reader's **first datapath caller** —
the thing P3.1 shipped without on purpose.

`zig build test` → **69/69 pass** (59 → 69, all ten new ones on the record walk).

### Scope: a read-only observer, and nothing else

**The datapath relays upstream's bytes verbatim, whatever the walk finds.** A parse error
logs at debug and abandons the walk; there is no path from a record-parsing verdict to a
dropped or rewritten reply. This is the first time a hostile-input parser sits on the live
response path, and a resolver that stops resolving because it disagreed with an RR it was
only logging is a worse outcome than any log line is worth.

The walk sits in `dispatcherLoop` between `pending_table.complete` and the transaction-ID
rewrite. Everything above that line is anti-spoofing and stays first; everything below it is
the client's copy of the packet. Records start at `12 + question_len` — a field lookup
against bytes `hashQuestion` has already proven to be our own question echoed back, not a
re-parse that trusts the reply's framing.

### The decisions worth keeping

- **A pull-based iterator, not an eager parse.** The section counts are upstream-controlled
  `u16`s, so an eager parse needs either an allocation or an arbitrary cap on how many
  records it will hold. The iterator needs neither, and `rdata` is a subslice rather than a
  copy — the borrow is lifetime-obvious because the datagram outlives the walk by
  construction, the same argument that keeps `Name` in inline storage.
- **The walk resumes past RDATA, never at a contained name's `next_offset`.** A CNAME's
  target is a name inside RDATA; reading it leaves `next_offset` wherever that name ended,
  which for a compressed target is *behind* the record. Advancing by `rdata_start + rdlength`
  is the only correct move, and it is pinned by its own test.
- **An empty section is skipped, not terminal.** ANCOUNT=0 with NSCOUNT=1 is NXDOMAIN-with-a-
  SOA — the common case, and the shape Vortex itself emits. Stopping at the first zero count
  would see nothing in its own blocked responses.
- **`CountMismatch` fires in both directions:** records still owed with no bytes left, and
  bytes left over after the last declared record. Framing that does not add up is a finding,
  not something to walk past.
- **`readName`, not the no-pointer variant.** This is the reply path, where an owner name
  compressed back to the qname at offset 12 is what every upstream sends.
- **`Type` is an open enum** (`_`), so an unknown code stays representable instead of
  becoming illegal behavior on `@enumFromInt`.

### Tests

Ten, including a `std.testing.fuzz` target over arbitrary bytes — the second in the project,
and for the same reason as the first: the whole threat model of this function is hostile
input, and under ReleaseSafe an out-of-bounds read becomes a clean crash the fuzzer catches.
The fixture is a realistic reply (CNAME chain, EDNS0 OPT in Additional, every owner name
compressed *and* the CNAME's RDATA target compressed) rather than a hand-built one, because
the compressed-target case is what a hand-built fixture gets wrong and a real resolver never
does. One test walks Vortex's own blocked response and asserts it yields exactly the
synthetic SOA, which ties the reader to the writer.

### What actually shipped — four divergences from the plan

1. **Both planned guards are missing.** The plan specified skipping the walk when
   `reply_msg.flags.trunc` (those records are known-incomplete, so errors from them mean
   nothing) and unless the reply's QDCOUNT is 1 (`12 + question_len` is where records start
   *given one question*; walking from the wrong offset is exactly the silent
   desynchronization the design is built to avoid). Neither is implemented —
   [main.zig:235](../src/main.zig#L235) runs the walk unconditionally, and the `trunc` check
   is twenty lines *below* it. Low blast radius today, because a bad offset yields a parse
   error and a parse error changes nothing. It is still the guard the plan argued for.
2. **`parseRdata` does not compile, and nothing noticed.** It has **zero callers** — not in
   the datapath, not in its own file, not in a test — so Zig never analyses it and both
   `zig build` and `zig build test` stay green. Forcing analysis fails immediately:
   `incompatible types` on the `switch`, because the prongs are peer-resolved as anonymous
   struct literals with no `return` and no `Rdata` coercion target. Two further defects sit
   behind that one: `.MX` sets `.exchange = rdata[0..2]`, which is the *preference* bytes and
   not the exchange name, and `.A`/`.AAAA` index `rdata[0..4]` / `rdata[0..16]` with no
   length check, so a short-but-well-framed RDATA is an out-of-bounds read. `Rdata` and
   `Type` are used; `parseRdata` is dead.

   **This is the 2026-08-09 lazy-analysis lesson recurring**, one step worse. That entry
   recorded that `zig build test` does not type-check `main`; this records that it does not
   type-check *any* uncalled `pub fn`, in any file, including one the aggregator imports.
   `_ = @import("dns/resource_record.zig")` collects the file's `test` blocks — it does not
   reference its declarations. **A green suite is not evidence that a file compiles; only a
   caller is.** The cheapest permanent fix is a `std.testing.refAllDecls(@This())` in the
   aggregator, which turns every unreferenced `pub` decl into a compile error at test time.
3. **`resource_data.zig` was never created.** The plan named two files; `Rdata` and
   `parseRdata` live in `resource_record.zig` instead. Fine at 481 lines — worth revisiting
   only if rdata decoding grows once it has a caller.
4. **Naming drifted from the sketch.** `Record`/`RecordIter` shipped as
   `ResourceRecord`/`ResourceRecordIter`, `rtype` as `type`, and `rdlength` was added as a
   field rather than being implied by `rdata.len`. `parseRecord` returns a `Read`
   (`{ record, next_offset }`) — deliberately the same shape, and for the same reason, as
   `name_reader.Read`.

### What this does not do

No TTL extraction, no caching, no structured per-record event. The record log line is
`std.log.info("name: {s}", …)` at [main.zig:242](../src/main.zig#L242) — a placeholder that
prints one field at `info` for every record of every query, which is both the wrong level and
the wrong shape for the per-query event P2.3 phase 3 owes. The **capability** is what landed;
P3.3 is what spends it.

---

## Landed 2026-08-13 — P3.1 compression pointer following

Planned 2026-08-11, built 2026-08-13. The plan is kept below as written, with a
[what actually shipped](#what-actually-shipped) note at the end recording the three places
reality diverged from it. Everything else landed as specified. The rationale is retained
in full because **P3.2 and P3.3 both build directly on its decisions.**

### Why this matters

*(Written before the build.)* Today Vortex only ever *writes* a pointer —
`Authority.NAME = 0xC00C` ([authority.zig:5](../src/dns/authority.zig#L5)) — and *rejects*
them on read, since `parseQuestion`'s `label_len > 63` check catches `0xC0` on the way past.
Nothing in the process can follow one.

**This is a reading capability, not a writing one, and it pays for nothing we do today.**
Blocked responses carry no answer section at all — that is the point of NXDOMAIN over a
`0.0.0.0` sinkhole — and on the forward path `dispatcherLoop` relays upstream's bytes
verbatim, rewriting only the transaction ID and TC on overflow. Upstream already did the
compressing. Land P3.1 on its own and **every existing behavior is byte-for-byte
identical**; the value is entirely in what it unblocks:

- **Caching (P3.3), the real prize.** Correct caching needs the TTL, and the TTL lives
  inside each RR behind a name: `NAME (variable) │ TYPE 2 │ CLASS 2 │ TTL 4 │ RDLENGTH 2 │
  RDATA`. The name is both the *first* field and the *variable-length* one, so every read of
  a TTL — and every step to the next record — begins by getting past a name. The dodge is
  caching the whole datagram under a fixed TTL, which breaks DNS-based failover and
  round-robin load balancing in ways that are miserable to diagnose from the client side.
- **CNAME cloaking — a real blocking gap, not just plumbing.** Trackers defeat QNAME-only
  blocklists by pointing `metrics.example.com` at `tracker.adnetwork.net` via CNAME.
  `Policy` decides on the question name alone, so Vortex forwards the query and hands the
  client the tracker's address. Closing that means reading the CNAME target out of the
  answer's RDATA, and that target is itself a name — usually a compressed one.
- **Per-query logs that name the answer.** Resolved IPs and the CNAME chain are the half of
  P2.3 that makes the query log usable for debugging rather than just for auditing.
- **Not poisoning our own cache.** The moment responses are cached, answer RRs have to be
  checked as in-bailiwick instead of stored because upstream volunteered them. That check
  compares names, which means resolving them.

**One distinction the rest of this section leans on.** *Recognizing* a pointer is enough to
**skip** a name — see `0xC0`, add 2, move on — and that alone walks the record stream to
TYPE/TTL/RDLENGTH. *Following* one is what yields the name's **value**, needed for CNAME
targets, bailiwick checks, and logging. So P3.2 could technically reach TTLs on recognition
alone; following is what makes the records mean anything. Both are the same sixty lines of
reader, so splitting them would be false economy — but "prerequisite for parsing the answer
section" is a slight overstatement of the dependency, and worth knowing which half you are
relying on when P3.2 gets written.

**New file: `src/dns/name_reader.zig`.** Not `domain_name.zig` — that is a growable byte
buffer, a different job — and not `resource_record.zig`, which does not exist and is P3.2's
file. Reading a name out of a message is its own concern, and it is the piece both P3.2 and
P3.3 sit on.

### API

```zig
pub const Name = struct {
    buf: [255]u8 = undefined,
    len: u8 = 0,
    pub fn slice(self: *const Name) []const u8;
};

pub const Read = struct { name: Name, next_offset: usize };

/// Reads a name at `offset`, following compression pointers.
pub fn readName(msg: []const u8, offset: usize) NameError!Read;

/// Query-path variant: a pointer is a protocol violation, not a hop.
pub fn readNameNoPointers(msg: []const u8, offset: usize) NameError!Read;
```

Two decisions worth pinning here, because they are the expensive-to-reverse ones:

**No allocator.** A name is at most 255 octets (RFC 1035 §2.3.4), so a fixed inline buffer
is exactly sized, cannot leak, and keeps the allocator off the response path — which starts
to matter at P3.2 (once per RR) and P3.3 (once per cache lookup). `Question` currently owns
an `ArrayList` through `DomainName`; the refactor below drops it.

**`next_offset` is not "where the name ended."** This is the whole subtlety of the format:
when a pointer is followed, parsing resumes **2 bytes past the pointer**, not past the
target name. Returning both in one struct is what makes it impossible for a caller to get
that wrong — the reason the signature is not just `[]const u8`.

### Loop protection: strictly-backwards, not a depth counter

Every pointer must target an offset **strictly less than the offset of the pointer itself**.
That one invariant makes termination provable with O(1) state — no visited set to allocate,
no arbitrary depth constant to justify — and costs nothing in compatibility, because RFC
1035 compression *is* a backreference to a name already emitted. It kills self-reference
(`0xC00C` sitting at offset 12), forward pointers, and A→B→A ping-pong under a single rule.

On top of it, `max_jumps = 64`. A pointer-to-pointer chain emits no bytes, so it is not
bounded by the 255-octet cap the way a chain of partial names is; the ordering rule alone
bounds it only by message length. Unreachable in any real message — it exists so the loop
bound does not rest solely on the ordering argument.

### Validation, in reading order

| Condition | Error |
|---|---|
| `offset >= msg.len` at any step | `Truncated` |
| Length byte `& 0xC0` is `0x40` or `0x80` | `ReservedLabelType` |
| Label body runs past `msg.len` | `Truncated` |
| Pointer's second byte missing | `Truncated` |
| Pointer target `>=` the pointer's own offset | `BadPointer` (covers self, forward, cycle) |
| Jumps exceed 64 | `BadPointer` |
| Decoded wire length exceeds 255 | `NameTooLong` |
| Any pointer at all, in the no-pointer variant | `UnexpectedCompressionInQuery` |

Lowercase while decoding, for the reason already given at
[question.zig](../src/dns/question.zig) — filter lookups and the future cache key both want
the canonical form.

### Refactor `question.zig` onto it

`parseQuestion` becomes `readNameNoPointers(msg, 12)` followed by QTYPE/QCLASS at
`next_offset`, deleting the hand-rolled label loop and the `DomainName` field. Two things
fall out of that: the hard-coded start offset of 12 becomes a parameter (P3.2 needs to parse
questions inside *responses*), and the `idx - 12 > 255` length check moves inside the reader,
where it is measured against the right origin rather than against a constant that happens to
be the header size.

The existing case-normalization test should pass **unchanged** — that is the signal the
refactor preserved behavior. `error.UnsupportedLabel` and `error.TruncatedQuestion` are
named in `main.zig`'s drop path, so either keep the names or update both sites in the same
commit.

### Tests

The format is bytes, so these are golden byte vectors. Not one table-driven test — each of
these fails differently, and the point is to know which one broke:

- Uncompressed name → text plus `next_offset` past the root byte
- Pure pointer (`0xC00C` as the whole name) → the target's name, `next_offset` = pointer + 2
- **Partial compression** — `3 'w' 'w' 'w' 0xC0 0x0C` → `www.example.com`. The case that
  actually shows up in real upstream replies
- Two-hop chain → resolves
- Self-pointer at its own offset → `BadPointer`
- Forward pointer → `BadPointer`
- A→B, B→A → `BadPointer`
- Target past `msg.len` → `BadPointer`
- Bare `0xC0` as the final byte → `Truncated`
- `0x40` / `0x80` length byte → `ReservedLabelType`
- Root-only name (`0x00`) → empty, `next_offset` = offset + 1
- Chained partial compression expanding past 255 → `NameTooLong`
- **Round trip against our own writer** — run `readName` over a message built by
  `blocked_response.build` and assert the SOA's owner name comes back as the qname. Checks
  the reader against the one pointer Vortex already emits

Then a fuzz target (`std.testing.fuzz`) over arbitrary bytes, asserting only that it
terminates and returns. That is the highest-value test in the list: the entire threat model
of this function is hostile input, and under ReleaseSafe any out-of-bounds read becomes a
clean crash the fuzzer catches. It also lands in the one place this project's testing lesson
applies cleanly — a pure function over a byte slice, no `Io` anywhere near it.

### Explicitly out of scope

- **Writing** compression. We synthesize exactly one pointer, by hand, and it is correct. A
  general compressor only earns its keep if local records (P4.1) start emitting multi-RR
  answers.
- **Wiring into `dispatcherLoop`.** P3.1 ships as a tested pure module with no caller. The
  datapath change belongs to P3.2, and mixing the two makes both harder to review.

### What actually shipped

`zig build test` → **59/59 pass**, `zig build` green. Three divergences from the plan above,
each because building it made something visible that planning it did not:

1. **The strictly-backwards rule does not bound the loop on its own.** The plan claimed it
   "makes termination provable with O(1) state" and cast `max_jumps = 64` as belt-and-braces
   for pointer-to-pointer chains. It is not: `63 'a'… 0xC0 0x00`, read starting at the
   pointer, goes strictly backwards on every hop and cycles forever, emitting a label each
   time. Termination rests on **two** bounds — the length cap stops chains that emit bytes,
   `max_jumps` stops chains that do not — and `max_jumps` is load-bearing, not decorative.
   Recorded in a comment at its definition so the next reader does not re-derive it.
2. **The buffer is 253 bytes, not 255.** The 255-octet cap is a *wire* length; text form
   spends each label's length byte on a `.` except the last, and drops the root byte, so a
   W-octet wire name is exactly W−2 characters. 253 is that cap restated in the module's own
   units, which makes the bound checkable against the buffer directly instead of maintaining
   a second wire-length counter alongside it.
3. **No error-name coordination was needed.** The plan warned that `error.UnsupportedLabel`
   and `error.TruncatedQuestion` were "named in `main.zig`'s drop path". They were not —
   `main.zig` only formats `@errorName(err)`, so no site outside `question.zig` referenced
   either. The whole error set is now `NameError`, and the drop log gained more precise names
   for free (`ReservedLabelType`, `BadPointer`) rather than the catch-all `UnsupportedLabel`.

Also worth recording: the "target past `msg.len`" row in the validation table is
**unreachable as its own case**. A target beyond the message is necessarily ahead of the
pointer, so the ordering rule catches it first. The test for it is kept, because what it
pins is that the ordering rule subsumes the bounds check — not that a separate check exists.

The plan's own test list was followed as written and all of it earned its keep; the
`next_offset` assertion in the pure-pointer test was verified to discriminate (mutating it
to the target's end offset fails the suite), which is the one assertion in the file that
could have been vacuous.

---

## Landed 2026-08-10 — P2.3 structured logging (phase 1)

`console.zig` is gone; [obs/log.zig](../src/obs/log.zig) is installed as
`std.options.logFn`, so every `std.log.*` call in the process — ours and the standard
library's — renders as one **logfmt** record:

```
ts=2026-08-10T14:03:11.482Z level=warn scope=default msg="discarding reply id=a3f2"
```

- **The message body is whatever the call site formatted**, wrapped in a quoted `msg`
  field. Deliberate: the 16 existing `std.log` call sites needed no edits to become
  parseable, and **no call site can break the record format**, because everything passes
  through `EscapingWriter` on the way out.
- **The escaping is not optional.** `parseQuestion` lowercases label bytes but does not
  validate them, so a qname reaching a log call site can contain any byte, newlines
  included. Interpolating that raw would let anyone who can send us a query forge log
  records. Pinned by a test ("an attacker-controlled qname cannot forge a second record").
- **Level and format are runtime settings** — `VORTEX_LOG_LEVEL` and `VORTEX_LOG_FORMAT`,
  resolved by [settings.zig](../src/settings.zig) and applied through `configure`. That
  closes one of the four P2.1 knobs whose consumer could not previously take a runtime
  value.
- **One `Io`, one stderr mutex.** Logging goes through the *same* `Io` instance as every
  other stderr writer: `std.Io.lockStderr` takes a mutex living on the `Io` implementation,
  and `std.Options.debug_io` is a separate statically-initialized singleton — so mixing
  `std.debug.lockStderr` with `io.lockStderr` acquires two different mutexes and lets
  records interleave mid-line.
- **Eight tests** — level/format parsing in both spellings and any case, the threshold
  semantics of `enables`, the logfmt envelope, short level names and default scope, the
  forged-record attempt, escaping across quotes/backslashes/controls/high bytes, and
  timestamp rendering across leap years and a pre-epoch clock.

Still open under P2.3: the per-query event carrying client, qtype, latency and verdict as
real fields, and counters.

---

## Landed 2026-08-09 (second pass) — core query datapath closed out

Six items, worked in dependency order. Two of them were **not previously on the board** —
they came out of re-reading the datapath rather than from the existing list.

**New findings, now fixed:**

- **Oversized datagrams were silently truncated, and the dispatcher forwarded corrupt
  replies.** `IncomingMessage.flags.trunc` — "the trailing portion of a datagram was
  discarded because it was larger than the buffer supplied" — was never checked on either
  socket. The dispatcher case was a genuine correctness bug: we forward the client's OPT
  verbatim, so a client advertising an EDNS0 buffer above 4096 lets upstream legitimately
  reply with more than `msg_buf` holds. We truncated it, rewrote the ID, and forwarded a
  **malformed message with TC unset** — the client had no way to know. Now
  `Header.markTruncated` sets TC=1 before relaying; the client retries over TCP, which fails
  honestly until **P3.6** rather than corrupting silently. On ingress an oversized query gets
  FORMERR and is dropped **before** the dupe and coroutine spawn, so a flood costs one
  12-byte reply each. FORMERR is safe to send there precisely because the reply is far
  smaller than the query.
  *Verified with a fake upstream returning 5000 bytes (flags word `0x8380` on the wire) and a
  5000-byte query (12-byte FORMERR back).*
- **Timeouts ran on the settable wall clock.** `expires_at` and the sweeper both used
  `Clock.real`, which std documents as "affected by discontinuous jumps... and by frequency
  adjustments performed by NTP": a step backwards let entries outlive their deadline, a step
  forwards evicted every in-flight query at once. Both now use **`Clock.boot`** — monotonic,
  and unlike `.awake` it counts time the machine spends suspended, so a query outstanding
  across a laptop sleep is correctly treated as long dead. The sweep cadence moved too: a
  relative sleep on a settable clock stutters whenever NTP adjusts. All three sites also went
  `@truncate` → `@intCast`, which closes the half of [memory-review.md](memory-review.md) #4
  that was never adopted.

**Board items, now done:**

- **P4.2 — QDCOUNT/opcode validation.** `Rejection` gained `bad_opcode` and `bad_qdcount`
  plus an `rcode()` method that puts drop-vs-reply in one place instead of at the call site.
  New `Header.headerOnlyReply` zeroes **all four** counts including QDCOUNT — for
  `bad_qdcount` the existence of a parseable question is exactly what is in doubt.
  *Ordering is load-bearing:* QR is checked first, because a spoofed response with a bogus
  QDCOUNT must stay silent or we FORMERR a forged address and reopen the C3 reflector.
  Mutation-verified.
- **P1.1 — `PendingTable` unit tests.** Eight tests: round trip, idempotent complete, the
  **B1 expiry regression**, sweep-is-a-no-op, 4096 distinct proxy IDs, ID-space exhaustion
  (fills all 65,536), `peek` non-consumption, and `hashQuestion`. The trick that made them
  cheap is that none control time — a helper builds deadlines off the same clock the sweeper
  reads, so "already expired" is a negative offset. Mutation-verified five ways, including
  reintroducing B1 verbatim.
- **P1.2 — supervisor (the coroutine half).** One `supervise(io, ctx, name, loop)` covers
  both loops, which now share a `fn (Io, *const Context)` shape (`sweeperLoop` takes its
  allocator from `Context`). Neither loop can currently return, so this guards a future edit
  — it earns its place because the failure is total and silent.

  **With exponential backoff.** The supervisor is a `while` wrapping a loop that itself
  blocks forever, so in the healthy case its body never completes an iteration and costs
  nothing but a stack frame. The hazard is the opposite case: a `loop` that returns
  *immediately* would be restarted as fast as the CPU allows, pinning a core and writing
  error logs in a tight spin — the classic supervisor crash loop. The schedule is
  `0s → 1s → 2s → 4s → 8s → 16s → 30s` (capped), with two deliberate properties:
  - **The first restart is immediate**, so a single spurious return recovers with no added
    latency. Only repeated failures back off.
  - **A clean run of 60s resets the schedule**, so a process up for a month does not inherit
    a 30s penalty from an unrelated hiccup at startup.

  `io.sleep` propagates `error.Canceled`, so shutdown never waits out a 30s delay.
  `backoffSeconds` is pure and separately tested — including saturation, because an
  unbounded shift would overflow the `u6` and panic, turning a recoverable crash loop into a
  hard crash. *Verified live by temporarily making `sweeperLoop` return immediately: 8
  restarts in 75 seconds, against millions without the backoff.*
- **P1.3 — question verification (the second half).** `PendingQuery` carries a seeded
  `question_hash` plus `question_len`. Storing the length means the reply path **never
  re-parses**: it slices a known range and hashes it, so a hostile question in a forged reply
  gets no parser to attack. The seed is per-process from `io.random`, so a colliding question
  cannot be precomputed offline.
- **P1.4 — SERVFAIL on sweep.** `sweepExpiredQueries` now *reports* what it evicted into a
  caller-owned list and `sweeperLoop` does the sending, so the table still holds no socket —
  which is what keeps its suite runnable without one. Reused across sweeps, so the steady
  state (an empty sweep per second) allocates nothing. A failed report still evicts: holding
  a slot open because we could not allocate a *notification* would turn transient OOM into a
  permanently leaked proxy ID.

  Measured latency is ~5.4 s (the 5 s deadline plus up to 1 s of sweep granularity).
  **Two follow-ups:** the reply carries QDCOUNT=0 because the sweeper has no question bytes
  — `dig` accepts it, matching on ID, but a stricter stub resolver may ignore it and fall
  back to its own timeout (never worse than the old silence). Echoing the question would
  mean storing the bytes rather than the hash, which is a real memory trade, not a free
  upgrade. And the 5 s deadline plus 1 s cadence are still hard-coded — newly unblocked for
  **P2.1** now that their consumer takes runtime values, and arguably too long for a
  forwarder (2–3 s is typical).

**One design bug found by testing, worth recording.** The first cut of P1.3 called
`complete()` (which removes) *before* the hash check. A forged packet that merely guessed the
proxy ID would therefore **delete the legitimate pending query as a side effect of being
rejected** — no injected answer, but a successful denial of service, and nothing left for the
sweeper to SERVFAIL. A live test against an upstream that echoed the right ID with the wrong
question produced silence instead of SERVFAIL, which is how it surfaced. Fixed by adding
`PendingTable.peek` and ordering it **peek → verify → complete**. P1.3 and P1.4 each looked
correct alone; the defect was in their interaction.

---

## Landed 2026-08-09 (first pass) — P2.1 configuration (mechanism)

`settings.zig` went from a block of `pub const` compile-time constants to a runtime
`Settings` struct resolved once at startup. **Precedence: defaults < `.env` file < process
environment** — the usual dotenv contract, so `VORTEX_LISTEN_PORT=5355 ./vortex` overrides
the file without editing it.

- **The file is merged *into* `init.environ_map` rather than kept beside it.** One lookup
  path, and precedence is enforced by construction: a key that already exists is never
  overwritten, so the process environment wins automatically and no comparison logic can get
  it backwards. It also means **`Settings` owns nothing** — its string fields point either at
  literals (defaults) or into the map, which lives for the whole process. No `deinit`, no
  arena, no ownership question. The one constraint is documented at the type: it must not
  outlive that map.
- **Parser is pure over a byte slice**, split from the file read, so the whole grammar is
  testable without an `Io` or a filesystem — the same move that made C2 and C3 testable.
  Handles blank lines, `#` comments, `export ` prefixes, whitespace around `=`, single and
  double quotes, CRLF, and a UTF-8 BOM. A `#` inside a URL survives (an inline comment must
  be preceded by whitespace). Malformed lines warn and are skipped rather than aborting the
  load. No backslash escapes or multi-line values — deliberately.
- **Failure policy is deliberate, not incidental:** a missing default `.env` is silent (no
  config file is a supported mode), but a file named explicitly via `VORTEX_ENV_FILE` that
  doesn't exist is fatal, and so is an unparseable port. The asymmetry is the point — in the
  latter two cases the operator asked for a config that couldn't be delivered.
- **`constructBlockList` / `constructSuffixBlockList` now take the URL as a parameter**
  instead of importing a constant, and their fetch-failure logs name the URL and HTTP status
  rather than saying `Failed to fetch BLOCKLIST_URL...`.
- **`.env` migrated** to the `VORTEX_`-prefixed names and expanded into the documented
  reference for every knob. The old keys were `PORT` and `LOCALHOST`, both of which are bad
  neighbours in a real process environment (`PORT` in particular is set by many platforms).
  All three of its previous values equalled the defaults, so nothing was lost.
- **Four tests** — the module logs through a scoped logger that is silenced under
  `builtin.is_test`: the port tests deliberately feed bad values, and Zig's test runner
  fails any test that logs at `.err`. Only logging is suppressed; the returned errors are
  what the tests assert on.
- **Verified end to end**, not just by unit test: with a scratch env file using `export `,
  an inline comment, and single quotes, the server came up on the configured port and
  upstream, resolved `example.com` through it, and returned NXDOMAIN + SOA for
  `doubleclick.net`. `dig` rendered the authority record as
  `doubleclick.net. 3600 IN SOA . . 1 3600 600 86400 3600` — which independently confirms
  the C2 golden bytes, since `dig` had to follow the `0xC00C` compression pointer to print
  that owner name.

---

## Landed 2026-08-08 (second pass) — P0 closed out and fully pinned

- **The blocked-response assembly is now a pure function**
  ([blocked_response.zig](../src/dns/blocked_response.zig)). `build(gpa, query,
  question_end, rcode)` takes bytes and returns a fresh owned buffer of exactly
  `question_end + Authority.WIRE_LEN`. `handleQuery`'s blocked branch went from ~18 lines of
  inline buffer juggling to three.

  This was the precondition for testing C2 at all. A golden-bytes test on
  `write_authority_section` alone would have missed the part that was actually bug-prone:
  the NSCOUNT=1 write, the fresh-buffer sizing, the copy, and the append offset were all
  inline in `handleQuery`, which needs an `Io` and two live sockets to reach. Same move as
  the `validateQuery` extraction, same payoff.

- **`craftBlockedResponse` → `Header.writeResponseFlags(msg, rcode)`.** Three changes: the
  RCODE is a parameter instead of a hard-coded `3`, the RR-count zeroing moved out to the
  caller, and the vestigial `_: *Header` receiver is gone. Splitting flags from counts is
  what lets **P4.2** reuse it — a FORMERR for a bad QDCOUNT can't echo a question section, so
  it needs the same flag flip with different counts. **P4.1**'s NODATA path takes
  `rcode = .no_error` through the same door.

- **Three golden-bytes tests** ([blocked_response.zig](../src/dns/blocked_response.zig)):
  - *Exact bytes* — asserts all 67 bytes for a known query: length, echoed ID, the full
    flags word `0x8183` (QR=1, opcode+RD preserved, AA/TC/Z=0, RA=1, RCODE=3), all four
    counts, the question echoed **verbatim including its original mixed case** (which pins
    C1's other half — only the *parsed* copy is folded), and the 34-byte SOA against a
    literal array. The SOA is spelled out as literal bytes rather than recomputed from
    `Authority`'s fields *on purpose*: a test that reads the constants back cannot catch a
    byte-reversed SERIAL/TTL/MINIMUM, which is the one regression most worth guarding.
  - *RCODE is carried, not hard-coded* — loops over four RCODEs, asserts the low nibble
    changes and the upper twelve bits don't. Guards the P4.1/P4.2 reuse path.
  - *OPT is dropped, ARCOUNT cleared* — pins the **current** P3.5 violation so fixing it has
    to be a deliberate, visible change rather than a silent one.
  - Verified non-vacuous by mutation: writing SERIAL or MINIMUM little-endian fails all
    three; clearing RA fails two on the flags word; and re-hard-coding `| 3` doesn't compile
    (unused parameter) — the same accidental safety net the C3 guard has.

- **Bounds asserts in `write_authority_section`** ([authority.zig](../src/dns/authority.zig))
  — the 34 bytes were written unchecked. Added `byte_slice.len >= start_idx + WIRE_LEN` and
  `start_idx >= 12` (the `0xC00C` owner pointer is only meaningful if the QNAME really is at
  offset 12). Both hold today; they exist so the `WIRE_LEN` footgun trips a panic instead of
  corrupting a neighbouring allocation.

- **Stale `expires_at` comment corrected** — it claimed "ns since boot,
  `std.time.nanoTimestamp()`"; both writer and sweeper use ns-since-epoch from
  `std.Io.Timestamp.now(io, .real)`. No behavior change; this was the comment that invited
  reintroducing **B1**.

- **Correction to the previous entry:** the 08-08 morning pass's "Suggested order" claimed
  "C1 and C2 are not [pinned]". C1 *was* pinned, by [question.zig](../src/dns/question.zig)
  since 07-27 — the doc contradicted its own P2.5 test inventory. Only C2 was unpinned.

---

## Landed 2026-08-08 (first pass) — C3 gets a test, P1.2 closed

- **P1.2 fixed** — the ingress loop no longer propagates out of `main`. `receive` now mirrors
  `dispatcherLoop`'s shape (`error.Canceled => return` for clean shutdown, log + `continue`
  otherwise), and a failed `gpa.dupe` sheds the datagram instead of terminating the server. A
  transient receive error or one failed allocation is no longer fatal. The `dupe` site is the
  natural hook for the **P1.5** concurrency cap when that lands.
- **`Header.validateQuery` extracted** — the QR check moved out of `handleQuery` into a pure
  method returning a `Header.Rejection` (`none` / `is_response`). `handleQuery` switches on
  it; behavior is unchanged. Two reasons:
  - **It made the C3 fix testable.** `handleQuery` needs an `Io` and a `Context` holding
    two live sockets, so "assert nothing is forwarded" was an integration test. The
    extracted method is bytes-in/enum-out.
  - **It gives P4.2 a home.** `Rejection` is where `bad_qdcount` and `bad_opcode` go, so
    the header-validation family stays in one guard instead of scattering `if`s.
- **Three tests added** — QR=1 rejected, ordinary query accepted, and QR-in-isolation (QR=1
  with all other flags clear is still refused; a query with odd AA/TC/RCODE bits is still
  accepted, since that's P4.2's business, not this guard's). First movement in the coverage
  number since 2026-07-27.
  - Verified non-vacuous by mutation: inverting the guard to `if (self.qr == 0)` fails all
    three. (Deleting the guard outright doesn't compile — Zig rejects the then-unused
    `self` — which is its own small safety net.)

**Still open from this pass:** the `parseQuestion` malformed-input tests (P2.5) and the
`PendingTable` suite (P1.1). *(The C2 SOA golden-bytes test, also listed here at the time,
landed in the second 08-08 pass above.)*

---

## Landed 2026-08-07 — P0.C3 fixed

- **P0.C3 fixed** — `handleQuery` gained a QR-bit check immediately after `parseHeader` and
  before `Policy.decide`, exactly where the spec called for it:

  ```zig
  if (header.qr == 1) {
      std.log.debug("dropping response-as-query from {f}", .{incoming_addr});
      return;
  }
  ```

  It drops silently (a server must not answer a response), logs at `debug` so an injection
  flood can't be used to fill the log, and returns before a `PendingTable` slot is taken —
  so all three consequences listed under C3 (reflection, upstream loop, ID-space pollution)
  are closed at once. Vortex no longer ships a reflector when **P2.6** binds off localhost.
  (The 2026-08-08 pass moved this check verbatim into `Header.validateQuery`; the behavior
  above is unchanged, only its address is.)

The rest of this entry records observations about `main.zig` that earlier passes hadn't,
rather than changes made on that date — this repo wasn't under version control at the time,
so "when they landed" isn't recoverable, only that they were true then:

- **Malformed questions drop instead of propagating** — `parseQuestion`'s error union
  (`TruncatedQuestion` / `UnsupportedLabel` / `NameTooLong`) is caught in `handleQuery` and
  turned into a debug log + drop, so a truncated or compression-pointer question can't take a
  query path down. All three error paths are still untested (P2.5).
- **The test aggregator covers every module** — the `test { _ = @import(…) }` block pulls in
  all 10 source files, including `header.zig`, `policy.zig`, `pending_table.zig`,
  `utility.zig`, and `console.zig`. At the time, those five contained **zero `test` blocks**,
  so the wiring bought nothing: `zig build test` was `7/7`, really 4, unchanged since
  2026-07-27. The 2026-08-08 pass finally cashed it in — `header.zig`'s three new tests run
  *because* this aggregator entry already existed.

---

## 2026-08-05 — review only, no code changes

This pass read the source rather than adding to it. Net effect on the board: **+1 P0**
(C3, QR bit unchecked on ingress), **+1 P1** (ingress-loop error recovery, folded into
P1.2), and a corrected P2.5 coverage count (`7/7` passing is **4** real tests, not 7).
Everything the 2026-07-30 entry below claims as landed was verified still present and
correct in the source — including the 34-byte SOA math in
[authority.zig](../src/dns/authority.zig) and the fresh-buffer blocked path.

---

## Landed 2026-07-30

- **P0.C2 fixed** — blocked NXDOMAIN responses now carry a synthetic SOA, so clients can
  negatively cache the block instead of re-querying on every reference:
  - New [authority.zig](../src/dns/authority.zig) emits the fixed 34-byte SOA — `0xC00C`
    owner-name pointer to the QNAME, SOA/IN, TTL 3600, RDLENGTH 22, root-label
    MNAME/RNAME, and the 20-byte numeric tail — all serialized with big-endian
    `std.mem.writeInt` (no `@bitCast`, so the endianness footgun is avoided). `WIRE_LEN = 34`
    is a named constant with the "only fixed because of the pointer + root-label choices"
    caveat documented at its definition.
  - The blocked branch in `handleQuery` takes the "fresh buffer" path: `craftBlockedResponse`
    truncates + flips flags on the exact-sized dupe, the caller sets **NSCOUNT=1**, then
    copies `data[0..question_len]` into a `question_len + WIRE_LEN` buffer and appends the
    SOA there — so the exact-length query dupe is never overrun.
- **Remaining C2 follow-ups (not blockers)** *as recorded on 07-30:* no golden-bytes test
  yet (tracked in P2.5); the negative-cache TTL is hard-coded to 3600 in `Authority` (make
  it configurable in P2.1); the blocked path is still NXDOMAIN-only regardless of qtype
  (P4.1) and still drops a client OPT (P3.5).
  *Status as of 08-08:* the golden-bytes test landed; the other three are still open. The
  `craftBlockedResponse` named here is now `Header.writeResponseFlags` plus
  `blocked_response.build`.

- **P0.B1–B6** — all six pending-table bugs fixed: sweeper now compares ns to ns;
  `dead_queries` is `defer`-freed; the proxy ID is reclaimed on upstream send failure; the
  bogus `main.zig` import is gone; the capacity guard is `> maxInt(u16)`;
  `pending_table.deinit()` is deferred.
- **P1.3 (partial)** — dispatcher now drops responses whose source address isn't the
  upstream. The optional question-hash verification landed 08-09.
- **P3.4** — suffix/wildcard blocking implemented, plus a curated allowlist that
  overrides blocks, composed through `Policy.decide`. This is the first concrete slice
  of the [filter-design.md](filter-design.md) `Filter`/`Chain` design.

---

## Landed 2026-07-27

- **P0.C1 fixed** — `parseQuestion` now lowercases each label as it builds the name, so every
  filter matches on a canonical QName. The wire buffer is untouched, so forwarded queries
  keep their original case. Regression test added (`parseQuestion lowercases the qname`).
- **Test harness fixed (half of P2.5)** — `zig build test` was silently running **only**
  the `root.zig` `add(3,7)` stub: a plain `@import` alias doesn't pull an imported file's
  `test` blocks into the build. Added a `test { _ = @import(...) }` aggregator to
  [main.zig](../src/main.zig) so all module tests now run (`6/6` and counting). This is the
  precondition for the rest of P2.5 to mean anything.
- **New tests** — `parseQuestion` case-normalization (above) and `SuffixBlockList.decide`
  parent-label walk ([suffix_blocklist.zig](../src/blocklist/suffix_blocklist.zig)).

---

# Reference — the three closed P0s in detail

Retained as **reference for the behavior now shipped**, not as to-dos. Each records why the
fix is shaped the way it is and what now keeps it that way.

| Bug | Fixed | Pinned by |
|-----|-------|-----------|
| C1 — QName never lowercased | 2026-07-27 | [question.zig](../src/dns/question.zig) `parseQuestion lowercases the qname (C1 regression)`, plus the verbatim-question assertion in the C2 golden test (the wire-case half) |
| C2 — blocked NXDOMAIN carries no SOA | 2026-07-30 | [blocked_response.zig](../src/dns/blocked_response.zig) — three golden-bytes tests, 2026-08-08 |
| C3 — QR bit never checked on ingress | 2026-08-07 | [header.zig](../src/dns/header.zig) — `validateQuery` tests, 2026-08-08 |

## C3. QR bit is never checked on ingress — fixed 2026-08-07

Background: `handleQuery` parsed the header and read `id`, `opcode`, and the counts, but
**never looked at `header.qr`**. Any datagram ≥ 12 bytes that parsed as a question was
treated as a query: run through `Policy`, given a fresh proxy ID, and sent to the upstream
resolver.

Why it mattered — a DNS *response* delivered to the listen port became a *new outbound
query*:

- **Reflection/amplification.** An attacker spoofing the source address of a third party
  could make Vortex emit upstream traffic on their behalf — the reflector half of the
  amplification exposure tracked in **P2.7**. Rate limiting alone would not have fixed it,
  because the packet should never have been forwarded at all.
- **Loop risk.** Point the upstream at an address that routes back to the listen socket
  (misconfiguration, or `UPSTREAM_HOST` set to Vortex itself) and each response re-entered
  as a query — an unbounded packet loop that also burned a `PendingTable` slot per hop.
- **`PendingTable` pollution.** Every injected response consumed a proxy ID for the full
  5 s sweeper window, a cheap path to `error.IdSpaceExhausted` against the 16-bit ID space.

Localhost-only binding was the *only* thing containing this, which meant it would have gone
live the moment P2.6 binds anything else — same trigger as P1.5.

**How it was fixed:** `Header.validateQuery` returns `.is_response` for QR=1, and
`handleQuery` switches on it between `parseHeader` and `Policy.decide` — before the
`PendingTable` allocation, and silent, since a server must not answer a response.

**Pinned by three tests**: QR=1 rejected, ordinary query accepted, and QR-in-isolation. All
three fail if the guard is inverted (verified by mutation), so this fix can't silently
regress the way it silently arrived.

## C2. Blocked NXDOMAIN carries no SOA — fixed 2026-07-30

Background: a negative answer with an empty authority section carries **no TTL to cache
against** — RFC 2308 says a resolver takes the negative-cache lifetime from the SOA in the
Authority section (the smaller of the SOA's record TTL and its MINIMUM field). No SOA ⇒ the
client can't cache the "doesn't exist" ⇒ it re-queries on *every* reference. The fix
appends one synthetic SOA and sets NSCOUNT=1; clients don't validate MNAME/RNAME for a
sinkhole, so those are root-label placeholders and only the negative-cache TTL matters.

### Wire layout emitted (after the question section)

An SOA resource record, owner-name given as a compression pointer back to the QNAME:

| Bytes | Field | Value |
|------:|-------|-------|
| 2 | NAME | `0xC0 0x0C` — pointer to QNAME at offset 12 (avoids repeating the name) |
| 2 | TYPE | `0x00 0x06` — SOA |
| 2 | CLASS | `0x00 0x01` — IN |
| 4 | TTL | negative-cache TTL, e.g. `3600` |
| 2 | RDLENGTH | `22` (length of the RDATA below) |
| 1 | MNAME | `0x00` — root label (placeholder primary NS) |
| 1 | RNAME | `0x00` — root label (placeholder admin mailbox) |
| 4 | SERIAL | `1` |
| 4 | REFRESH | e.g. `3600` |
| 4 | RETRY | e.g. `600` |
| 4 | EXPIRE | e.g. `86400` |
| 4 | MINIMUM | **negative-cache TTL — the field that matters**, keep == record TTL |

That's **34 bytes** total (2+2+2+4+2 header of the RR + 22 RDATA). Header edits: keep QR=1
and RCODE=3, keep AN/ARCOUNT=0, set **NSCOUNT=1**. Response length becomes
`question_end + 34`. Set the record TTL and MINIMUM to the same value so RFC 2308's
`min(TTL, MINIMUM)` is unambiguous; 60–3600 s is the usual range (Pi-hole uses ~2 s).

**Why 34 is fixed here — and only here.** SOA is *not* a fixed-size record in general. Its
RDATA is `MNAME + RNAME + 20 bytes` of five 32-bit fields (SERIAL, REFRESH, RETRY, EXPIRE,
MINIMUM), and MNAME/RNAME are variable-length domain names — a real SOA like
`ns.example.com. admin.example.com. …` runs well past 34. We land on exactly 34 because we
make **two deliberate encoding choices**, both valid for a sinkhole:

1. **Owner NAME is a 2-byte compression pointer** (`0xC00C`) instead of a spelled-out name.
2. **MNAME and RNAME are each a single root label** (`0x00`) — placeholders, since no
   resolver validates them for a synthetic negative answer.

Change either choice and the size changes. `Authority.WIRE_LEN = 34` is safe to hard-code
*only because `write_authority_section` always emits this exact shape* — a comment at the
constant records the caveat so nobody later swaps in a real MNAME and overruns the math.

### How it was implemented

- **[authority.zig](../src/dns/authority.zig)** — `write_authority_section` serializes
  every multi-byte field with `std.mem.writeInt(…, .big)`, sidestepping the
  `packed struct` + `@bitCast` endianness trap (native little-endian would have written
  SERIAL `1` as `01 00 00 00`). The owner NAME pointer and root MNAME/RNAME go out as
  literal bytes. Two `assert`s (added 08-08) check the caller left room for all 34 bytes and
  that the QNAME really is at offset 12, since `0xC00C` is meaningless otherwise.
- **The buffer gotcha** — the handler buffer is `gpa.dupe(u8, incoming.data)`, sized to the
  *exact* query length, so the blocked branch can't extend it in place.
  `blocked_response.build` allocates a fresh `question_end + WIRE_LEN` buffer, copies the
  question in (the copy length is what truncates the message), flips the flags and counts
  *in the output*, and appends the SOA there. `query` is only ever read.
- **Assembly lives in one pure function** (08-08) —
  [blocked_response.zig](../src/dns/blocked_response.zig). Previously it was ~18 inline
  lines in `handleQuery`, reachable only with an `Io` and two live sockets, which is why C2
  went four weeks without a test.

### Follow-ups spun out of C2

Still open, tracked on the board: **NODATA vs NXDOMAIN per qtype** (P4.1 — the `rcode`
parameter on `build` is the door in), **OPT still dropped** (P3.5 — pinned by a test, so
fixing it means deliberately rewriting that test), and **TTL hard-coded to 3600** (P2.1 —
also un-`comptime`s `Authority`'s fields and turns the golden test's literal SOA array into
a function of the configured TTL).

## C1. QName is never lowercased — fixed 2026-07-27

See the 2026-07-27 entry above. `parseQuestion` lowercases each label as it builds the name;
the wire buffer is untouched so forwarded queries keep their original case, which the C2
golden test pins from the other side by asserting the echoed question is byte-for-byte the
original including its mixed case.

---

# Reference — closed board items

## P1.1–P1.4 (all landed 2026-08-09)

1. **Unit tests for `PendingTable`** — eight tests, mutation-verified, including the B1
   expiry regression. *Was:* zero tests, and this is exactly where the P0.B-series bugs hid.
2. **Supervisor for dispatcher/sweeper death** — `supervise` wraps both loops and restarts on
   any non-`Canceled` return, with exponential backoff (`0s → 1s → … → 30s`, reset after a
   60s clean run) so a fast-returning loop cannot become a spin. The ingress-loop half landed
   2026-08-08.
   - *Ownership note for whoever touches this next:* the duped datagram is owned by
     `handleQuery`, whose `defer gpa.free(data)` covers **every** exit path including the
     early QR and malformed-question returns. Do not add a `free` in those branches (double
     free) and do not free at the call site after `group.async` (use-after-free). The
     08-08 pass briefly had a second `gpa.dupe` at the call site, which leaked one copy per
     query and left the fatal `try` in place — worth not reintroducing.
   - `Group.async` returns `void` and cannot fail (`std/Io.zig:1240`), so the spawn itself is
     not a failure point — only the task body is.
3. **Question-hash verification** — seeded `question_hash` + `question_len` in
   `PendingQuery`, checked by the dispatcher **before** the entry is consumed (`peek` →
   verify → `complete`; see the 08-09 entry for why that ordering is load-bearing). The reply
   path never re-parses.
4. **SERVFAIL on sweep** — `sweepExpiredQueries` reports evicted entries to the caller;
   `sweeperLoop` sends `Header.synthesizedReply(id, .server_failure)`. Two follow-ups
   recorded in the 08-09 entry (QDCOUNT=0 replies; hard-coded 5 s / 1 s).

## P4.2 — QDCOUNT / opcode validation (landed 2026-08-09)

*Was:* `parseQuestion` always reads exactly one question at offset 12 regardless of QDCOUNT,
and opcode is parsed but unused. Reject QDCOUNT≠1 and non-standard opcodes with
FORMERR/NOTIMP instead of parsing whatever is at offset 12. Same root cause as **P0.C3**.
The spec, followed as written:

```zig
pub const Rejection = enum { none, is_response, bad_opcode, bad_qdcount };

pub fn validateQuery(self: *const Header) Rejection {
    if (self.qr == 1) return .is_response;                  // silent drop
    if (self.opcode != .standard_query) return .bad_opcode;  // NOTIMP  (4)
    if (self.question_count != 1) return .bad_qdcount;       // FORMERR (1)
    return .none;
}
```

Order matters — QR is checked first because it is the only one that must *not* generate a
reply. The reply shape is *not* the blocked-response shape: `blocked_response.build` echoes
the question and appends an SOA, but for `bad_qdcount` you cannot echo a question (whether
one parses is precisely what is in doubt) and for `bad_opcode` there may not be a question
section at all. Hence `Header.headerOnlyReply` — a 12-byte reply with QDCOUNT=0.

## P3.4 — wildcard / suffix blocking (landed 2026-07-30)

`SuffixBlockList` walks parent labels; `Policy` composes it after the exact blocklist, with
the allowlist overriding both. Remaining polish is still open on the board (fold `Policy`
into the comptime `Filter`/`Chain`, add a suffix-*allow* matcher).

## Housekeeping items closed

- **Stale comment on `PendingQuery.expires_at`** — ✅ fixed 2026-08-08. It claimed "ns since
  boot, `std.time.nanoTimestamp()`"; both the writer and the sweeper use ns-since-epoch from
  `std.Io.Timestamp.now(io, .real)`. There was never a bug, but this was the comment that
  invited reintroducing **B1** (the fixed ns/ms mismatch); it now names the clock and says
  why the unit matters. *(Both sites moved to `Clock.boot` later the same week — see the
  08-09 second-pass entry.)*
- **`.env` exists at the repo root but nothing reads it** — ✅ wired up 2026-08-09 (P2.1).
  It is now the documented reference for every knob. Two follow-ups: there is no `.gitignore`
  (moot while this repo is not under version control, but `.env` is conventionally ignored,
  and this one is safe to commit only because it holds no secrets); and if a future knob ever
  *is* a secret, revisit that before adding it.
- **Empty `src/server.zig`** — deleted 2026-08-09.
- **`console.zig`** — replaced by [obs/log.zig](../src/obs/log.zig), 2026-08-10.
