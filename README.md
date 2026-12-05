# Vortex

A DNS forwarder with blocklist filtering, written in Zig on the new `std.Io`
async runtime. Point a resolver at it and ad/tracker domains come back as
`0.0.0.0` / `::`; everything else is forwarded upstream.

**Status: works, but it is a learning project, not a product.** The query path is
complete and tested; the operational surface around it (config reload, a
metrics endpoint) largely is not. See
[Where it actually stands](#where-it-actually-stands) before deploying it anywhere.

---

## Quick start

Builds and passes its tests on **Zig 0.16.0** (the CI pin) and **0.17.1**. The
`std.Io` APIs used here do not exist in 0.15 and are not stable across versions.

```sh
git clone <your-repo-url> && cd vortex
zig build

cp .env.example .env      # optional — it runs on defaults with no .env at all
./zig-out/bin/vortex
```

By default it listens on `127.0.0.1:5354` and forwards to `192.168.1.1:53`.

```sh
# forwarded
dig @127.0.0.1 -p 5354 example.com A +short

# blocked — an unroutable address, so the app fails at once
dig @127.0.0.1 -p 5354 doubleclick.net A
```

```
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 55996
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0

;; ANSWER SECTION:
doubleclick.net.  60  IN  A  0.0.0.0
```

A blocked AAAA gets `::`. Any other type (HTTPS, MX, TXT…) gets NODATA: NOERROR
with no answer and an SOA, so the client caches it. `VORTEX_BLOCK_RESPONSE`
switches every block to `nodata` or `nxdomain` instead.

Names on your own network can be answered too. Point `VORTEX_LOCAL_RECORDS` at a
file in `/etc/hosts` format:

```
192.168.1.10   nas.lan nas
fd00::10       nas.lan
192.168.1.20   printer.lan    # the one in the hall
```

A listed name gets its addresses for A and AAAA (every one listed, up to 8 per
family, 60 s TTL) and NODATA for any other type. It is never forwarded, and it
wins over the blocklists. Only the exact name matches: `nas.lan` does not
answer `media.nas.lan`.

Run the tests with `zig build test --summary all`.

## Configuration

Resolved once at startup from three sources, **later wins**:

```
built-in defaults  <  .env file  <  process environment
```

So `VORTEX_LISTEN_PORT=5355 ./vortex` overrides the file without editing it.
Every knob is documented in [`.env.example`](.env.example); copy it to `.env`
and edit. Running with no `.env` at all is a supported mode.

| Variable | Default |
|---|---|
| `VORTEX_LISTEN_HOST` / `VORTEX_LISTEN_PORT` | `127.0.0.1` / `5354` |
| `VORTEX_UPSTREAM_HOST` / `VORTEX_UPSTREAM_PORT` | `192.168.1.1` / `53` (comma-separated list in priority order, up to 8; items may carry their own port, `1.1.1.1:5353` or `[::1]:5353`) |
| `VORTEX_UPSTREAM_BIND_HOST` / `VORTEX_UPSTREAM_BIND_PORT` | `0.0.0.0` / `0` (ephemeral) |
| `VORTEX_BLOCKLIST_SOURCE` | StevenBlack `hosts` (URL or local path) |
| `VORTEX_SUFFIX_BLOCKLIST_SOURCE` | oisd `small.oisd.nl/domainswild2` (URL or local path) |
| `VORTEX_CACHE_MAX_ENTRIES` | `10000` (`0` disables the cache) |
| `VORTEX_MAX_PENDING` | `4096` (1–65536; queries forwarded and awaiting a reply — past it, forwarded queries are dropped) |
| `VORTEX_MAX_TCP_CONNS` | `64` (`0` disables the TCP listener) |
| `VORTEX_HANDLER_THREADS` | CPU count − 1 (`0` handles every query on the ingress thread) |
| `VORTEX_BLOCK_RESPONSE` | `null_ip`: `0.0.0.0` / `::` for A / AAAA with a 60 s TTL, NODATA otherwise (or `nodata`, `nxdomain` for every type) |
| `VORTEX_LOCAL_RECORDS` | unset (a hosts-format file of names answered locally; unreadable or malformed refuses to start) |
| `VORTEX_ALLOW_CLIENTS` | `local`: loopback, RFC 1918, link-local, CGNAT, ULA (comma-separated `local`, `any`, addresses and `addr/len` ranges; anyone else gets no reply) |
| `VORTEX_ENV_FILE` | `.env` |

A missing `.env` is fine; a file named explicitly via `VORTEX_ENV_FILE` that
doesn't exist is fatal, and so is a malformed port. Silently listening on the
default port because someone typed `535e` is the config bug that costs an hour.

Either blocklist may be a **URL or a local file path**, decided by the value's
scheme: `http://` and `https://` are fetched, `file://` is read from disk with
the scheme stripped, and anything else is read as a path. Pointing both at the
checked-in fixtures starts the server in milliseconds instead of the ~25 s two
HTTP fetches cost, and without touching the network at all:

```
VORTEX_BLOCKLIST_SOURCE=./testdata/blocklist.hosts \
VORTEX_SUFFIX_BLOCKLIST_SOURCE=./testdata/suffix.txt \
zig build run
```

If you change the suffix list, it must be a **bare-domain** list —
`domainswild2`, not `domainswild`. The parser does not strip a leading `*.`, so
a `*.`-prefixed list loads without any error and then matches nothing.

Both lists are resolved at startup, and a *URL* that fails is retried and then
served from the on-disk cache; only when that is missing too does
`VORTEX_BLOCKLIST_ON_FAILURE` decide between starting unfiltered and refusing to
start. A named **file** that doesn't exist is fatal regardless, because an
operator who named a blocklist asked for that blocklist and a missing path is
not a transient network condition.

These two were called `VORTEX_BLOCKLIST_URL` / `VORTEX_SUFFIX_BLOCKLIST_URL`
before they learned to take a path. Setting a stale name is a startup error
naming its replacement rather than a silent fall back to the default list.

## Running under systemd

> [!WARNING]
> Read the warning under [Where it actually stands](#where-it-actually-stands)
> first. Vortex is meant for a home network. By default it answers only
> home-network addresses (`VORTEX_ALLOW_CLIENTS=local`), which covers you if
> port 53 turns out to be reachable from the internet, as it can be over IPv6:
> the host usually has a global IPv6 address that NAT does not hide. Keep the
> router's IPv6 firewall closed to it anyway.

[`deploy/systemd/`](deploy/systemd/) has a unit and the config file it reads.
Build a release binary (on the host, or cross-compile from anywhere with
`-Dtarget=x86_64-linux-musl` / `aarch64-linux-musl`, which gives a static binary)
and install the three pieces:

```sh
zig build -Doptimize=ReleaseSafe
sudo install -Dm755 zig-out/bin/vortex            /usr/local/bin/vortex
sudo install -Dm644 deploy/systemd/vortex.service /etc/systemd/system/vortex.service
sudo install -Dm640 deploy/systemd/vortex.env     /etc/vortex/vortex.env
sudoedit /etc/vortex/vortex.env                   # set VORTEX_UPSTREAM_HOST
sudo systemctl daemon-reload
sudo systemctl enable --now vortex
journalctl -u vortex -f                           # wait for `listening=[::]:53`
```

The shipped config listens on `[::]:53`, which also accepts IPv4 clients over
both UDP and TCP under Linux's default `net.ipv6.bindv6only=0`. The unit runs
Vortex as a throwaway `DynamicUser` whose one privilege is
`CAP_NET_BIND_SERVICE`, under a read-only filesystem except for
`/var/lib/vortex`, where the blocklist cache lives so a reboot without network
still starts with filtering.

**Port 53 is usually taken already.** On Ubuntu, Fedora and anything else running
systemd-resolved, its stub listener holds `127.0.0.53:53`, and a wildcard bind
fails with `AddressInUse`; Vortex's log line says so. Either turn the stub off
(this host then resolves through Vortex, or whatever `/etc/resolv.conf` names):

```sh
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/vortex.conf
sudo systemctl restart systemd-resolved
```

or set `VORTEX_LISTEN_HOST` to the specific LAN address you serve instead of
`::`. That is IPv4 *or* IPv6, not both, since Vortex listens on one address.

**Multihomed hosts should bind a specific address.** A UDP reply from a wildcard
socket leaves from whichever address the kernel's route picks, which on a host
with several addresses on one network may not be the one the client asked, and
the client then discards it. Vortex does not yet pin the reply's source address
(`IP_PKTINFO`).

### Pointing your network at Vortex

Set the router's DHCP (IPv4) DNS server to Vortex's LAN address. Then **turn off
the router's IPv6 DNS advertisement** (called RDNSS, DHCPv6 DNS, or just "IPv6 DNS"
on the router's IPv6/LAN page), or leave that field empty. Many routers advertise
themselves as an IPv6 DNS server automatically. Clients usually prefer that server,
so while it is advertised, **devices skip Vortex and nothing gets blocked**. Clients
keep using IPv6 for everything else; only DNS goes over IPv4.

This is also what the default allowlist expects. Advertising Vortex by its global
IPv6 address instead makes clients query from their own global addresses, which
`local` does not cover, so they get no answer. The log says so, once a second,
naming the latest address it dropped. If you do want IPv6 DNS, add your delegated
prefix to `VORTEX_ALLOW_CLIENTS`, and update it whenever your ISP changes it.

To see what a device was given (macOS: `scutil --dns | grep nameserver`; Linux:
`resolvectl status`; Windows: `ipconfig /all`): only Vortex's IPv4 address should
be listed.

Config changes need `systemctl restart vortex`. `systemctl reload vortex` (or
`kill -HUP`) refreshes the blocklists and re-reads `VORTEX_LOCAL_RECORDS` right
away without restarting, but does not re-read the config. A local records file
that no longer parses is refused on reload, and the names already loaded stay. Stopping (SIGTERM or SIGINT) is clean: every loop is
cancelled, everything is freed, the process exits 0 and logs `stopped` last.
Queries in flight at that moment are dropped and their clients retry.

### Seeing what it does

At the shipped `info` level, Vortex logs a summary once a minute, with no
per-device data:

```
ts=… level=info scope=stats window_s=60 queries=812 block=97 local=12 hit=418 forward=281 reject=0 timeout=4 servfail=0 dropped=0 shed=0 retried=2
```

Set `VORTEX_LOG_LEVEL=debug` and every query also gets one record, with the
client, name, type, verdict, rcode and latency as separate fields:

```
ts=… level=debug scope=query client="192.168.1.20:51734" transport=udp qname="ads.example.com" qtype=1 verdict=block rcode=0 latency_us=41
```

Those records say which device looked up which site. Turn them on when you need
them, and off again.

## How it works

```
                    ┌──────────────────────────────────────────┐
   client ──UDP──▶  │  ingress loop            (main.zig)      │
   client ──TCP──▶  │  tcp accept loop → one task per conn     │
                    │  decide — shared by both transports:     │
                    │    ├─ validateQuery      (header.zig)    │  QR=1 → drop
                    │    ├─ parseQuestion      (question.zig)  │  malformed → drop
                    │    ├─ edns.find          (edns.zig)      │  bad OPT → FORMERR/BADVERS
                    │    ├─ LocalRecords.plan  (local_records) ──┼──▶ client (local name)
                    │    └─ Policy.decide      (policy.zig)    │
                    │         allow → forward                  │
                    │         block → 0.0.0.0 / :: / NODATA ───┼──▶ client
                    │         pass  → forward                  │
                    │                    │                     │
                    │              PendingTable                │
                    │         (random proxy ID, 5s sweep)      │
                    │                    │                     │
                    │              upstream socket ────────────┼──▶ resolver
                    │                                          │
                    │  dispatcher loop ◀───────────────────────┼──── reply
                    │    ├─ demux by proxy ID, verify question │
                    │    ├─ walk RRs   (resource_record.zig)   │
                    │    ├─ store      (cache.zig)             │
                    │    └─ restore client ID ─────────────────┼──▶ client
                    └──────────────────────────────────────────┘

A cache hit never reaches the upstream socket at all: `decide` checks
`cache.zig` **after** the policy verdict — so a refreshed blocklist is never
shadowed by a stale entry — and answers from memory with the client's
transaction ID and question casing restored and every TTL aged by how long the
entry has been held.

The diagram is the UDP path. A query that arrives over TCP goes through the same
`decide`, and if it has to be forwarded, goes upstream over its own TCP
connection rather than through `PendingTable` — the stream pairs reply with
query by itself. EDNS0 is spoken on both: a query's OPT is answered with ours
(payload 1232, DO copied), a forwarded OPT is clamped to 1232 so upstream never
sends a reply that would fragment, and cache entries are partitioned by whether
the requester sent an OPT and whether it set DO.
```

One coroutine per query via `std.Io.Group`, plus two long-lived loops (dispatcher
and sweeper). A **single shared upstream socket** is multiplexed by rewriting each
query's transaction ID to a random proxy ID, so replies are demuxed by table
lookup rather than by socket. Every reply is checked against the upstream source
address before it is forwarded on.

Upstreams are tried in **strict priority order** (P4.3). An attempt unanswered
after 1.5 s is re-sent, same bytes and proxy ID, to the next upstream, up to three
attempts inside the 5 s deadline, so a dead primary costs a query 1.5 s rather
than a SERVFAIL. Three consecutive timeouts mark an upstream down for 30 s, and
new queries start on the next one. Upstream SERVFAIL is relayed as an answer.

Filtering is a three-stage chain — **allowlist → exact blocklist → suffix
blocklist** — with a three-valued verdict (`allow` / `block` / `pass`) so an
allowlist entry can override a block.

**Why shared state needs locks here:** `std.process.Init` hands us a
`std.Io.Threaded` whose async limit defaults to `cpu_count - 1`, so handlers run
on a real thread pool and two can be inside the same structure at the same
instant. `PendingTable` and the response cache are mutated for the whole process
lifetime by inserts, removes, and a sweeper's iterate-and-remove, so both take a
mutex.

The blocklists used to be the exception — write-once, read-many, fully built
before any coroutine spawned, so a pure read needed no synchronization at all.
**Periodic refresh (P2.2) ended that.** They are now an immutable `Snapshot` held
behind an `Io.RwLock`: a refresh builds a whole new generation off to the side
and swaps the pointer, rather than mutating sets whose keys are slices into a
body it would be reallocating underneath live readers.

The lock is there for the *freeing*, not the swapping. An atomic pointer swap is
easy; knowing when the last reader of the old generation has finished with it is
not, and the alternatives are leaking ~4 MB per refresh or freeing after a grace
period and calling a timing argument a proof. Taking the lock exclusively waits
for readers to drain, after which the replaced generation is reachable from
nothing and can be freed outright. Readers pay one uncontended compare-exchange
per query.

## Where it actually stands

Roughly **80%** of the way to "production-ready home sinkhole," with the caveat
that the expensive-to-reverse architectural decisions are the ones already made.
[`docs/progress.md`](docs/progress.md) has the weighted breakdown and what would
actually move it.

**The query datapath is complete and tested.** Header validation (QR, opcode,
QDCOUNT), QName case normalization, a choice of blocked answer per query type
(null IP, NODATA or NXDOMAIN), replies
verified against the question that provoked them, failover across upstreams in
priority order with SERVFAIL when every attempt times out,
and TC=1 rather than silent corruption when a reply overflows the receive buffer.
Every one of those is now asserted end to end against the running binary, not just
against the pure function behind it. `zig build test` runs **289 tests**: 227 unit
tests plus 62 integration cases.

**Responses are cached, with honest TTLs.** The compression → parsing → caching
chain is complete: pointer following (P3.1), the record walk (P3.2), and a
TTL-aware cache (P3.3) keyed on `(qname, qtype, qclass)`. A repeat query is
answered from memory in ~0 ms, and its TTLs are counted down by the entry's age
rather than replayed at full value — so a client is never told 300 seconds
remain on a record held for 250 (RFC 2181 §5.2). Negative answers are cached
per RFC 2308, and OPT is excluded from every TTL computation, since TYPE 41
reuses that field for flags rather than a duration.

> [!WARNING]
> **Serve your home network only, never the internet.** Queries awaiting upstream
> are capped (`VORTEX_MAX_PENDING`) and so are TCP connections
> (`VORTEX_MAX_TCP_CONNS`). By default Vortex answers only home-network addresses
> (`VORTEX_ALLOW_CLIENTS=local`), so a listener the internet can reach by accident,
> typically over IPv6, still answers no one there. It has no rate limiting, so
> do not widen the list to `any` or to public ranges: a resolver that answers the
> internet can be used for DNS amplification.

**The blocklists survive their sources.** A failed fetch is retried, then falls
back to an on-disk copy written on the last success; if even that is missing,
`VORTEX_BLOCKLIST_ON_FAILURE` decides between starting unfiltered and refusing to
start, defaulting to the former, loudly. Both lists are rebuilt on a timer —
daily by default — and a refresh that would empty a list which currently has
entries is refused rather than installed, because that is what a 200 OK serving
an error page looks like by the time it reaches the parser.

The gap is everything around the datapath: config reload, a metrics endpoint
and rate limiting. EDNS0 and TCP landed 2026-09-28; a systemd unit and IPv6 listening
(P2.6) on 2026-10-06; the client allowlist (P2.7), the blocked-answer choice
(P4.1), graceful shutdown with SIGHUP refresh (P2.4) and the per-query log (P2.3)
on 2026-11-22; upstream failover (P4.3) and local records (P4.4) on 2026-12-04. [`docs/next_steps.md`](docs/next_steps.md) is the full
prioritized board.

The testing gap that used to sit here is closed. The unit tests are all over
pure functions, which left `handleQuery`, `dispatcherLoop` and the ingress loop
with no runtime coverage at all — the two functions where this project's last two
real bugs lived. As of 2026-09-12 [`tests/`](tests/) spawns the real binary
against a scratch config and a fake upstream and drives it over UDP: 16 cases,
every one confirmed to fail when the behavior it covers is deliberately broken.

`zig build test` runs both suites (251 tests: 201 unit, 50 integration, the
integration cases over TCP as well as UDP, and over IPv6 and a dual-stack `::`
listener as well as IPv4); `zig build test-integration` runs
just the harness, and `-Dtest-filter=<substr>` narrows it to a single case.

What is *not* covered there is concurrency — every case is one query at a time —
which is the same gap P1.5 names above, and the harness is where a cap on
in-flight handlers would get asserted once one exists.

## Documentation

| Doc | What's in it |
|---|---|
| [next_steps.md](docs/next_steps.md) | The prioritized board: every open item, why it matters, and how it should be shaped |
| [changelog.md](docs/changelog.md) | Dated entries for everything that landed, and why it is shaped that way |
| [progress.md](docs/progress.md) | Completion assessment and what moves the number |
| [dns-message-format.md](docs/dns-message-format.md) | Wire format reference and error table |
| [upstream-design.md](docs/upstream-design.md) | Why the shared-socket + `PendingTable` architecture |
| [async-migration.md](docs/async-migration.md) | `std.Io` async patterns used here |
| [filter-design.md](docs/filter-design.md) | The `Filter`/`Chain` design the policy chain is converging on |
| [memory-review.md](docs/memory-review.md) | Closed record of one memory-bug review; 7 of 9 resolved |

## License

MIT — see [LICENSE](LICENSE).
