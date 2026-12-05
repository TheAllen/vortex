//! Runtime configuration, resolved once at startup.
//!
//! Values are resolved from three sources, **later sources win**:
//!
//!   1. the built-in `defaults` below,
//!   2. an environment file (`.env` by default, or `$VORTEX_ENV_FILE`),
//!   3. the real process environment.
//!
//! That ordering is the usual dotenv contract: the file supplies values for
//! things not already set, so `VORTEX_LISTEN_PORT=5355 ./vortex` overrides the
//! file without editing it. The file is loaded *into* the process environ map
//! rather than kept alongside it, so there is exactly one lookup path and the
//! precedence rule is enforced by construction — a key that already exists is
//! never overwritten. (Within the file itself that also means the first
//! occurrence of a duplicated key wins.)
//!
//! **Lifetime:** a `Settings`'s string fields either point at string literals
//! (defaults) or into the `Environ.Map` owned by `std.process.Init`, which
//! lives for the whole process. `Settings` therefore owns nothing and has no
//! `deinit` — but it must not outlive the map it was loaded from.
//!
//! Not yet covered here (see next_steps.md P2.1): CLI flags, timeouts, and
//! negative-cache TTL. Each is one field plus one line in
//! `fromEnviron` once the code it configures can accept a runtime value.
//! Fail-open-vs-closed used to be on that list; P2.2 built the consumer, and it
//! is `blocklist_on_failure` below.

const builtin = @import("builtin");
const std = @import("std");

const obs_log = @import("obs/log.zig");
const AllowedClients = @import("utils/allowed_clients.zig").AllowedClients;
const BlockResponse = @import("dns/blocked_response.zig").Strategy;
const UpstreamList = @import("utils/upstreams.zig").List;

const Environ = std.process.Environ;

/// Config diagnostics, scoped so an operator can filter them apart from the
/// datapath — and silenced under `zig build test`, because the validation tests
/// deliberately feed in bad values and Zig's test runner fails any test that
/// logs at `.err`. Only the logging is suppressed: the returned errors are
/// identical either way, and those are what the tests actually assert on.
///
/// P2.3 landed a runtime level, so `VORTEX_LOG_LEVEL=off` could in principle do
/// this job instead. It deliberately does not: that is one process-wide global,
/// and a test that set it would silence every *other* test running after it in
/// the same binary. A comptime swap of this one namespace is scoped to the file
/// that needs it and cannot leak.
const log = if (builtin.is_test) struct {
    fn err(comptime _: []const u8, _: anytype) void {}
    fn warn(comptime _: []const u8, _: anytype) void {}
    fn debug(comptime _: []const u8, _: anytype) void {}
} else std.log.scoped(.settings);

/// Where a blocklist's bytes come from: over the network, or off the disk.
///
/// Resolved from the variable's scheme rather than from a second variable, so
/// there is still exactly one setting per list and no "both set" case to define
/// a precedence rule for.
pub const Source = union(enum) {
    url: []const u8,
    path: []const u8,

    const file_scheme = "file://";

    /// `http://` or `https://` (case-insensitive) is a URL. `file://` is a path
    /// with the scheme stripped, so `file:///etc/hosts` is `/etc/hosts`.
    /// Everything else is a path.
    ///
    /// Deliberately total — there is no "invalid source" error. A typo'd
    /// `htps://example.com/hosts` becomes a path, and then fails at open time
    /// with that exact string in the message, which names the offending value
    /// just as loudly as a dedicated parse error would while keeping every
    /// unadorned relative path working.
    pub fn parse(raw: []const u8) Source {
        if (std.ascii.startsWithIgnoreCase(raw, "http://") or
            std.ascii.startsWithIgnoreCase(raw, "https://"))
        {
            return .{ .url = raw };
        }
        if (std.ascii.startsWithIgnoreCase(raw, file_scheme)) {
            return .{ .path = raw[file_scheme.len..] };
        }
        return .{ .path = raw };
    }
};

/// What to do when a blocklist cannot be obtained at all — neither fetched nor
/// recovered from the on-disk cache.
///
/// Neither answer is safe, which is why this is a setting rather than a default
/// somebody picked. Fail-closed means a transient outage at the list host takes
/// the whole network's DNS down. Fail-open means the resolver keeps working and
/// silently blocks nothing, which is the failure this project has already
/// rejected once — so `open` is loud: it logs at `.err`, and the refresher
/// retries on a much shorter interval until it has a list.
///
/// `open` is the default because a resolver that will not start is a worse
/// outage than a resolver that is not yet filtering, and because the on-disk
/// cache makes reaching this state at all uncommon.
pub const FailurePolicy = enum {
    /// Start (or keep running) with an empty blocklist.
    open,
    /// Refuse to start.
    closed,

    pub fn parse(raw: []const u8) ?FailurePolicy {
        return std.meta.stringToEnum(FailurePolicy, raw);
    }
};

pub const Settings = struct {
    /// Address and port the resolver listens on for client queries.
    listen_host: []const u8,
    listen_port: u16,

    /// Upstream resolvers queries are forwarded to, in priority order (P4.3);
    /// see [utils/upstreams.zig](utils/upstreams.zig). From
    /// `VORTEX_UPSTREAM_HOST`, a comma-separated list, with
    /// `VORTEX_UPSTREAM_PORT` as the port of every item that names none.
    upstreams: UpstreamList,

    /// Local address the shared upstream socket binds to. Port 0 means "let the
    /// OS pick an ephemeral port", which is what you want unless you are
    /// pinning a source port through a firewall rule.
    upstream_bind_host: []const u8,
    upstream_bind_port: u16,

    /// Exact-match blocklist (hosts format) and suffix/wildcard blocklist.
    /// Either may be a URL or a local file path; see `Source`.
    ///
    /// The suffix list must be **bare domains, one per line** — the format
    /// `SuffixBlockList.parseSuffixDomain` reads and `decide`'s parent-label
    /// walk matches against. A list whose entries carry a `*.` prefix parses
    /// without complaint and then matches nothing at all, which is the worst
    /// possible failure: a blocklist that loads clean and blocks zero domains.
    blocklist_source: Source,
    suffix_blocklist_source: Source,

    /// What to do when a list cannot be obtained at all; see `FailurePolicy`.
    blocklist_on_failure: FailurePolicy,

    /// Directory holding the on-disk copy of each fetched list, written on
    /// success and read when a fetch fails. Empty disables the cache, which
    /// gives back the pre-P2.2 behavior of depending on the network every run.
    ///
    /// Relative paths resolve against the working directory, like the `.env`
    /// file does — a service unit should set this to an absolute path under its
    /// own state directory.
    cache_dir: []const u8,

    /// How often to rebuild both lists from their sources, in seconds. 0
    /// disables refresh, which is what a `.path`-sourced development run wants.
    ///
    /// A list fetched at boot on a machine that stays up for months is a list
    /// that is months stale; this is the knob that stops that being the only
    /// mode. See `refresherLoop` in main.zig.
    blocklist_refresh_secs: usize,

    /// Diagnostic verbosity, and whether records render for a human or a
    /// parser. Applied by `obs_log.configure`; see [obs/log.zig](obs/log.zig).
    log_level: obs_log.Level,
    log_format: obs_log.Format,

    /// Hard cap on resident response-cache entries.
    ///
    /// A bound, not a tuning hint: without one the cache is an unbounded,
    /// network-fed allocation, since a flood of distinct names would grow it
    /// until the allocator failed. Keys are 258 bytes and `std.HashMap`
    /// reserves capacity in powers of two at 80% load, so 10k entries costs
    /// ~4.1 MB of key array whether or not it is full. Zero disables caching.
    cache_max_entries: usize,

    /// Worker threads available to per-query handlers, or null for the
    /// runtime's own default of one less than the CPU count.
    ///
    /// Past this many concurrent handlers, `std.Io.Threaded` does not queue the
    /// next one: it runs it inline on the ingress thread, which stops receiving
    /// until the handler returns. So this is the ceiling on handler parallelism,
    /// and 0 is a legal value meaning "handle every query on the ingress thread".
    ///
    /// The background loops are deliberately **not** counted here. They never
    /// return, so a slot one of them took would never come back; `main` adds
    /// their count on top of this before it spawns anything.
    handler_threads: ?usize,

    /// Hard cap on queries forwarded upstream and not yet answered or swept —
    /// the occupancy of `PendingTable`. Past it, a query that would go upstream
    /// is dropped without a reply; blocked names and cache hits never take a
    /// slot and are still answered.
    ///
    /// This, not the handler count, is what a flood grows: a handler returns
    /// right after the upstream send, but its entry lives until the reply or
    /// the 5 s sweep. Sized against a silent upstream, the default admits
    /// ~800 qps for the full deadline; against a healthy one it is far more.
    /// 1..65536 — the proxy ID is 16 bits, so the table cannot hold more.
    max_pending: usize,

    /// Concurrent TCP client connections (P3.6). 0 disables the TCP listener.
    ///
    /// A cap, because each connection is a thread for as long as its client
    /// keeps it open — see `ConnTable`. Past it, a new connection is closed on
    /// arrival. Disabling TCP also raises the EDNS size forwarded queries may
    /// advertise from 1232 back to 4096, since a truncated reply is only an
    /// honest answer when there is a TCP listener to retry against.
    max_tcp_conns: usize,

    /// Which clients are answered at all (P2.7); see
    /// [utils/allowed_clients.zig](utils/allowed_clients.zig). A datagram from
    /// anywhere else is dropped unanswered, and a TCP connection is closed
    /// before it takes a slot.
    ///
    /// Defaults to `local` (loopback, RFC 1918, link-local, CGNAT, ULA), so a
    /// listener that is reachable from the internet by accident, typically
    /// over IPv6, still answers no one there.
    allowed_clients: AllowedClients,

    /// How a blocked name is answered (P4.1); see `blocked_response.Strategy`.
    /// Defaults to `null_ip`: `0.0.0.0` / `::` for A / AAAA, NODATA otherwise.
    block_response: BlockResponse,

    /// Hosts-style file of names answered locally (P4.4), or null for none;
    /// see [dns/local_records.zig](dns/local_records.zig). Read at startup and
    /// again on SIGHUP. A file that cannot be read or parsed refuses to start.
    local_records: ?[]const u8,

    pub const defaults: Settings = .{
        .listen_host = "127.0.0.1",
        .listen_port = 5354,

        .upstreams = .one(.{ .ip4 = .{ .bytes = .{ 192, 168, 1, 1 }, .port = 53 } }),

        .upstream_bind_host = "0.0.0.0",
        .upstream_bind_port = 0,

        .blocklist_source = .{ .url = "https://raw.githubusercontent.com/StevenBlack/hosts/refs/heads/master/hosts" },
        // `domainswild2`, not `domainswild`: the `2` variant omits the `*.`
        // prefix, which is the only form this codebase can match. Replaced the
        // hagezi light list on 2026-08-10 after that entire GitHub *account*
        // disappeared — not just the file — leaving no successor to point at.
        .suffix_blocklist_source = .{ .url = "https://small.oisd.nl/domainswild2" },

        .blocklist_on_failure = .open,
        .cache_dir = ".vortex-cache",

        // Daily. These lists change on the order of days, and the upstream
        // hosts are shared infrastructure — a shorter interval spends their
        // bandwidth to learn nothing.
        .blocklist_refresh_secs = 24 * 60 * 60,

        // Tracks `std.log`'s build-mode default — debug under `Debug`, info
        // under the release modes — so adding this knob changes nothing for
        // anyone who does not set it.
        .log_level = obs_log.Level.fromStd(std.log.default_level),
        .log_format = .auto,

        // ~4.1 MB of key array at 80% load. Comfortable for a home network,
        // and well under the ~50k mark where the inline-key representation
        // stops being obviously the right trade.
        .cache_max_entries = 10_000,

        // The runtime's default, resolved against the CPU count at startup.
        .handler_threads = null,

        .max_pending = 4096,

        // Comfortably more than a home network's resolvers will hold open at
        // once — TCP is the fallback path for truncated answers, not the norm.
        .max_tcp_conns = 64,

        .allowed_clients = AllowedClients.local,

        .block_response = .null_ip,

        .local_records = null,
    };

    /// Environment file consulted when `VORTEX_ENV_FILE` is unset. Missing is
    /// not an error — running with no config file at all is a supported mode.
    pub const default_env_file = ".env";

    /// A config file this large is a mistake, not a config file.
    pub const max_env_file_bytes = 64 * 1024;

    /// Ceiling on a blocklist read from disk. Generous on purpose — the full
    /// StevenBlack `hosts` is ~3.5 MB — but the read has to be bounded, because
    /// the bytes are retained for the process lifetime (the set's keys are
    /// slices into them) and an unbounded read of whatever path an operator
    /// typed is an easy way to lose the machine to a fat-fingered `/dev/zero`.
    pub const max_blocklist_bytes = 32 * 1024 * 1024;

    pub const ParseError = error{
        /// A port variable was set to something that isn't a u16.
        InvalidPort,
        /// `VORTEX_LOG_LEVEL` was set to something that isn't a level.
        InvalidLogLevel,
        /// `VORTEX_LOG_FORMAT` was set to something that isn't a format.
        InvalidLogFormat,
        /// `VORTEX_CACHE_MAX_ENTRIES`, `VORTEX_BLOCKLIST_REFRESH_SECS`,
        /// `VORTEX_HANDLER_THREADS` or `VORTEX_MAX_TCP_CONNS` was set to
        /// something that isn't a count.
        InvalidCacheSize,
        /// `VORTEX_MAX_PENDING` was not a whole number in 1..65536.
        InvalidMaxPending,
        /// `VORTEX_BLOCKLIST_ON_FAILURE` was set to something that isn't a policy.
        InvalidFailurePolicy,
        /// `VORTEX_ALLOW_CLIENTS` had an item that isn't `local`, `any`, an
        /// address or `address/len`, held too many ranges, or held none.
        InvalidAllowClients,
        /// `VORTEX_BLOCK_RESPONSE` was not `null_ip`, `nodata` or `nxdomain`.
        InvalidBlockResponse,
        /// A variable that no longer exists under that name is still set. See
        /// `renamed`.
        RenamedSetting,
        /// `VORTEX_UPSTREAM_HOST` had an item that isn't an address or one with
        /// a port, held more than `max_upstreams`, or held none.
        InvalidUpstream,
    };

    /// Variables that were renamed, and what to say when one turns up.
    ///
    /// Ignoring a stale name would mean silently resolving the *default* while
    /// an operator's `.env` sits there plainly stating otherwise — the same
    /// class of failure as quietly listening on 5354 after a typo'd port, and
    /// worse here, because the value that gets ignored is a blocklist.
    const renamed = [_]struct { old: []const u8, new: []const u8 }{
        .{ .old = "VORTEX_BLOCKLIST_URL", .new = "VORTEX_BLOCKLIST_SOURCE" },
        .{ .old = "VORTEX_SUFFIX_BLOCKLIST_URL", .new = "VORTEX_SUFFIX_BLOCKLIST_SOURCE" },
    };

    /// Reads the environment file into `environ`, then resolves every field.
    ///
    /// `environ` is mutated (that is how precedence is enforced) and must be
    /// the process-wide map from `std.process.Init`. It is not threadsafe, so
    /// this has to run during startup, before any coroutine is spawned.
    pub fn load(io: std.Io, gpa: std.mem.Allocator, environ: *Environ.Map) !Settings {
        try loadEnvFile(io, gpa, environ);
        return fromEnviron(environ);
    }

    /// Pure: resolves fields from an already-populated map. Split out from
    /// `load` so it is testable without an `Io` or a file on disk.
    pub fn fromEnviron(environ: *const Environ.Map) ParseError!Settings {
        try checkRenamed(environ);
        return .{
            .listen_host = envStr(environ, "VORTEX_LISTEN_HOST", defaults.listen_host),
            .listen_port = try envPort(environ, "VORTEX_LISTEN_PORT", defaults.listen_port),

            .upstreams = try envUpstreams(environ),

            .upstream_bind_host = envStr(environ, "VORTEX_UPSTREAM_BIND_HOST", defaults.upstream_bind_host),
            .upstream_bind_port = try envPort(environ, "VORTEX_UPSTREAM_BIND_PORT", defaults.upstream_bind_port),

            .blocklist_source = envSource(environ, "VORTEX_BLOCKLIST_SOURCE", defaults.blocklist_source),
            .suffix_blocklist_source = envSource(environ, "VORTEX_SUFFIX_BLOCKLIST_SOURCE", defaults.suffix_blocklist_source),

            .blocklist_on_failure = try envEnum(
                FailurePolicy,
                environ,
                "VORTEX_BLOCKLIST_ON_FAILURE",
                defaults.blocklist_on_failure,
                error.InvalidFailurePolicy,
                "open or closed",
            ),
            .cache_dir = envStrAllowEmpty(environ, "VORTEX_CACHE_DIR", defaults.cache_dir),
            .blocklist_refresh_secs = try envCount(
                environ,
                "VORTEX_BLOCKLIST_REFRESH_SECS",
                defaults.blocklist_refresh_secs,
            ),

            .log_level = try envEnum(
                obs_log.Level,
                environ,
                "VORTEX_LOG_LEVEL",
                defaults.log_level,
                error.InvalidLogLevel,
                "off, error, warn, info, or debug",
            ),
            .log_format = try envEnum(
                obs_log.Format,
                environ,
                "VORTEX_LOG_FORMAT",
                defaults.log_format,
                error.InvalidLogFormat,
                "auto, logfmt, or text",
            ),
            .cache_max_entries = try envCount(
                environ,
                "VORTEX_CACHE_MAX_ENTRIES",
                defaults.cache_max_entries,
            ),
            .handler_threads = if (environ.get("VORTEX_HANDLER_THREADS")) |raw|
                if (raw.len == 0) defaults.handler_threads else try envCount(environ, "VORTEX_HANDLER_THREADS", 0)
            else
                defaults.handler_threads,
            .max_pending = try envMaxPending(environ),
            .max_tcp_conns = try envCount(environ, "VORTEX_MAX_TCP_CONNS", defaults.max_tcp_conns),
            .allowed_clients = try envAllowedClients(environ),
            .block_response = try envEnum(
                BlockResponse,
                environ,
                "VORTEX_BLOCK_RESPONSE",
                defaults.block_response,
                error.InvalidBlockResponse,
                "null_ip, nodata or nxdomain",
            ),
            .local_records = envOptStr(environ, "VORTEX_LOCAL_RECORDS"),
        };
    }

    /// Upper bound on `max_pending`: one entry per 16-bit proxy ID.
    pub const max_pending_limit: usize = std.math.maxInt(u16) + 1;

    /// `envCount` plus a range, and 0 is an error rather than "off": this is a
    /// safety bound, and a value that disabled it would be one typo away from
    /// the unbounded table it exists to prevent.
    fn envMaxPending(environ: *const Environ.Map) ParseError!usize {
        const key = "VORTEX_MAX_PENDING";
        const raw = environ.get(key) orelse return defaults.max_pending;
        if (raw.len == 0) return defaults.max_pending;
        const n = std.fmt.parseInt(usize, raw, 10) catch 0;
        if (n == 0 or n > max_pending_limit) {
            log.err("{s}: '{s}' is not a whole number in 1..{d}", .{ key, raw, max_pending_limit });
            return error.InvalidMaxPending;
        }
        return n;
    }

    /// Fail-loud like every other setting, and naming the one item at fault:
    /// a list that silently fell back to `local` would be fine, but one that
    /// fell back to *nothing* would lock every client out with no clue why.
    fn envAllowedClients(environ: *const Environ.Map) ParseError!AllowedClients {
        const key = "VORTEX_ALLOW_CLIENTS";
        const raw = environ.get(key) orelse return defaults.allowed_clients;
        if (raw.len == 0) return defaults.allowed_clients;
        var bad: []const u8 = raw;
        return AllowedClients.parse(raw, &bad) catch |err| {
            switch (err) {
                error.InvalidRange => log.err(
                    "{s}: '{s}' is not local, any, an address, or address/prefix-length",
                    .{ key, bad },
                ),
                error.TooManyRanges => log.err(
                    "{s}: more than {d} ranges (local counts as {d})",
                    .{ key, AllowedClients.max_ranges, AllowedClients.local_ranges.len },
                ),
                error.EmptyList => log.err("{s}: '{s}' lists no clients at all", .{ key, raw }),
            }
            return error.InvalidAllowClients;
        };
    }

    /// The default port applies to every item without its own, and is read
    /// first so a bad one is reported as itself. Fail-loud like the rest: an
    /// upstream list that quietly lost an item would fail over to nothing.
    fn envUpstreams(environ: *const Environ.Map) ParseError!UpstreamList {
        const default_port = try envPort(environ, "VORTEX_UPSTREAM_PORT", 53);
        const key = "VORTEX_UPSTREAM_HOST";
        const raw = environ.get(key) orelse "";
        if (raw.len == 0) {
            var list = defaults.upstreams;
            list.addrs[0].setPort(default_port);
            return list;
        }
        var bad: []const u8 = raw;
        return UpstreamList.parse(raw, default_port, &bad) catch |err| {
            switch (err) {
                error.InvalidUpstream => log.err(
                    "{s}: '{s}' is not an IP address, ipv4:port or [ipv6]:port",
                    .{ key, bad },
                ),
                error.TooManyUpstreams => log.err(
                    "{s}: more than {d} upstreams",
                    .{ key, @import("utils/upstreams.zig").max_upstreams },
                ),
                error.EmptyList => log.err("{s}: '{s}' lists no upstreams", .{ key, raw }),
            }
            return error.InvalidUpstream;
        };
    }

    /// Same fail-loud contract as `envPort`: silently falling back to the
    /// default because someone typed `10_000` is the config bug that costs an
    /// hour of wondering why memory looks wrong.
    fn envCount(environ: *const Environ.Map, key: []const u8, fallback: usize) ParseError!usize {
        const raw = environ.get(key) orelse return fallback;
        if (raw.len == 0) return fallback;
        return std.fmt.parseInt(usize, raw, 10) catch {
            log.err("{s}: '{s}' is not a whole number of entries", .{ key, raw });
            return error.InvalidCacheSize;
        };
    }

    /// Rejects a variable that is set under a name this build no longer reads.
    ///
    /// Runs from `fromEnviron` rather than `load` so it sits inside the pure,
    /// `Io`-free surface the tests already cover. An explicitly empty value is
    /// "unset" here, exactly as it is everywhere else in this file — it would
    /// have configured nothing under the old name either.
    fn checkRenamed(environ: *const Environ.Map) ParseError!void {
        for (renamed) |r| {
            const raw = environ.get(r.old) orelse continue;
            if (raw.len == 0) continue;
            log.err(
                "{s} was renamed to {s}, which also accepts a local file path; rename it and restart",
                .{ r.old, r.new },
            );
            return error.RenamedSetting;
        }
    }

    fn envSource(environ: *const Environ.Map, key: []const u8, fallback: Source) Source {
        const raw = environ.get(key) orelse return fallback;
        if (raw.len == 0) return fallback;
        return Source.parse(raw);
    }

    /// `envStr`, except that an explicitly empty value means the empty string
    /// rather than "unset".
    ///
    /// Only `VORTEX_CACHE_DIR` uses this, and it is the one variable where the
    /// distinction is meaningful: an empty *host* or *port* says nothing, but an
    /// empty *directory* says "nowhere", which is how the on-disk cache is
    /// turned off. Without this the setting would have no off switch at all —
    /// `VORTEX_CACHE_DIR=` would silently resolve back to the default path.
    fn envStrAllowEmpty(environ: *const Environ.Map, key: []const u8, fallback: []const u8) []const u8 {
        return environ.get(key) orelse fallback;
    }

    /// `envStr` for a setting that is off unless given: unset and empty are
    /// both null.
    fn envOptStr(environ: *const Environ.Map, key: []const u8) ?[]const u8 {
        const raw = environ.get(key) orelse return null;
        return if (raw.len == 0) null else raw;
    }

    fn envStr(environ: *const Environ.Map, key: []const u8, fallback: []const u8) []const u8 {
        const raw = environ.get(key) orelse return fallback;
        // An explicitly empty value means "unset", not "the empty string" —
        // otherwise `VORTEX_LISTEN_HOST=` produces a parse failure three call
        // frames away from the thing that caused it.
        if (raw.len == 0) return fallback;
        return raw;
    }

    /// A malformed port is fatal rather than silently falling back. Quietly
    /// listening on 5354 because someone typo'd `VORTEX_LISTEN_PORT=535e` is
    /// the kind of config bug that costs an hour to find.
    fn envPort(environ: *const Environ.Map, key: []const u8, fallback: u16) ParseError!u16 {
        const raw = environ.get(key) orelse return fallback;
        if (raw.len == 0) return fallback;
        return std.fmt.parseInt(u16, raw, 10) catch {
            log.err("{s}: '{s}' is not a port number (expected 0-65535)", .{ key, raw });
            return error.InvalidPort;
        };
    }

    /// Same fail-loud contract as `envPort`, for the enum-valued variables.
    ///
    /// `T` supplies its own `parse` rather than getting `std.meta.stringToEnum`
    /// applied here, so a type can accept aliases its tag names do not cover —
    /// `Level` takes both `warn` and `warning`.
    fn envEnum(
        comptime T: type,
        environ: *const Environ.Map,
        key: []const u8,
        fallback: T,
        comptime invalid: ParseError,
        comptime expected: []const u8,
    ) ParseError!T {
        const raw = environ.get(key) orelse return fallback;
        if (raw.len == 0) return fallback;
        return T.parse(raw) orelse {
            log.err("{s}: '{s}' is not valid (expected {s})", .{ key, raw, expected });
            return invalid;
        };
    }
};

/// Reads the env file and merges it into `environ`.
///
/// A missing *default* file is fine and silent. Anything else — an unreadable
/// file, or a missing file that was named explicitly via `VORTEX_ENV_FILE` — is
/// an error, because in those cases the operator asked for a config that could
/// not be delivered and starting with silent defaults would be worse.
fn loadEnvFile(io: std.Io, gpa: std.mem.Allocator, environ: *Environ.Map) !void {
    const explicit = environ.get("VORTEX_ENV_FILE");
    const path = explicit orelse Settings.default_env_file;

    const bytes = std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        gpa,
        .limited(Settings.max_env_file_bytes),
    ) catch |err| switch (err) {
        error.FileNotFound => {
            if (explicit != null) {
                log.err("VORTEX_ENV_FILE='{s}' does not exist", .{path});
                return err;
            }
            log.debug("no '{s}'; using process environment and defaults", .{path});
            return;
        },
        error.StreamTooLong => {
            log.err("'{s}' exceeds {d} bytes", .{ path, Settings.max_env_file_bytes });
            return err;
        },
        else => {
            log.err("cannot read '{s}': {s}", .{ path, @errorName(err) });
            return err;
        },
    };
    defer gpa.free(bytes);

    try parseEnvInto(environ, bytes, path);
}

/// Parses dotenv-style `KEY=value` lines and inserts those not already set.
///
/// Pure over the byte slice (plus the map it fills), so the whole grammar is
/// testable without touching a filesystem. Supported: blank lines, `#`
/// comments, an optional `export ` prefix, whitespace around `=`, and values
/// wrapped in matching single or double quotes. An unquoted value may carry a
/// trailing comment, which must be preceded by whitespace so that a `#` inside
/// a URL is not mistaken for one.
///
/// Deliberately *not* supported: backslash escapes and multi-line values. A
/// quoted value is taken literally. `path` is used only for diagnostics.
fn parseEnvInto(environ: *Environ.Map, bytes: []const u8, path: []const u8) !void {
    var line_no: usize = 0;
    var lines = std.mem.splitScalar(u8, bytes, '\n');

    while (lines.next()) |raw_line| {
        line_no += 1;
        var line = raw_line;

        // Tolerate CRLF files and a UTF-8 BOM on the first line; both are what
        // you get when a config is edited on Windows or exported from an editor
        // that helpfully adds one.
        if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
        if (line_no == 1 and std.mem.startsWith(u8, line, "\xEF\xBB\xBF")) line = line[3..];

        line = std.mem.trim(u8, line, " \t");
        if (line.len == 0 or line[0] == '#') continue;

        if (std.mem.startsWith(u8, line, "export ")) {
            line = std.mem.trimStart(u8, line["export ".len..], " \t");
        }

        const eq = std.mem.findScalar(u8, line, '=') orelse {
            log.warn("{s}:{d}: no '=' in '{s}', ignoring", .{ path, line_no, line });
            continue;
        };

        const key = std.mem.trim(u8, line[0..eq], " \t");
        if (!isValidKey(key)) {
            log.warn("{s}:{d}: '{s}' is not a valid variable name, ignoring", .{ path, line_no, key });
            continue;
        }

        const value = unquote(std.mem.trim(u8, line[eq + 1 ..], " \t"));

        // Already set — by the real environment, or by an earlier line. Leave
        // it: this is where the precedence rule is actually enforced.
        if (environ.get(key) != null) {
            log.debug("{s}:{d}: {s} already set, keeping existing value", .{ path, line_no, key });
            continue;
        }

        try environ.put(key, value);
    }
}

/// Env-var-shaped: a leading letter or underscore, then letters, digits, or
/// underscores. Stricter than `Environ.Map.validateKeyForPut` (which only bars
/// NUL and `=`) so that a mangled line is reported instead of silently
/// becoming a variable nothing will ever read.
fn isValidKey(key: []const u8) bool {
    if (key.len == 0) return false;
    if (!std.ascii.isAlphabetic(key[0]) and key[0] != '_') return false;
    for (key[1..]) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '_') return false;
    }
    return true;
}

/// Strips matching surrounding quotes, or a whitespace-preceded trailing
/// comment from an unquoted value.
fn unquote(raw: []const u8) []const u8 {
    if (raw.len >= 2) {
        const quote = raw[0];
        if ((quote == '"' or quote == '\'') and raw[raw.len - 1] == quote) {
            return raw[1 .. raw.len - 1];
        }
    }

    // Unquoted: ` #` or `\t#` begins a comment. Requiring the whitespace keeps
    // `...#fragment` inside a bare URL intact.
    var i: usize = 1;
    while (i < raw.len) : (i += 1) {
        if (raw[i] == '#' and (raw[i - 1] == ' ' or raw[i - 1] == '\t')) {
            return std.mem.trimEnd(u8, raw[0..i], " \t");
        }
    }
    return raw;
}

const testing = std.testing;

/// Builds an empty map, parses `src` into it, and hands both back to the test.
fn testMap(src: []const u8) !Environ.Map {
    var map = Environ.Map.init(testing.allocator);
    errdefer map.deinit();
    try parseEnvInto(&map, src, "test.env");
    return map;
}

test "parseEnvInto handles the dotenv grammar" {
    var map = try testMap(
        \\# a full-line comment
        \\
        \\VORTEX_LISTEN_HOST = "127.0.0.1"
        \\VORTEX_LISTEN_PORT=5354
        \\  export VORTEX_UPSTREAM_HOST='1.1.1.1'
        \\VORTEX_UPSTREAM_PORT = 53   # trailing comment
        \\VORTEX_BLOCKLIST_URL=https://example.com/hosts#fragment
    );
    defer map.deinit();

    // Quoted, unquoted, single-quoted, and `export `-prefixed all land the same.
    try testing.expectEqualStrings("127.0.0.1", map.get("VORTEX_LISTEN_HOST").?);
    try testing.expectEqualStrings("5354", map.get("VORTEX_LISTEN_PORT").?);
    try testing.expectEqualStrings("1.1.1.1", map.get("VORTEX_UPSTREAM_HOST").?);

    // A whitespace-preceded `#` is a comment...
    try testing.expectEqualStrings("53", map.get("VORTEX_UPSTREAM_PORT").?);
    // ...but one inside a URL is not.
    try testing.expectEqualStrings(
        "https://example.com/hosts#fragment",
        map.get("VORTEX_BLOCKLIST_URL").?,
    );
}

test "parseEnvInto never overwrites an existing value" {
    // The precedence rule: the real process environment wins over the file.
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();
    try map.put("VORTEX_LISTEN_PORT", "9999");

    try parseEnvInto(&map,
        \\VORTEX_LISTEN_PORT=5354
        \\VORTEX_UPSTREAM_PORT=53
        \\VORTEX_UPSTREAM_PORT=5300
    , "test.env");

    try testing.expectEqualStrings("9999", map.get("VORTEX_LISTEN_PORT").?);
    // Same rule applied within the file: first occurrence wins.
    try testing.expectEqualStrings("53", map.get("VORTEX_UPSTREAM_PORT").?);
}

test "parseEnvInto skips malformed lines and survives CRLF and a BOM" {
    var map = try testMap("\xEF\xBB\xBFVORTEX_LISTEN_PORT=5354\r\nnot a config line\r\n9BAD=x\r\n=novalue\r\nVORTEX_UPSTREAM_PORT=53\r\n");
    defer map.deinit();

    // The BOM must not end up glued to the first key.
    try testing.expectEqualStrings("5354", map.get("VORTEX_LISTEN_PORT").?);
    // A line with no `=`, a key starting with a digit, and an empty key are all
    // dropped rather than aborting the load...
    try testing.expect(map.get("9BAD") == null);
    // ...and parsing continues past them.
    try testing.expectEqualStrings("53", map.get("VORTEX_UPSTREAM_PORT").?);
}

test "fromEnviron falls back to defaults and rejects a bad port" {
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();

    // Empty map → every default, verbatim.
    try testing.expectEqualDeep(Settings.defaults, try Settings.fromEnviron(&map));

    // An explicitly empty value is treated as unset, not as an empty host.
    try map.put("VORTEX_LISTEN_HOST", "");
    try testing.expectEqualStrings(
        Settings.defaults.listen_host,
        (try Settings.fromEnviron(&map)).listen_host,
    );

    try map.put("VORTEX_LISTEN_HOST", "0.0.0.0");
    try map.put("VORTEX_LISTEN_PORT", "53");
    const cfg = try Settings.fromEnviron(&map);
    try testing.expectEqualStrings("0.0.0.0", cfg.listen_host);
    try testing.expectEqual(@as(u16, 53), cfg.listen_port);
    // Untouched keys still come from defaults.
    try testing.expect(cfg.upstreams.addrs[0].eql(&Settings.defaults.upstreams.addrs[0]));
    try testing.expectEqual(@as(u8, 1), cfg.upstreams.len);

    // A typo'd port is fatal, not silently defaulted.
    try map.put("VORTEX_LISTEN_PORT", "535e");
    try testing.expectError(error.InvalidPort, Settings.fromEnviron(&map));

    try map.put("VORTEX_LISTEN_PORT", "70000"); // > maxInt(u16)
    try testing.expectError(error.InvalidPort, Settings.fromEnviron(&map));
}

test "fromEnviron resolves the logging knobs and rejects bad values" {
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();

    // Unset means the bootstrap default, which tracks the build mode — so
    // adding these variables changed nothing for anyone who ignores them.
    const unset = try Settings.fromEnviron(&map);
    try testing.expectEqual(obs_log.Level.fromStd(std.log.default_level), unset.log_level);
    try testing.expectEqual(obs_log.Format.auto, unset.log_format);

    try map.put("VORTEX_LOG_LEVEL", "warning");
    try map.put("VORTEX_LOG_FORMAT", "logfmt");
    const cfg = try Settings.fromEnviron(&map);
    try testing.expectEqual(obs_log.Level.warn, cfg.log_level);
    try testing.expectEqual(obs_log.Format.logfmt, cfg.log_format);

    // Empty is "unset", consistent with every other variable here.
    try map.put("VORTEX_LOG_LEVEL", "");
    try testing.expectEqual(
        obs_log.Level.fromStd(std.log.default_level),
        (try Settings.fromEnviron(&map)).log_level,
    );

    // Same fail-loud contract as a typo'd port: starting up at a level nobody
    // asked for is exactly as silent a failure as listening on the wrong port,
    // and here it could mean an operator believes they disabled query logging
    // when they did not.
    try map.put("VORTEX_LOG_LEVEL", "verbose");
    try testing.expectError(error.InvalidLogLevel, Settings.fromEnviron(&map));

    try map.put("VORTEX_LOG_LEVEL", "info");
    try map.put("VORTEX_LOG_FORMAT", "json");
    try testing.expectError(error.InvalidLogFormat, Settings.fromEnviron(&map));
}

test "Source.parse separates a URL from a path" {
    // Both schemes we actually fetch over, and the value is passed through
    // whole — a truncated URL would still be a `.url`, so assert the payload.
    try testing.expectEqualDeep(
        Source{ .url = "https://example.com/hosts" },
        Source.parse("https://example.com/hosts"),
    );
    try testing.expectEqualDeep(
        Source{ .url = "http://example.com/hosts" },
        Source.parse("http://example.com/hosts"),
    );
    // A scheme is case-insensitive per RFC 3986 §3.1, and an operator who
    // pastes one from a document that capitalized it should not silently get a
    // filesystem read of the string "HTTPS://...".
    try testing.expectEqualDeep(
        Source{ .url = "HTTPS://example.com/hosts" },
        Source.parse("HTTPS://example.com/hosts"),
    );

    // `file://` is stripped, so the third slash of `file:///abs` is the leading
    // slash of the absolute path — off by one here means opening `/abs`'s
    // parent, or nothing at all.
    try testing.expectEqualDeep(
        Source{ .path = "/etc/vortex/hosts" },
        Source.parse("file:///etc/vortex/hosts"),
    );

    // Bare paths, relative and absolute, need no scheme at all.
    try testing.expectEqualDeep(
        Source{ .path = "./testdata/blocklist.hosts" },
        Source.parse("./testdata/blocklist.hosts"),
    );
    try testing.expectEqualDeep(
        Source{ .path = "/etc/vortex/hosts" },
        Source.parse("/etc/vortex/hosts"),
    );

    // A typo'd scheme is a path, not an error — and fails at open time naming
    // the whole string, which is the point of not adding a parse error here.
    try testing.expectEqualDeep(
        Source{ .path = "htps://example.com/hosts" },
        Source.parse("htps://example.com/hosts"),
    );
}

test "fromEnviron resolves both blocklist sources" {
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();

    // Unset means the built-in URLs, unchanged by this feature.
    const unset = try Settings.fromEnviron(&map);
    try testing.expectEqualDeep(Settings.defaults.blocklist_source, unset.blocklist_source);
    try testing.expectEqualDeep(Settings.defaults.suffix_blocklist_source, unset.suffix_blocklist_source);

    // The two lists resolve independently: one off disk, one over the network.
    // The integration harness leans on the disk half of this for both lists —
    // see tests/harness.zig.
    try map.put("VORTEX_BLOCKLIST_SOURCE", "./testdata/blocklist.hosts");
    try map.put("VORTEX_SUFFIX_BLOCKLIST_SOURCE", "https://example.com/wild");
    const cfg = try Settings.fromEnviron(&map);
    try testing.expectEqualDeep(Source{ .path = "./testdata/blocklist.hosts" }, cfg.blocklist_source);
    try testing.expectEqualDeep(Source{ .url = "https://example.com/wild" }, cfg.suffix_blocklist_source);

    // Empty is "unset", consistent with every other variable here.
    try map.put("VORTEX_BLOCKLIST_SOURCE", "");
    try testing.expectEqualDeep(
        Settings.defaults.blocklist_source,
        (try Settings.fromEnviron(&map)).blocklist_source,
    );
}

test "fromEnviron resolves handler_threads, keeping 0 distinct from unset" {
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();

    // Unset and explicitly empty both mean "the runtime's default".
    try testing.expectEqual(@as(?usize, null), (try Settings.fromEnviron(&map)).handler_threads);
    try map.put("VORTEX_HANDLER_THREADS", "");
    try testing.expectEqual(@as(?usize, null), (try Settings.fromEnviron(&map)).handler_threads);

    // 0 is a real setting — every handler inline on the ingress thread — and
    // must not collapse into the default the way an empty value does.
    try map.put("VORTEX_HANDLER_THREADS", "0");
    try testing.expectEqual(@as(?usize, 0), (try Settings.fromEnviron(&map)).handler_threads);

    try map.put("VORTEX_HANDLER_THREADS", "6");
    try testing.expectEqual(@as(?usize, 6), (try Settings.fromEnviron(&map)).handler_threads);

    try map.put("VORTEX_HANDLER_THREADS", "four");
    try testing.expectError(error.InvalidCacheSize, Settings.fromEnviron(&map));
}

test "fromEnviron bounds max_pending to the proxy ID space" {
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();

    try testing.expectEqual(@as(usize, 4096), (try Settings.fromEnviron(&map)).max_pending);

    // Both ends of the range are accepted, exactly.
    try map.put("VORTEX_MAX_PENDING", "1");
    try testing.expectEqual(@as(usize, 1), (try Settings.fromEnviron(&map)).max_pending);
    try map.put("VORTEX_MAX_PENDING", "65536");
    try testing.expectEqual(@as(usize, 65536), (try Settings.fromEnviron(&map)).max_pending);

    // 0 is not "unlimited", one past the ID space cannot be honoured, and a
    // non-number is not silently the default.
    for ([_][]const u8{ "0", "65537", "4k" }) |bad| {
        try map.put("VORTEX_MAX_PENDING", bad);
        try testing.expectError(error.InvalidMaxPending, Settings.fromEnviron(&map));
    }
}

test "fromEnviron reads max_tcp_conns, with 0 meaning no TCP listener" {
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();

    try testing.expectEqual(@as(usize, 64), (try Settings.fromEnviron(&map)).max_tcp_conns);
    try map.put("VORTEX_MAX_TCP_CONNS", "0");
    try testing.expectEqual(@as(usize, 0), (try Settings.fromEnviron(&map)).max_tcp_conns);
    try map.put("VORTEX_MAX_TCP_CONNS", "lots");
    try testing.expectError(error.InvalidCacheSize, Settings.fromEnviron(&map));
}

test "fromEnviron rejects the pre-rename blocklist variables" {
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();

    // A `.env` written before the rename would otherwise resolve to the default
    // URL while stating something else on the page — so this is fatal, not a
    // warning. Each name is checked separately: a loop that returned after the
    // first would leave the second unguarded.
    try map.put("VORTEX_BLOCKLIST_URL", "https://example.com/hosts");
    try testing.expectError(error.RenamedSetting, Settings.fromEnviron(&map));

    try map.put("VORTEX_BLOCKLIST_URL", "");
    try map.put("VORTEX_SUFFIX_BLOCKLIST_URL", "https://example.com/wild");
    try testing.expectError(error.RenamedSetting, Settings.fromEnviron(&map));

    // An explicitly empty stale name configured nothing under the old name
    // either, so it is "unset" rather than a migration failure — and with both
    // empty the load succeeds.
    try map.put("VORTEX_SUFFIX_BLOCKLIST_URL", "");
    _ = try Settings.fromEnviron(&map);
}

test "fromEnviron reads allowed_clients, defaulting to local" {
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();
    const ip = std.Io.net.IpAddress;

    // Unset and explicitly empty both mean the default.
    const unset = (try Settings.fromEnviron(&map)).allowed_clients;
    try testing.expect(unset.allows(try ip.parse("192.168.1.2", 0)));
    try testing.expect(!unset.allows(try ip.parse("1.1.1.1", 0)));
    try map.put("VORTEX_ALLOW_CLIENTS", "");
    try testing.expect(!(try Settings.fromEnviron(&map)).allowed_clients.allows(try ip.parse("1.1.1.1", 0)));

    try map.put("VORTEX_ALLOW_CLIENTS", "10.0.0.0/8");
    const custom = (try Settings.fromEnviron(&map)).allowed_clients;
    try testing.expect(custom.allows(try ip.parse("10.1.1.1", 0)));
    try testing.expect(!custom.allows(try ip.parse("192.168.1.2", 0)));

    try map.put("VORTEX_ALLOW_CLIENTS", "local,10.0.0.0/40");
    try testing.expectError(error.InvalidAllowClients, Settings.fromEnviron(&map));
    try map.put("VORTEX_ALLOW_CLIENTS", ",");
    try testing.expectError(error.InvalidAllowClients, Settings.fromEnviron(&map));
}

test "fromEnviron reads block_response, defaulting to null_ip" {
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();

    try testing.expectEqual(BlockResponse.null_ip, (try Settings.fromEnviron(&map)).block_response);
    try map.put("VORTEX_BLOCK_RESPONSE", "nxdomain");
    try testing.expectEqual(BlockResponse.nxdomain, (try Settings.fromEnviron(&map)).block_response);
    try map.put("VORTEX_BLOCK_RESPONSE", "nodata");
    try testing.expectEqual(BlockResponse.nodata, (try Settings.fromEnviron(&map)).block_response);

    // A typo is a startup error, never a silent fall back to the default.
    try map.put("VORTEX_BLOCK_RESPONSE", "0.0.0.0");
    try testing.expectError(error.InvalidBlockResponse, Settings.fromEnviron(&map));
}

test "fromEnviron reads local_records: unset and empty are both off" {
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();

    try testing.expectEqual(@as(?[]const u8, null), (try Settings.fromEnviron(&map)).local_records);
    try map.put("VORTEX_LOCAL_RECORDS", "");
    try testing.expectEqual(@as(?[]const u8, null), (try Settings.fromEnviron(&map)).local_records);
    try map.put("VORTEX_LOCAL_RECORDS", "/etc/vortex/local.hosts");
    try testing.expectEqualStrings("/etc/vortex/local.hosts", (try Settings.fromEnviron(&map)).local_records.?);
}

test "fromEnviron reads the upstream list, with UPSTREAM_PORT as the default port" {
    var map = Environ.Map.init(testing.allocator);
    defer map.deinit();

    // A single host, as every pre-P4.3 config has, means what it always did.
    try map.put("VORTEX_UPSTREAM_HOST", "1.1.1.1");
    try map.put("VORTEX_UPSTREAM_PORT", "5300");
    var cfg = try Settings.fromEnviron(&map);
    try testing.expectEqual(@as(u8, 1), cfg.upstreams.len);
    try testing.expectEqual(@as(u16, 5300), cfg.upstreams.addrs[0].getPort());

    // The port applies to the default host too.
    try map.put("VORTEX_UPSTREAM_HOST", "");
    cfg = try Settings.fromEnviron(&map);
    try testing.expectEqual(@as(u16, 5300), cfg.upstreams.addrs[0].getPort());
    try testing.expect(cfg.upstreams.addrs[0] == .ip4);

    // A list, where only items without a port of their own take the default.
    try map.put("VORTEX_UPSTREAM_HOST", "192.168.1.1, 9.9.9.9:53");
    cfg = try Settings.fromEnviron(&map);
    try testing.expectEqual(@as(u8, 2), cfg.upstreams.len);
    try testing.expectEqual(@as(u16, 5300), cfg.upstreams.addrs[0].getPort());
    try testing.expectEqual(@as(u16, 53), cfg.upstreams.addrs[1].getPort());

    // A hostname is not an address: refused, not dropped from the list.
    try map.put("VORTEX_UPSTREAM_HOST", "192.168.1.1,dns.quad9.net");
    try testing.expectError(error.InvalidUpstream, Settings.fromEnviron(&map));
    try map.put("VORTEX_UPSTREAM_HOST", ",");
    try testing.expectError(error.InvalidUpstream, Settings.fromEnviron(&map));
}

// One line of guard per container. `refAllDecls` is shallow and 0.16.0 has no
// recursive variant, so a type that is not named here has its methods left
// unanalysed — see resource_record.zig, where exactly that let a `pub fn` ship
// broken through four merged PRs and CI.
test "refAllDecls" {
    testing.refAllDecls(@This());
    testing.refAllDecls(Settings);
    testing.refAllDecls(Source);
}
