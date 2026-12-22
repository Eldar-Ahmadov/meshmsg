# Operations and security

## Trust and privacy model

An invite is effectively a topic-access capability. Anyone who obtains it can join the topic, read plaintext broadcast messages and attachment offers, and send signed broadcasts. Broadcasts and attachment offers remain topic-wide plaintext, but their wire format changed incompatibly to the topic-bound V3 envelope and `/meshmsg/broadcast-gossip/3`; do not mistake the private-send feature for encryption of the topic-wide swarm.

`meshmsg send --to` uses a separate authenticated, encrypted Iroh transport. Its signed request binds the sender key, recipient key, topic, message ID, timestamp, and body. This protects the private body from other topic participants while it travels between the two daemons. It does not protect either endpoint: the sender and recipient processes, machine operators, and owner-only local `listen`/`chat` subscribers can access the plaintext. Network infrastructure can still observe connection metadata. There is no human-friendly key verification, account identity, access revocation, key rotation, multi-device identity, or group-private messaging. Private mode covers text only; attachments retain their existing topic-wide offer and reusable-capability model.

Direct protocol v2 (`/meshmsg/direct/2`) returns one of four signed results. `Accepted` means the recipient recorded a content-bound ID and placed the body into its volatile delivery queue. `DuplicateAccepted` means an exact replay found that record and was not delivered again. Neither result proves that a subscriber read the body or that the body survives process failure. `Conflict` means the same sender/ID is bound to different signed content. `Busy` means bounded capacity rejected a new ID before recording it. Older recipients may still answer with the retired `Unavailable` or `DeliveryOutcomeUnknown` results; a current sender cannot decode them and reports `private_send_failed` with an unknown outcome.

Replay suppression is memory-only. The recipient keeps `(sender, message_id, fingerprint, expires_at)` for 630 seconds (twice the five-minute acceptance window plus 30 seconds) and forgets all of it when it restarts; a same-ID retry arriving after a recipient restart is delivered again as a new message. Only the authenticated sender can replay its own message, because the TLS peer must equal the signed sender. The fingerprint is SHA-256 with an explicit domain and binds sender, recipient, topic, message ID, and body. It intentionally excludes the generated timestamp so an identical caller operation can be reconstructed after sender restart.

Live replay IDs are never evicted before they expire. Capacity is 8,192 IDs globally and 512 per signed sender. New IDs are token-bucket limited to 128/second with burst 256 globally and 8/second with burst 16 per sender. Rate, quota, or volatile delivery-queue pressure returns signed `Busy`. Exact duplicates and conflicts are classified before those limits. Rotating identities can still share/exhaust the global budget, so this is bounded resource isolation rather than Sybil resistance. Private messages still have no history, offline inbox, store-and-forward, or durable body recovery.

### Daemon output

The daemon does not mirror protocol events to process stdout. `--json` does not change daemon output into an NDJSON event stream: clients consume the authenticated, bounded subscription through `meshmsg listen` (or another `subscribe` IPC client). The daemon writes one startup line to stderr after networking and local IPC are ready, and top-level fatal startup/runtime errors also use stderr.

There is no process-wide diagnostic queue, terminal-writer thread, output telemetry, or custom panic hook. Routine malformed traffic and background-task failures do not become terminal output. One-shot commands and streaming clients use ordinary stdout for their documented results; one-shot human errors use stderr and one-shot JSON errors remain a single canonical stdout object. Daemon shutdown remains nonblocking because it has no event-output queue to drain; IPC admission is still closed and bounded client tasks are drained or aborted before network teardown.

### Aliases and presence

Aliases are convenience labels, not identities or access-control names. Presence records are signed by their advertised peer key and bound to the topic, but any invite holder can advertise any valid alias. A malicious or accidental duplicate makes alias resolution fail closed at that moment; it can deny use of that alias but cannot make meshmsg choose between simultaneous claimants. Alias bindings are not pinned, however. If a claimant disappears or its presence expires, a later send can resolve the same alias to a different sole claimant without confirmation. For identity- or continuity-sensitive communication, verify the canonical full public key out of band and address it directly.

By default, `init` and `join` persist and advertise the machine's lowercased short hostname. This can reveal a person's name, employer naming scheme, device role, or other sensitive inventory data. `--no-default-alias` prevents capture and advertising; `meshmsg alias clear` persistently opts an existing state out. Disabling the alias does not disable signed presence or direct sends by public key.

Broadcast envelope V3 signs its domain, version, configured topic, sender, random 128-bit message ID, timestamp, kind, and body. Receivers accept timestamps from five minutes in the past through 60 seconds in the future. Accepted `(sender, message_id)` pairs are stored exactly—not probabilistically—in one-minute in-memory buckets. A particular ID is retained for approximately 360–420 seconds depending on its insertion offset within the bucket. At the tight boundary—a maximum-future-skew message inserted in the bucket's final millisecond—the ID remains present through its final inclusive freshness millisecond, and the bucket expires one millisecond later when that message first becomes stale. Thus every accepted ID is replay-rejected for its entire possible freshness lifetime, although older-timestamp messages can remain recorded after they become stale. No still-live ID is evicted.

Before envelope deserialization or signature verification, the daemon charges a dedicated authenticated-hop verification-attempt bucket: 500 frames/second with a 1,000-frame burst per source and 1,500/second with a 3,000-frame global burst. It additionally charges the encoded frame length against 4 MiB/second with an 8 MiB burst per source and 16 MiB/second with a 32 MiB global burst. Checked byte accounting rejects zero or unrepresentable lengths. It tracks at most 128 recently active transport sources for 60 seconds. These count and byte budgets bound malformed-input work and the bandwidth that can proceed to accepted fanout. The post-verification admission budgets described below are consumed only after signature, complete semantics, timestamp freshness, and exact replay checks succeed. Malformed, stale, future, exact-replay, and overloaded remote frames therefore pay the applicable bounded verification work but cannot consume admission tokens needed by a corrected retry or unrelated valid frame. They are dropped silently: no subscriber event, suppression count, or daemon stdout record is produced.

After verification, admission is additionally limited to 100 messages/second with a 200-message burst per signed sender and 1,000 messages/second with a 2,000-message global burst. At most 4,096 signed-sender states, 42,200 live IDs per signed sender (`200 + 100 × 420 seconds`), and 422,000 live IDs globally (`2,000 + 1,000 × 420 seconds`) are retained. Each authenticated immediate transport source is additionally limited to 256 simultaneous signed sender keys and 211,000 live IDs (`1,000 + 500 × 420 seconds`), across at most 128 replay-source states. These quotas are derived from token-bucket bursts/rates and the maximum bucket lifetime. A duplicate is rejected before post-verification rate checks; traffic beyond any rate, sender/source count, or exact-ID capacity is rejected rather than displacing accepted IDs.

The transport source is the authenticated peer that delivered this Gossip hop, not necessarily the envelope's original signer. Binding rotating signed keys to that hop prevents one connected peer from consuming all 4,096 signed-sender slots, but Gossip forwarding can aggregate honest authors behind one hop and the same attacker can use multiple authenticated peers or paths. Per-source controls can therefore throttle aggregate forwarded traffic and cannot provide global Sybil resistance; all sources also share the global safety limits. Replay state is in memory, so restarting the daemon clears it; timestamp freshness still prevents indefinite replay. The separate V3 Gossip ALPN prevents legacy unbound envelopes from entering this receive path.

Signed presence is control-plane discovery on a derived Gossip topic. It exposes the alias (when enabled), peer public key, timestamp, and at most 8 Iroh endpoint addresses to topic participants. Records refresh about every 30 seconds and carry a nominal 150-second lifetime; the bounded 60-second future clock skew can affect the observed expiry, so disappearance and alias changes are not immediate. Presence proves that a key signed a claim, not that the alias is truthful, a human is present, or the endpoint is currently reachable.

Dynamic presence tracks at most 1024 identities, including short-lived replay watermarks. Expired entries are removed by a 15-second maintenance timer even without client traffic or status requests; once full, the directory rejects new identities deterministically while still allowing newer records for tracked identities. A newer record replaces that identity's complete presence address snapshot instead of merging rotating addresses. Expiry removes only the dedicated presence lookup entry: invite/bootstrap and attachment-ticket routes use a separate Iroh lookup, and the bounded invite pins remain available for full-key resolution. Incoming presence processing is additionally limited per authenticated Gossip transport hop (not by the freely chosen signed sender identity); excess records are dropped and can be learned from a later periodic presence announcement.

Daemon logs suppress incoming broadcast and private message bodies, recording metadata and byte counts. Owner-only local subscribers still receive complete bodies. Log suppression is operational hygiene, not a privacy boundary against the machine operator.

## Interfaces

meshmsg has no built-in web UI or HTTP bridge. Owner-only local IPC remains available to the CLI.

## Daemon behavior

The foreground daemon:

- holds an exclusive lock for state and identity;
- publishes its endpoint only after it is online;
- emits bounded signed presence on a separate derived Gossip topic;
- accepts bounded authenticated direct-message connections with limited concurrency and replay state;
- transactionally replaces identity and configuration;
- restricts the Linux state directory to `0700` and socket to `0600`;
- uses a protected owner/System/Administrators named-pipe ACL on Windows;
- authenticates the connected pipe server's process owner on Windows;
- removes stale Unix sockets safely;
- bounds IPC frames, subscriber queues, and all local IPC connections to 64;
- acquires connection capacity immediately after platform accept/authentication and before peer cleanup, snapshot construction, event subscription, or other per-client preparation;
- requires the first complete IPC frame within eight seconds, rejects excess connections with `ipc_capacity`, and bounds blocked response writes;
- applies 10-second ordinary-command, 30-second listing, 35-second private-send, and 60-minute-plus-10-second attachment IPC deadlines;
- serves persistent attachments on the same endpoint and router as Gossip;
- tracks local client tasks and attachment tasks, closes admission, drains clients briefly, and then aborts remaining work at shutdown;
- reports local and Gossip receiver lag;
- retries bootstrap peers after connectivity loss, and joins a Gossip swarm it is not joined to through its neighbors in the other swarm and recently heard directory peers;
- re-dials a bootstrap peer whose signed presence it has not received for 65 to 75 seconds, with waits growing from 30 seconds to 10 minutes while it stays silent (a peer gone for good costs about 18 dials in its first hour and 6 an hour after that), so that a restarted bootstrap peer is reached again; a correctly signed record refused only for its timestamp counts as hearing the peer, so a bootstrap peer whose clock is wrong causes no re-dials while its records keep getting newer; one whose clock was ahead and was then corrected is re-dialed on that schedule, while listed as online, until real time passes its old timestamps;
- suppresses incoming message bodies in unattended logs;
- shuts down on `meshmsg stop`, Ctrl-C, SIGINT, or SIGTERM.

Broadcast application envelopes are limited to exactly 65,536 serialized bytes. Text bodies must be nonempty and are limited to 65,358 UTF-8 bytes for local production, remote acceptance, typed IPC, CLI input, and subscription output. The 178-byte reserve is the measured and boundary-tested worst-case EnvelopeV3 postcard metadata/signature overhead, including maximum-width timestamp and body-length varints; a 65,359-byte worst-case body produces exactly 65,537 bytes and is rejected. Each complete envelope is one Iroh Gossip application message. Iroh `max_message_size` is 66,048 bytes: the exact 65,536-byte application bound plus 512 bytes, which conservatively exceeds the 42 bytes of per-message framing that iroh-gossip 0.103 adds to a 65,536-byte payload while remaining an explicit finite transport bound. Iroh may cache and forward an item before meshmsg validates its signature, topic, body, timestamp, or replay identity. This pre-validation cache/fanout tradeoff is explicitly accepted for the invite-controlled swarm in favor of a single-message transport. Once delivered to meshmsg, authenticated-source byte/count budgets run before decoding, and no replay admission or local subscriber fanout occurs until complete signature, topic, body, attachment, and freshness validation succeeds. The 64-entry subscriber ring therefore retains less than 4 MiB of broadcast body bytes (plus fixed typed-event metadata) before reporting lag. Invalid local bodies are rejected before operation-cache, wire, and message-event side effects; invalid signed remote text or attachment semantics are rejected before replay/rate admission and fanout, while still paying the separate pre-verification attempt bound. Private bodies share the 65,358 UTF-8 byte limit, carried in a direct protocol frame bounded to the body maximum plus 2 KiB. Incoming private acceptance uses bounded connection and volatile delivery queues plus in-memory replay rate and quota limits, and can return a signed `Busy` rejection under load. The resulting local `private_recipient_busy` failure is terminal and cached for that operation ID; after load subsides, a fresh attempt uses a new operation ID. A local `command_timeout` means the daemon released that IPC connection, not necessarily that already-submitted work was cancelled; for mutating commands the outcome may be unknown. Stop is stricter: the daemon reserves bounded command-queue capacity and submits the stop command before returning the unit `stopping` acknowledgement; queue timeout or closure returns an error with `outcome:"not_started"` and never a false success.

State uses schema-versioned `config.json` as the commit record and immutable identity generations. Alias state is stored separately in versioned `alias.json` inside the state directory and is read when the daemon starts, so changes require a stopped daemon and restart. `doctor` rejects a missing, oversized, corrupt, unknown-version, or mismatched selected key. Unselected generations left by interrupted forced replacement are harmless. Persistent reads share one no-follow/reparse-rejecting, regular-file, same-handle metadata-preflight and streaming-limit implementation; a file that grows after inspection is still stopped at limit plus one without growing the destination buffer past the configured logical bound. Optional state is absent only when this open reports a genuine missing directory entry. Dangling links and other redirected entries fail closed. Non-forced initialization syncs a complete temporary config and atomically links it into the previously absent `config.json` name without replacement; a concurrently appearing file, directory, symlink, or Windows reparse point wins and causes `state already exists` without being modified. Forced initialization retains atomic replacement semantics.

### Persistent-state inventory

| State | Maximum read | Version/recovery |
|---|---:|---|
| `config.json` | 64 KiB | Top-level `schema_version: 1` is required; missing, unknown, and future versions fail closed. |
| `.secret-<generation>.key` | 256 bytes | Identity binding version 1; exactly one canonical 32-byte hexadecimal key after surrounding whitespace. |
| `alias.json` | 4 KiB | Version 1 with a matching identity binding is required; absence and unknown versions fail closed. |
| `attachment-retention-v1.json` | 8 MiB and 8,192 entries | Schema version 1. Absence initializes an empty index only when no managed attachment pins exist; managed pins without the index fail closed. A valid current index is reconciled against authoritative pins. |

Lock and socket files are never loaded as structured state. Attachment payloads and the Iroh blob database are streamed or accessed through Iroh rather than whole-file state reads.

**Breaking local-state change:** pre-current local formats are no longer imported. An unversioned v0 `config.json` and a missing or unbound `alias.json` now stop startup/diagnosis instead of being upgraded or interpreted as an alias opt-out. Obsolete `direct-replay-v1-*.json` and `direct-replay-v2-*` files are ignored and are not renamed, backed up, or deleted. Existing `config.json.v0.bak` files are likewise unused and left untouched. A missing attachment retention index is accepted only for a fresh store with no managed pins; if managed pins already exist, startup fails with instructions to restore the current index or remove the pins using a compatible older daemon instead of inventing creation timestamps. Upgrade through an intermediate release first if old local state must be retained. EnvelopeV3 and `/meshmsg/broadcast-gossip/3` remain hard broadcast compatibility breaks. Local IPC protocol v5 is a separate hard break; the [contract](contracts.md#compatibility-and-migration) lists what v4 and v5 each removed. Older local clients and daemons are rejected without fallback, so reinstall and restart every client and daemon together. V2 broadcasts and signed attachment tokens likewise remain rejected. Current broadcasts are uniformly limited to 65,358 bytes.

During startup, after validating the attachment index and scanning the managed tags, the daemon removes pins whose blobs are confirmed incomplete or missing. It logs a warning, reconciles the index, and continues startup. Complete pins are preserved. A removed incoming pin can be recreated by downloading the original offer again if the provider still serves it. Store query or repair errors still stop startup.

Current-format corruption still fails closed. Version probes decode unsigned 64-bit values before schema-specific narrow fields, so future values such as 256 are unsupported rather than misclassified as parse failures. The attachment index uses a bounded visitor that rejects an extra entry or an overlong tag key before growing the retained collection. Before serde decoding, an allocation-free lexical pass incrementally counts every JSON string's decoded UTF-8 length, including backslash escapes, Unicode escapes, and surrogate pairs, so escaped amplification cannot create unbounded parser scratch before those field-specific checks. Persistent-state diagnostics name the state class and error category (missing, too large, I/O, parse, corruption, or unsupported version); public JSON errors remain canonical and do not expose local paths, key material, or message bodies. These checks prevent pathname races from producing false persistence success, but they are not isolation from another process with the same account's state-directory access: such a process can still cause fail-closed unavailability, and direct in-place tampering is detected on load by strict parsing rather than prevented as an authorization boundary.

## Windows

Windows supports the same commands. Keep `meshmsg daemon` running in a dedicated PowerShell window.

The default state directory inherits the current user's `%LOCALAPPDATA%` ACL. If `--state-dir` points elsewhere, restrict it to the intended account. Transactional replacement relies on local-filesystem flush and write-through behavior; network shares or storage that ignores flushes can weaken durability.

There is no built-in Windows Service installer. Ctrl-C and `meshmsg stop` shut down the foreground daemon cleanly.

## systemd user service

Initialize or join first, then create `~/.config/systemd/user/meshmsg.service`:

```ini
[Unit]
Description=meshmsg peer daemon
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=simple
ExecStart=%h/.cargo/bin/meshmsg daemon
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

Enable it:

```sh
systemctl --user daemon-reload
systemctl --user enable --now meshmsg
meshmsg status
journalctl --user -u meshmsg -f
```

To keep it running after logout:

```sh
sudo loginctl enable-linger "$USER"
```

Startup timeouts exit nonzero, so `Restart=on-failure` retries temporary connectivity failures.

## Compatibility

Local IPC accepts only strict protocol-v5 request envelopes and rejects unknown
versions or fields. Broadcasts and signed attachment offers require the topic-bound
V3 envelope and `/meshmsg/broadcast-gossip/3`; pre-V3 peers cannot exchange them with
current peers. Downloads accept only signed offers; raw Iroh `BlobTicket` values are
rejected.

Presence uses a separate derived Gossip topic, and private sends use the distinct
`private_send` IPC command and `/meshmsg/direct/2` wire protocol. Older peers may
still publish presence but do not accept the current direct protocol. Such a private
send fails; the daemon rejects an ambiguous broadcast `send` request containing
`to`, and the CLI never retries or falls back to plaintext broadcast.
