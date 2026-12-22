# Usage reference

## Commands

The canonical top-level commands are:

- `init [--force] [--no-default-alias]`
- `join [--advertise-self] [--force] [--no-default-alias] <invite source>`
- `alias show|set <name>|clear|reset-hostname`
- `daemon`
- `invite`
- `send [--to <recipient>]`, `send-stream [--to <recipient>]`, `listen`, `chat`, `status`, `peers`, `stop`, and `doctor`
- `share <path>`, `offers [remove|prune]`, and `download <offer source> --output <path>`
- `skill install [--agent shared|claude|codex|pi] [--force]`

Run `meshmsg <command> --help` for command-specific options. meshmsg has no built-in web UI or HTTP bridge; use the CLI or generic owner-only IPC.

## AI agent skill

`meshmsg skill install` writes the bundled `meshmsg` Agent Skill to the current user's shared skill directory:

```sh
meshmsg skill install
```

The default `shared` target is `~/.agents/skills/meshmsg/SKILL.md`, discovered by Codex, Pi, and other compatible agents. Select an agent-specific user directory when needed:

```sh
meshmsg skill install --agent claude # ~/.claude/skills/meshmsg/SKILL.md
meshmsg skill install --agent codex  # ~/.agents/skills/meshmsg/SKILL.md
meshmsg skill install --agent pi     # ~/.pi/agent/skills/meshmsg/SKILL.md
```

Installing identical content succeeds without rewriting it. Different existing content fails closed to preserve local edits; pass `--force` to replace only the existing `SKILL.md`. In JSON mode, success returns `type:"skill_installed"` with `agent`, `path`, and a `changed` boolean. Restart the agent session if it does not watch skill-directory changes.

## Starting and joining a topic

Create a fresh topic and start its daemon:

```sh
meshmsg init
meshmsg daemon
```

Fresh state has `advertise_self=true` but no invite. After the endpoint becomes online, the daemon atomically stores an invite containing its endpoint. Until that first successful daemon startup, `meshmsg invite` intentionally fails.

Configure attachment limits for each daemon invocation with byte-valued options or their environment-variable equivalents:

```sh
meshmsg daemon --max-attachment-bytes "$MAX_BLOB_BYTES"
MESHMSG_MAX_ATTACHMENT_BYTES="$MAX_BLOB_BYTES" meshmsg daemon
meshmsg daemon --max-attachment-storage-bytes "$MAX_STORAGE_BYTES" \
  --min-attachment-free-bytes "$MIN_FREE_BYTES" \
  --attachment-retention-secs "$RETENTION_SECONDS"
```

The matching storage variables are `MESHMSG_MAX_ATTACHMENT_STORAGE_BYTES`, `MESHMSG_MIN_ATTACHMENT_FREE_BYTES`, and `MESHMSG_ATTACHMENT_RETENTION_SECS`. Automatic retention is opt-in. See the canonical [attachment limits and defaults](contracts.md#attachment-limits-and-defaults) for exact values and [Attachments](attachments.md) for lifecycle, deduplication, and pressure semantics.

Export the invite from another terminal:

```sh
meshmsg invite
```

Join from another machine, using stdin to avoid putting the capability in shell history:

```sh
printf '%s' '<invite>' | meshmsg join --token-stdin
meshmsg daemon
```

`join` defaults to `advertise_self=false`: the peer uses the invite to bootstrap but does not add itself to its stored invite. To advertise the joining peer:

```sh
meshmsg join --advertise-self '<invite>'
meshmsg daemon
meshmsg invite
```

Every peer can export its stored invite. Advertising changes only that peer's stored invite; it does not create a leader or relay. Invites contain at most 16 bootstrap peers. Adding a new identity to a full list fails without mutation, while an existing identity can refresh its endpoint at capacity.

An advertising peer rewrites its own stored invite with its current address each time its daemon starts. Invites already handed out stay valid: peers reach a bootstrap peer by its public key through the relay and address lookup, not only at the address the invite recorded.

A bootstrap peer that restarts, even one whose invite lists only itself, gets its peers back without their restart when both it and at least one online peer run a release newer than 0.1.30. They dial it again 65 to 75 seconds after they last heard its signed presence, and it then joins whichever of its two Gossip swarms is still missing through the peers it has. In tests with 3 and 9 peers, a bootstrap peer that was killed or stopped and started again at once was online with all its peers 25 to 75 seconds after it went down. It can take longer, up to about two minutes, if its peers still hold its dead connections when they dial it. A bootstrap peer that stays silent is dialed less and less often, at most every 10 minutes, so one that comes back after an outage of T is reached within about T/4, and at most about 10 minutes. Peers that run 0.1.30 or older never dial it again; only Gossip's own repair can then reach it, which in a 3-peer test never happened and in a 9-peer test did. A bootstrap peer that itself runs 0.1.30 or older is not reliably recovered by newer peers either: in 3-peer tests it stayed isolated in 3 of 10 restarts. Upgrade the bootstrap peer first, then the others; until both sides are upgraded, restarting one other peer reconnects it.

To bring an existing node back, run `meshmsg daemon`; it does not need to join its own topic again. `join --force` with an invite that lists only this node's current identity is refused without changes, because the new identity would have no peer to connect to.

## Node aliases

By default, `init` and `join` capture the first label of the current OS hostname, normalize it to lowercase, persist it, and enable it as the advertised alias. Changing the OS hostname later has no effect. **This discloses the captured hostname to other topic participants**, along with signed endpoint-presence metadata. Opt out at creation time when that disclosure is inappropriate:

```sh
meshmsg init --no-default-alias
meshmsg join --no-default-alias --token-stdin < invite.txt
```

Current state requires an identity-bound `alias.json`; pre-current state without it fails closed. Alias configuration is local to one state directory:

```sh
meshmsg alias show
meshmsg alias set build-node-2
meshmsg alias clear
meshmsg alias reset-hostname
```

`set` installs a custom override and enables advertising. `clear` is a persistent privacy opt-out: it removes the custom override and disables alias advertising while retaining the old captured hostname only as local state. Direct messages addressed by canonical public key remain available. Only `reset-hostname` captures the current short hostname, removes the override, and enables advertising again. Alias changes require the daemon to be stopped and take effect at its next start. `show` may be used while it runs; JSON mode distinguishes all stored values:

```json
{"type":"alias","enabled":true,"hostname":"laptop","custom":"build-node-2","alias":"build-node-2"}
```

Aliases contain 1–63 ASCII letters, digits, or hyphens, must start and end with a letter or digit, and are stored lowercase. If the default hostname does not satisfy this grammar, use `--no-default-alias` and set a valid alias later.

An alias is signed discovery metadata, not a verified person, account, or authorization rule. Any topic participant can advertise any valid alias. Uniqueness is checked only at each send: if one claimant disappears or expires, a formerly colliding alias can later resolve to a different remaining key. There is no trust-on-first-use pin or reassignment confirmation. Do not use an alias when identity or continuity matters; verify and use the full public key.

## Peer directory

`meshmsg peers` asks the running daemon for a sanitized, point-in-time directory. Use `meshmsg --json peers` for the canonical protocol-v5 frame:

```json
{"protocol_version":5,"request_id":"0123456789abcdef0123456789abcdef","type":"peers_snapshot","generated_at_ms":1700000000000,"directory_epoch":"0123456789abcdef0123456789abcdef","directory_revision":7,"self":{"public_key":"<local-key>","alias":"laptop","online":true},"peers":[{"public_key":"<remote-key>","alias":"build-node-2","last_seen_ms":1699999999000,"expires_at_ms":1700000149000}]}
```

`self` is always a separate object and the remote `peers` array always excludes it. The array is sorted bytewise by canonical `public_key`; `alias` is always present and is either a normalized alias or JSON `null`. `self.online` is true only when the local endpoint is online **and** its topic is joined. A remote is present only while its authenticated signed-presence lease is current. This is a local freshness judgment, not an active reachability probe, trust assertion, Gossip-neighbor relationship, or delivery guarantee. Expired remotes are omitted.

`last_seen_ms` is the local daemon's receipt time, not the sender-controlled signed timestamp. `expires_at_ms` is locally derived from the presence lifetime. The snapshot is bounded by the [authoritative peer and response/event limits](contracts.md#ipc); notably, responses and events use the roughly 4.3 MiB event limit, not the smaller request limit. It never contains endpoint addresses, relays, sockets, raw signed records, signatures, invites, capabilities, or message bodies.

Local subscriptions start with `connected`, then an atomic `peers_snapshot`, then live events that occurred after that snapshot:

```json
{"protocol_version":5,"request_id":"0123456789abcdef0123456789abcdef","type":"peer_discovered","directory_epoch":"0123456789abcdef0123456789abcdef","directory_revision":8,"peer":{"public_key":"<remote-key>","alias":"node-1","last_seen_ms":1700000000000,"expires_at_ms":1700000150000}}
{"protocol_version":5,"request_id":"0123456789abcdef0123456789abcdef","type":"peer_updated","directory_epoch":"0123456789abcdef0123456789abcdef","directory_revision":9,"peer":{"public_key":"<remote-key>","alias":"node-2","last_seen_ms":1700000030000,"expires_at_ms":1700000180000}}
{"protocol_version":5,"request_id":"0123456789abcdef0123456789abcdef","type":"peer_expired","directory_epoch":"0123456789abcdef0123456789abcdef","directory_revision":10,"peer":{"public_key":"<remote-key>","alias":"node-2","last_seen_ms":1700000030000,"expires_at_ms":1700000180000}}
```

These events are reconstructed from an explicit metadata allowlist, are limited to 512 encoded JSON bytes, and contain no message body or routing data. An identical periodic presence refresh advances freshness in later snapshots without emitting an event. First observation emits `peer_discovered`; an alias change emits `peer_updated`; hidden routing-only changes emit no public event; lease cleanup emits one `peer_expired`; a later valid presence emits `peer_discovered` again. Low-level broadcast-Gossip neighbor changes are not local IPC directory events.

A stateful client should use the subscription's startup snapshot, apply lifecycle events only when their `directory_epoch` matches and `directory_revision` increases without a gap, and replace all state after a gap, `lagged`, reconnect, or epoch change. The revision is a lifecycle-event cursor: silent freshness refreshes and hidden route-only updates may change a later snapshot without incrementing it. `meshmsg listen` prints the startup snapshot and live events. The CLI submits the strict protocol-v5 peer-directory command directly; older daemons are rejected by the protocol boundary without fallback.

## Messaging

Use separate terminals for interaction:

```sh
printf '%s' 'hello' | meshmsg send --message-stdin
meshmsg listen
meshmsg chat
meshmsg status
```

Stop the daemon cleanly:

```sh
meshmsg stop
```

Client commands use owner-only local IPC and never create another Iroh endpoint. IPC uses the strict protocol-v5 request envelope and exact request/response correlation documented in [Stable contracts](contracts.md); unversioned clients and replies fail closed. The daemon permits at most 64 simultaneous local connections (including listeners), requires an initial request frame within eight seconds, and returns `ipc_capacity` when full. Ordinary commands have a 10-second daemon-side IPC deadline; offer listing, private send, and attachment operations use longer command-appropriate bounds. A `command_timeout` releases the connection slot but can leave the outcome of an already-submitted mutating operation unknown. Clients fail with an actionable error when the daemon is unavailable.

A successful send reports `queued`:

```json
{"protocol_version":5,"request_id":"0123456789abcdef0123456789abcdef","type":"queued","operation_id":"<32-lowercase-hex>","from":"<peer-id>","timestamp_ms":1700000000000,"body":"hello"}
```

`queued` means the local Gossip implementation accepted the broadcast request. It is not a delivery acknowledgement. The operation ID is also the signed V3 wire message ID, so a retry uses the same replay identity. Remote `message` IPC records use the same canonical frame. Broadcast body and envelope bounds, rejection behavior, and wire-version invariants are defined in the [authoritative IPC contract](contracts.md#ipc). Signed remote envelopes with invalid text or attachment semantics are dropped before replay admission.

### Retry-safe operation IDs

`send`, `send --to`, `share`, `offers remove`, `offers prune`, and `download` accept `--operation-id` with exactly 32 lowercase hexadecimal characters. The CLI generates a cryptographically random ID when omitted. To recover from a lost response, retry the identical command with the same explicit ID:

```sh
meshmsg --json send --operation-id 0123456789abcdef0123456789abcdef 'hello'
meshmsg --json share --operation-id fedcba9876543210fedcba9876543210 ./report.pdf
meshmsg --json offers prune --operation-id aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --max-delete 10
meshmsg --json download --operation-id bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb '<offer>' --output ./report.pdf
```

The daemon joins concurrent duplicates and returns the exact cached terminal success, failure, or download partial success without repeating broadcast, transfer, publication, deletion, export, or installation work. Reusing an ID with a different operation kind, recipient, body, exact submitted absolute share-path representation, lifecycle selector/age/dry-run/limit, download token or exact output representation fails with versioned `operation_id_conflict`; errors and successful mutation responses include `operation_id`. A prune request carries stable caller intent—optional age (the daemon applies its configured retention when omitted), direction, dry-run, and limit—but no caller-selected cutoff. On first cache admission the daemon resolves exactly one cutoff as `daemon_now_ms.saturating_sub(age.saturating_mul(1000))` and reports it in lifecycle success output, which retries replay from the cached terminal response. Thus rerunning the identical CLI command with the same ID after losing its response needs no hidden cutoff and replays the original selected set; `--max-delete` bounds one operation rather than each transport attempt. Remove retries replay the original authoritative counts.

Once admitted to the operation cache, a terminal result remains terminal for its ID, including `outcome:"not_started"`: the cache retains both the request fingerprint and exact result. Local clients derive typed retry advice without adding a protocol-v5 field. `same-operation reconciliation` is reserved for uncertain or possibly-started outcomes; retry only the exact input with the same ID, and reconcile externally where documented. An admitted condition-dependent `not_started` failure—such as `attachment_storage_busy`, `private_recipient_busy`, `recipient_unresolved`, `attachment_quota_exceeded`, `attachment_tag_capacity`, or `download_failed`—cannot make progress under the cached ID. Wait for the reported condition to change, then intentionally start a new attempt with a new ID. Stable validation and conflict failures advise no unchanged retry.

Some failures happen before cache admission and therefore have no cached terminal result. `operation_capacity` rejects the operation before binding its ID, so the exact request may be retried with the same ID after capacity becomes available. `ipc_capacity`, `initial_frame_timeout`, and `offers_busy` likewise advise retrying the same request and do not require an operation ID. Errors on non-mutating requests use this neutral same-request advice rather than operation-ID wording.

The cache is bounded, memory-only, and cleared by daemon restart. Therefore same-ID retry protection applies only while the ID remains in the current daemon's cache. After expiry, eviction, or restart, do not reuse an old ID unless repeating the side effect is acceptable. Private receiver replay suppression is likewise memory-only and does not make sender outcomes restart-persistent. See [Operation retries and cache](contracts.md#operation-retries-and-cache) for the exact capacity, retention, fingerprint, retry-advice, and lifecycle replay rules.

Mutation request requirements and protocol-v5 compatibility rules are defined by the [authoritative contract](contracts.md#compatibility-and-migration). Current components submit strict protocol-v5 commands directly; there is no capability negotiation or fallback.

### Private sends

Address one currently reachable node by its canonical full public key or by a uniquely advertised alias:

```sh
meshmsg send --to build-node-2 'private hello'
printf '%s' 'private hello' | meshmsg send --to '<full-peer-key>' --message-stdin
```

Public-key parsing takes precedence over alias parsing and requires the canonical full encoding. The daemon must know a current signed endpoint presence for that key, unless its endpoint was pinned from the local invite. Alias lookup uses unexpired signed presence records and succeeds only when exactly one peer currently advertises the normalized alias. Zero matches or collisions fail closed; meshmsg never guesses or falls back to broadcast. Because presence is periodic and expires, a recently started, disconnected, renamed, or stopped peer may temporarily be unresolved, and a stopped peer's alias may remain visible until expiry.

The CLI submits the strict protocol-v5 `private_send` IPC command directly; it never encodes a recipient into the broadcast `send` command, retries automatically, or falls back to broadcast. A daemon outside the current protocol-v5 component set rejects the request at the protocol boundary. Upgrade and restart the daemon, then rerun the command only after reviewing that failure.

A private message travels over a separate authenticated, encrypted Iroh connection and is signed and bound to the sender, recipient, and topic. It is not placed in the broadcast message stream. On success, human output says the private message was accepted; JSON reports metadata, never the sent body:

```json
{"protocol_version":5,"request_id":"0123456789abcdef0123456789abcdef","type":"private_accepted","operation_id":"<32-lowercase-hex>","to":"<full-peer-key>","timestamp_ms":1700000000000,"body_bytes":13,"duplicate_accepted":false}
```

A new acceptance means the authenticated recipient recorded a domain-separated SHA-256 fingerprint of the signed semantic payload and queued the volatile body before signing success. `duplicate_accepted:true` means the running recipient daemon had already accepted the same sender/ID/fingerprint and did not queue it again. Neither result means a person or `listen` client read it or that the body survives process failure.

Replay suppression lives only in the recipient daemon's memory, for about 10.5 minutes (630 seconds) per ID. A recipient restart clears it: a same-ID retry that arrives afterwards is delivered again as a new message and reports `duplicate_accepted:false`.

The direct v2 signed rejection results are mapped to stable daemon errors. `private_message_conflict` means the sender/ID is already bound to different content. `private_recipient_busy` means no record was created because a rate/quota bound or the full delivery queue rejected it; after that condition changes, a new attempt requires a new ID because the old not-started result is cached. Transport loss or an undecodable acknowledgement is `private_send_failed` with an unknown outcome: reconcile or retry only the exact input with the same ID; changing to a new ID can duplicate the message.

`listen` and `chat` subscribers receive accepted messages as `private_message` events containing the canonical `from`, message ID, timestamp, and body. Live IDs are never pressure-evicted: a new ID is answered with signed `Busy` when the global 8,192-ID quota, per-sender 512-ID quota, per-sender 8/second (burst 16) rate, global 128/second (burst 256) rate, or volatile delivery queue is exhausted.

Nonempty lines entered in `chat` are still broadcasts; blank lines are ignored without allocating an operation ID or contacting the daemon. It has no direct-reply mode. Private bodies are suppressed from unattended daemon logs.

### Streaming sends

`send-stream` reads stdin continuously and sends each nonempty line as a separate
message, without waiting for EOF:

```sh
# Private: prefer a full public key for a long-lived stream.
tail -n 0 -f app.log | meshmsg --json send-stream --to '<full-peer-key>'

# Broadcast: every topic participant may read these lines.
printf 'first\nsecond\n' | meshmsg --json send-stream
```

Unlike `send --message-stdin`, which reads one complete body through EOF,
`send-stream` uses LF as its only record delimiter. It removes the terminating LF
and one immediately preceding CR, skips empty records, and preserves all other
whitespace. EOF sends a final nonempty unterminated record (including a trailing
bare CR). Input must be UTF-8. Each stripped record must fit the existing body
limit: 65,358 bytes for both private and broadcast messages. Oversized or invalid
records fail rather than being split, truncated, or skipped. To send structured
multiline content, encode it into a single JSON line with escaped newlines.

Each message gets a fresh cryptographically random operation ID. The CLI waits
for its result before submitting the next message and uses bounded input buffering
so a slow recipient applies backpressure to the producer. It does not batch,
pace, retry, or fall back from private send to broadcast. Existing rate and replay
quotas still apply; a busy recipient stops the stream. An alias is resolved on
each private send and can change owners; use a full public key for continuity.

With `--json`, stdout is NDJSON: one ordinary `queued` or `private_accepted` frame
per successful send, followed by at most one terminal error frame. Human mode
prints the usual per-message acknowledgement. The first input or send error exits
1 without submitting further records; earlier sends are not rolled back.
Authoritative daemon errors retain their code, outcome, and IDs. Lost/malformed
send replies are conservatively reported as `send_failed` or `private_send_failed`
with `outcome:"unknown"` and the affected operation ID. Keep the original input
alongside results if reconciliation is needed; private acknowledgements omit bodies.
Do not blindly restart the source, which would allocate new IDs and may duplicate
previous work. This command does not provide durable stream recovery.

EOF exits 0 after the last result. Ctrl-C while waiting for input exits 0 and
abandons buffered/partial records. Ctrl-C during an outstanding send exits 1 with
that operation ID and an unknown outcome; it does not undo remote acceptance.
The command sends only; run `listen` separately for incoming messages. There is
no stream-wide `--operation-id`, positional message, or `--message-*` input flag.

Success semantics are unchanged: `queued` is local broadcast acceptance and
`private_accepted` is recipient-daemon acceptance, not durable delivery or reading.

## Input sources

Join, one-shot send, and download each require exactly one input source. Positional values are convenient but visible in shell history and potentially process listings:

```sh
meshmsg join '<invite>'
meshmsg send 'hello'
meshmsg download '<signed-offer>' --output ./report.pdf
```

Prefer file or stdin input for sensitive values:

```sh
meshmsg join --token-file invite.txt
meshmsg join --advertise-self --token-stdin < invite.txt
meshmsg send --message-file message.txt
printf '%s' 'hello' | meshmsg send --message-stdin
meshmsg download --offer-file signed-offer.txt --output ./report.pdf
printf '%s' '<signed-offer>' | meshmsg download --offer-stdin --output ./report.pdf
```

IPC input/output paths must satisfy the [authoritative absolute-path and size contract](contracts.md#ipc); invalid paths fail closed before daemon contact. File and stdin flags conflict with each other and with the positional value. Stdin is read through EOF; `-` is a literal filename, not stdin. Invite and attachment-offer input remove one final LF and an optional preceding CR. Message input is preserved exactly. Inputs must be UTF-8. The exact token, broadcast, private-body, path, and frame limits are centralized in [Stable JSON and IPC contracts](contracts.md#ipc).

These forms prevent argv and history disclosure only. Broadcast messages remain plaintext to every topic participant. Private-message transport is encrypted between the two daemons, but the body is still available to the sender and recipient processes, their owner-only IPC subscribers, and the operators of those machines.

## Status and diagnosis

```sh
meshmsg --json status
meshmsg --json doctor
```

The strict status frame includes local identity/topic and connectivity fields, alias
state, attachment limits and storage
pressure, plus its protocol version and request correlation. See
[`Status`](../meshmsg-protocol/src/model.rs) for the complete typed field inventory.

`neighbors` is the current direct broadcast-Gossip-neighbor count. `advertised_aliases` is the number of currently unexpired directory entries carrying an alias, not a trusted contact count or reachability guarantee. `topic_joined` becomes false when no direct neighbors remain, including for a lone first peer. These are local observations, not delivery guarantees.

Startup and bootstrap are bounded. If joining configured peers or becoming online times out, the daemon exits nonzero so a service manager can retry. Daemon startup and fatal diagnostics are human-readable and stderr-only, even when `--json` is supplied. Successful startup writes one stderr line after networking and local IPC are ready. The daemon writes no stdout records: protocol events are available through authenticated local subscriptions such as `meshmsg listen`.

`doctor` validates stored state, identity binding, expected public key, topic, and invite invariants offline.

## JSON automation

The global `--json` option produces versioned JSON results for one-shot commands and NDJSON for client streams. A one-shot JSON command writes its result to stdout. On failure it writes exactly one [protocol-v5 error boundary](contracts.md#protocol-v5-error-boundary) to stdout, writes nothing to stderr, and exits 1. IPC success records include `protocol_version:5`, `type`, and their 32-lowercase-hex `request_id`.

The `daemon` command is deliberately outside that JSON stdout contract: it emits no stdout event or telemetry records, and routes startup/fatal diagnostics to stderr. Use `meshmsg --json listen` for the authenticated NDJSON event stream.

```sh
meshmsg --json status
meshmsg --json peers
meshmsg --json invite
meshmsg --json alias show
meshmsg --json listen
meshmsg --json send 'hello'
meshmsg --json send --to build-node-2 'private hello'
meshmsg --json send-stream --to '<full-peer-key>' < messages.ndjson
meshmsg --json share ./report.pdf
meshmsg --json offers
meshmsg --json offers prune --dry-run
meshmsg --json offers remove <offer-id> --direction outgoing
meshmsg --json download '<signed-offer>' --output ./report-copy.pdf
```

`listen` and `chat` receive complete messages through owner-only IPC. Slow subscribers receive a versioned, request-correlated `lagged` event when their bounded queue drops events. Request IDs correlate transport exchanges; they are intentionally distinct from retry-safe operation IDs and are not replay cursors. See [Stable JSON and IPC contracts](contracts.md) for the complete DTO inventory, strictness, and upgrade policy.
