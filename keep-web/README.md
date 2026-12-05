# keep-web

Headless co-signer daemon for Keep. It unlocks a vault at boot, optionally joins a FROST
group as an always-on co-signer, and exposes a small authenticated HTTP API (plus a Svelte
admin UI) for managing shares, watching the signing log, and approving requests.

This is the process packaged by [keep-startos](https://github.com/start9-community/keep-startos),
but it runs anywhere you can set a few environment variables (Docker, systemd, a VM).

## Running

```bash
# Build
cargo build --release -p keep-web

# Minimum: a vault path and an unlock password. Pinning the API token is
# recommended so the credential lives outside the vault directory, which is
# what filesystem backups and volume snapshots capture.
KEEP_PATH=/data \
KEEP_PASSWORD_FILE=/run/secrets/keep-password \
KEEP_WEB_AUTH_TOKEN_FILE=/run/secrets/keep-web-token \
# Deliberately widened from the 127.0.0.1 default: required in a container.
KEEP_WEB_LISTEN=0.0.0.0:8080 \
./target/release/keep-web
```

If the vault at `KEEP_PATH` does not exist, it is created with the supplied password on
first boot. If `KEEP_WEB_AUTH_TOKEN[_FILE]` is unset, a random token is generated once and
persisted to `$KEEP_PATH/auth_token` (mode `0600`); it is never written to the log, because
it authorizes share export.

## Configuration

All configuration is via environment variables. Any `*_FILE` variant reads the value from
the given file path instead (use this for secrets).

| Variable | Default | Description |
|----------|---------|-------------|
| `KEEP_PATH` | `/data` | Vault directory. Created on first boot if absent |
| `KEEP_PASSWORD` / `KEEP_PASSWORD_FILE` | (required) | Vault unlock password for headless start |
| `KEEP_WEB_AUTH_TOKEN` / `_FILE` | persisted to `$KEEP_PATH/auth_token` | Bearer token gating every `/api/*` route |
| `KEEP_WEB_LISTEN` | `127.0.0.1:8080` | Listen address. Containers must set `0.0.0.0:8080` explicitly |
| `KEEP_WEB_UI_DIR` | `ui/dist` | Path to the built admin UI assets |
| `KEEP_BUNKER_RELAY` | `KEEP_RELAY` then `wss://bucket.coracle.social,wss://nos.lol` | Relay(s) for the NIP-46 bunker, comma-separated |
| `KEEP_RELAY` | `wss://bucket.coracle.social,wss://nos.lol` | Fallback relay(s) |
| `KEEP_FROST_GROUP` | (none) | npub of the FROST group to co-sign for |
| `KEEP_FROST_RELAY` | the bunker relays | Relay(s) for FROST coordination |
| `KEEP_FROST_AUTO_APPROVE` | `false` | Auto-approve co-signing requests when `true` |
| `KEEP_FROST_KEY_SPEND_TO` | (none) | Comma-separated addresses a key-path spend of the group's Bitcoin may pay, unattended. Set with the three caps below, or none of them to refuse every such spend. Ignored on a replication standby, which refuses them |
| `KEEP_FROST_KEY_SPEND_MAX_SATS` | (none) | Most a single spend may send out of the group, the outputs to destinations plus the fee |
| `KEEP_FROST_KEY_SPEND_MAX_FEE_SATS` | (none) | Most a single spend may leave in fees. Within one spend this is the only bound on what a compromised member can burn, so size it as a real network fee |
| `KEEP_FROST_KEY_SPEND_MAX_DAILY_SATS` | (none) | Most the spends this node co-signs may send out over any rolling 24 hours. Saved in the vault directory (`key-spend-<group>.json`) on every approval, so a restart resumes it, and an approval that cannot be saved is refused. In a replication cluster, a node with no saved total counts the day as spent for 24 hours from each start, and a standby drops its saved total, so a promotion does not hand out a second day's total. A node that has been replaced must start once as standby before it serves as active again, or it resumes a total that predates the other node's approvals. Any share holder can fill it with a sham request |
| `KEEP_FROST_KEY_SPEND_CHANGE_DESCRIPTOR` | (none) | The group wallet's external descriptor (`tr(.../0/*)`), refused unless it is key-only with the group's key. An output whose PSBT key origin names a change index, and that pays the change branch's script at that index, counts as change, needs no listed address and is not capped, when the index is below `KEEP_FROST_KEY_SPEND_CHANGE_LOOKAHEAD` past `KEEP_FROST_KEY_SPEND_CHANGE_FROM`. Without it, change must be listed in `KEEP_FROST_KEY_SPEND_TO` |
| `KEEP_FROST_KEY_SPEND_CHANGE_FROM` | 0 | The wallet's next change index, the `next_index` (not the end of `range`) that Knots' or Core's `listdescriptors` shows for the change descriptor. Keep never moves it by itself, since it cannot tell a spend it approved from one the wallet saw, so raise it as a busy wallet's change advances. Needs `KEEP_FROST_KEY_SPEND_CHANGE_DESCRIPTOR` |
| `KEEP_FROST_KEY_SPEND_CHANGE_LOOKAHEAD` | 1000 | How many unused change addresses the wallet keeps ahead of its next one, Knots' or Core's `-keypool`. From 1 to 100000, and needs `KEEP_FROST_KEY_SPEND_CHANGE_DESCRIPTOR` |
| `KEEP_ALLOW_SINGLE_KEY` | `false` | Allow serving a non-threshold single key |
| `KEEP_SINGLE_KEY_ACK` | (none) | Must be `i-understand` to actually enable single-key serving |

A `KEEP_FROST_KEY_SPEND_*` policy keep-web refuses, for example a partial set, a
zero cap or an address or descriptor it cannot use, does not stop the server:
the admin UI stays up and shows the reason, and nothing signs. Fix the settings
and restart keep-web to start the co-signer.

With the two default relays, a relay refused at startup (for example a
certificate pin mismatch after its key rotates) leaves the co-signer running on
the other, as long as the other is reachable and, under
`KEEP_STRICT_CERT_PINNING`, already pinned. Under strict pinning a relay with no
pin is skipped until you trust its key through the relay-pin routes below; if
no relay in a set is left, the co-signer does not start. FROST coordination
needs a relay that carries kind-24242 events; both default relays delivered a
burst of them over a single connection when checked in December 2026. After one
is refused, this node can still sign only with peers that also use the other:
keep's desktop and mobile apps default to `bucket.coracle.social` alone, so add
`wss://nos.lol` to their relays, and the CLI uses one relay per command, so pass
it `--relay wss://nos.lol`. Every configured relay sees this node's FROST and
NIP-46 traffic: the group npub tag and timing of every event, and the plaintext
presence announcements (share index, verifying share, share name and proofs);
signing and NIP-46 payloads are encrypted. To keep that to one operator, set
`KEEP_BUNKER_RELAY` to a single relay (it takes precedence over `KEEP_RELAY`,
and the Debian env file sets it), and `KEEP_FROST_RELAY` too if you set it.

## Authentication

Every `/api/*` route except `/api/health` and the WebSocket upgrade requires a
`Authorization: Bearer <token>` header matching `KEEP_WEB_AUTH_TOKEN`, or the token
persisted at `$KEEP_PATH/auth_token` when that is unset. The WebSocket gates
itself on a single-use ticket minted via the authed `/api/ws-ticket`, so the durable token
never appears in a URL or proxy access log.

## HTTP API

Authenticated (`Bearer` token):

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/bunker` | Bunker connection details |
| GET | `/api/shares` | List FROST shares |
| POST | `/api/shares/import` | Import a share |
| POST | `/api/shares/export` | Export an encrypted share backup |
| POST | `/api/shares/delete` | Delete a share |
| POST | `/api/shares/rename` | Rename a share |
| POST | `/api/active-group` | Switch the active FROST group |
| GET | `/api/signing-log` | FROST coordination / signing log |
| GET | `/api/peers` | Live peer status |
| GET/POST | `/api/killswitch` | Read / toggle the co-signing kill switch |
| POST | `/api/approvals/{id}` | Resolve a pending approval request |
| GET | `/api/relay-pins` | Each configured `wss` relay host with its certificate (SPKI SHA-256) pins, and whether strict pinning is on |
| POST | `/api/relay-pins/probe` | `{host}`: the key each configured relay of the host presents now next to its pins; records nothing; 502 if a relay's certificate cannot be read |
| POST | `/api/relay-pins/replace` | `{host, hash}`: trust `hash` in place of the host's pins; a fresh probe of every relay of the host must still see `hash`: 409 if a relay presents a different key, 502 if a relay's certificate cannot be read |
| POST | `/api/relay-pins/clear` | `{host}`: drop the host's pins and probe its relays at once to pin the key they present now; refused (409) under strict pinning |
| POST | `/api/ws-ticket` | Mint a single-use WebSocket ticket |

The relay-pin routes accept only the host of a `wss` relay this node is
configured with and would use (404 otherwise), keyed as pins are
(`relay.example.com`, no scheme or port). Probe, replace and clear each dial the
relay, so at most two run at once (429 otherwise), and only one replace or clear
runs at a time (429 while another pin change is running). A change answers
`restart_required: true` when the co-signer is not using that host's relays now
(it failed to start, or refused the relay at startup). A relay the running
co-signer uses checks a replaced pin on its next connection; connections already
open stay up until they reconnect. The live connection never records a pin, so a
clear pins the host again only if the probe that follows it reaches the relay;
if it cannot, the answer says so with `restart_required: true`, and the host is
checked against its CA only until its key is trusted here or the service
restarts.

Unauthenticated:

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/health` | Health status (for StartOS/Docker; do not restart on failure); 503 `co-signer-failed` when a share is loaded but the co-signer could not start for a reason a restart will not fix by itself, such as a relay certificate pin mismatch or a rejected certificate; restart once it is resolved |
| GET | `/api/events` | WebSocket upgrade for real-time events (ticket-gated) |

Requests and responses are JSON; keep-core errors map to standard HTTP status codes.
