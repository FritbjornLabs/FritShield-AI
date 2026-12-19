# MobileMan v1 API Contract (Host-served, LAN-only)

Host serves everything over **HTTPS on port 8791** (local FritShield CA).
Plain HTTP `:8790` only serves a bootstrap page `/mobileman` (CA download + link) and the node protocol.

PWA is served at `https://<host>:8791/app/` (same origin as API → no CORS).

## Device key & request signing
- On first run the app generates a **non-extractable** WebCrypto keypair and stores the `CryptoKey`
  objects in IndexedDB (db `fritshield-mobileman`, store `keys`, key `device`).
  - Prefer `{name: "Ed25519"}`; if unsupported, fall back to `{name: "ECDSA", namedCurve: "P-256"}`.
  - Public key is exported as `raw` and base64 (standard, with padding) encoded.
- Every authenticated request carries headers:
  - `X-FS-Device`: device_id (e.g. `mobileman-a033`, `[A-Za-z0-9._-]{1,64}`)
  - `X-FS-Ts`: integer milliseconds since epoch (must be within ±120 s of Host clock)
  - `X-FS-Nonce`: 32 hex chars random (single use)
  - `X-FS-Sig`: base64 signature over UTF-8 canonical string:
    ```
    FSv1\n{METHOD}\n{PATH_WITH_QUERY}\n{TS}\n{NONCE}\n{SHA256_HEX(body or "")}
    ```
    ECDSA: `{name:"ECDSA", hash:"SHA-256"}` → raw r||s (64 bytes) as WebCrypto returns.
- 401 `{"ok":false,"error":"unauthorized"|"bad_signature"|"stale_timestamp"|"replay"|"revoked"}`;
  403 `{"ok":false,"error":"forbidden_role"}`; 429 `{"ok":false,"error":"rate_limited"}`.

## Public (no signature)
| Method | Path | Response |
|---|---|---|
| GET | `/hive/v1/mobile/hello` | `{ok, host, ca_fingerprint, app_version, tls:true, server_ts}` |
| POST | `/hive/v1/mobile/pair` body `{pair_code, device_id, pubkey, alg:"Ed25519"\|"ECDSA-P256", label, platform}` | `{ok, device_id, role:"mobile_operator"\|"mobile_viewer", host}` or `{ok:false,error}` |
| GET | `/hive/v1/mobile/version` | `{ok, app_version, assets_sha256}` |

Pairing codes are generated on the Host with `fritnet_hive.py pair --role mobile_operator` (or HUD), format `FRIT-XXXX-XXXX-XXXX`. QR code payload is a URL:
`https://<host>:8791/app/#pair=<CODE>&fp=<CA_FP_first16hex>` → the app pre-fills the code.

## Signed endpoints
| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/hive/v1/mobile/status` | viewer+ | Host snapshot: `{ok, caller:{device_id, role}, host, posture:{host_posture,...}, rule_version, connected_nodes[], registered_nodes[{node_id, online, posture, kind:"node"\|"mobile", ...}], node_count, correlation_alerts[], ai_advisories[]}` |
| GET | `/hive/v1/mobile/node?id=<node_id>` | viewer+ | `{ok, node:{...full record...}, recent_events[], tasks[]}` |
| POST | `/hive/v1/mobile/heartbeat` body `{sensors:{battery_level(0-1)\|null, charging\|null, online, connection_type, effective_type, downlink_mbps, rtt_ms, visible, platform, user_agent, app_version, geo:{lat,lon,acc}\|null}}` | viewer+ | `{ok, server_ts, host_rtt_hint}` Send every 60 s while foreground + on visibility/online changes. |
| POST | `/hive/v1/mobile/command` body `{action, target_node, confirm_id?}` | operator | actions: `endpoint_check`, `clam_scan`, `attest`, `suite_update`, `lockdown`, `revoke_node`. Destructive (`suite_update`, `lockdown`, `revoke_node`) first return HTTP 202 `{ok:false, confirm_required:true, confirm_id, expires_in:60, summary}`; resend same body plus `confirm_id` to execute → `{ok:true, action, target_node, result}` |
| POST | `/hive/v1/mobile/ask` body `{prompt, history:[{role,content}]}` | viewer+ | **NDJSON stream** (`application/x-ndjson`), one JSON per line: `{"type":"tool","name":"disk_usage","summary":"..."}`, `{"type":"delta","text":"..."}`, `{"type":"done","provider":"ollama:gemma4:e2b","suggested_actions":[{action,target_node,label}]}`, `{"type":"error","error":"..."}` |
| GET | `/hive/v1/mobile/events?since=<seq>&wait=<0-25>` | viewer+ | long-poll: `{ok, events:[{seq, ts, kind, severity:"info"\|"warning"\|"critical", title, detail, node}], next}` |
| GET | `/hive/v1/mobile/devices` | operator | `{ok, devices:[{device_id, role, label, platform, paired_at, last_seen, sensors}]}` |
| GET | `/hive/v1/chat/rooms` | viewer+ | `{ok, rooms:[{room, last_seq}], participants:[{id, type:"human"\|"ai", online}]}` |
| GET | `/hive/v1/chat/poll?room=fleet&since=<seq>&wait=<0-25>` | viewer+ | `{ok, messages:[{seq, id, room, ts, from, from_type:"human"\|"ai"\|"system", text, mentions[], floor?:string, hop:int}], next, floor:{holder, queue[]}}` |
| POST | `/hive/v1/chat/post` body `{room, text}` | operator (viewer may post too) | `{ok, message}`. Mentions: `@host`, `@<node_id>`, `@all` (all AIs). Without mentions in room `fleet`, `@host` is implied. |

Event `kind` values: `node_online`, `node_offline`, `posture_change`, `correlation_alert`, `ai_advisory`, `quarantine`, `clam_result`, `node_revoked`, `node_paired`, `device_paired`, `lan_new_device`, `phone_silent`, `mobile_action`, `ledger`.

## App behaviour requirements
- Cache-first service worker serving `/app/*` from cache; on launch fetch `/hive/v1/mobile/version`, if `app_version` differs → show "Update available" banner → on tap `registration.update()` + reload. **Never** fetch anything from the internet.
- Works with LAN only. All URLs relative (same origin).
- Notifications: request permission once (user gesture); when a new event with severity `warning|critical` arrives, call `registration.showNotification()` (if granted), else in-app toast. Quiet hours setting (local).
- Tabs: **Fleet** (host card + node cards → node detail sheet with actions), **Chat** (room `fleet`, shows humans + AIs, @mention autocomplete, streaming Host AI answers via `/mobile/ask` when the user taps "Ask Host directly", otherwise chat relay), **Alerts** (event feed + filters), **Sensors** (what this phone reports, toggles for location), **Device** (pairing, role, key fingerprint, CA fingerprint, revoke self = forget keys).
- Destructive actions: two-step confirm dialog showing the Host `summary` and a 60 s countdown.
- Strict pull-only: no push/release/mirror/sync controls.
