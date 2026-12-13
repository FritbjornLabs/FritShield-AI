#!/usr/bin/env python3
"""
Fritnet Two-Tier Native AI Hive CLI Runner (`fritnet-hive`).

Allows modular deployment on both Host PC and Client Laptops:
- `host`: Starts `FritnetHiveServer` (port 8790), registers nodes (`0600` tokens),
  and exports snapshots for `FritShield-HUD` (`127.0.0.1:8787`).
- `client`: Auto-discovers the Host on LAN/Tailscale/WireGuard (or uses `--host`),
  runs `FritnetClientAI` pre-connection handshake, and syncs rules/tasks.
- `discover`: Probes LAN/Tailscale/mDNS for an active Fritnet Host Hive.
- `configure-network`: Inspects local LAN/VPN subnets and configures UFW rules
  (via `pkexec` when `--apply` is passed) so nodes can see each other safely.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if "/opt/sentinel-healer" not in sys.path and os.path.isdir("/opt/sentinel-healer"):
    sys.path.append("/opt/sentinel-healer")

from client.outbox import DEFAULT_OUTBOX_DB_PATH, OutboxStore
from sentinel_modules.breach_state_machine import (
    C2CommandDispatcher,
    CollectiveBreachStateMachine,
    DEFAULT_CONTAINMENT_LOCK_PATH,
    DEFAULT_POSTURE_STATE_PATH,
)
from sentinel_modules.c2_protocol import (
    ACTION_PARAM_MODELS,
    ALLOWED_C2_ACTIONS,
    DEFAULT_HOST_PRIVKEY_PATH,
    DEFAULT_HOST_PUBKEY_PATH,
    DEFAULT_NONCE_DB_PATH,
    HostC2Signer,
    WorkstationC2Verifier,
    export_ed25519_pubkey_raw_b64,
    load_pinned_host_pubkey,
    save_ed25519_keypair,
)
from sentinel_modules.fritnet_client_ai import FritnetClientAI
from sentinel_modules.fritnet_host_hive import DEFAULT_HIVE_SNAPSHOT_PATH, FritnetHostHive
from sentinel_modules.fritnet_transport import (
    DEFAULT_HIVE_PORT,
    FritnetHiveServer,
    configure_local_hive_network,
    discover_hive_host,
    pair_with_hive_host,
    run_client_sync_cycle,
)
from sentinel_modules.hive_protocol import DEFAULT_NODE_TOKEN_DIR, sanitize_node_id
from sentinel_modules.ledger import ForensicLedger
from sentinel_modules.nftables_containment import (
    DEFAULT_SSH_PORT,
    NftablesContainmentManager,
    validate_host_ip,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Fritnet Two-Tier Native AI Hive CLI")
    sub = parser.add_subparsers(dest="mode", required=True)

    p_host = sub.add_parser("host", help="Run Tier-2 Fritnet Host Hive server")
    p_host.add_argument("--bind", default="0.0.0.0")
    p_host.add_argument("--port", type=int, default=DEFAULT_HIVE_PORT)
    p_host.add_argument("--token-dir", default=DEFAULT_NODE_TOKEN_DIR)
    p_host.add_argument("--snapshot-path", default=DEFAULT_HIVE_SNAPSHOT_PATH)
    p_host.add_argument("--ledger-path", default="/var/lib/sentinel-healer/forensic_ledger.jsonl")
    p_host.add_argument("--command-db", default="/var/lib/sentinel-healer/hive_commands.db")
    p_host.add_argument("--c2-privkey", default=DEFAULT_HOST_PRIVKEY_PATH, help="Ed25519 C2 host private key path")
    p_host.add_argument("--register-node", action="append", default=[], help="Pre-register a client node_id")
    p_host.add_argument("--pair", action="store_true", help="Print a single-use pairing code for a new client")
    p_host.add_argument("--pair-ttl", type=int, default=300, help="Pairing code TTL in seconds (default: 300)")
    p_host.add_argument("--configure-network", action="store_true", help="Apply LAN/VPN UFW rule via pkexec")

    p_client = sub.add_parser("client", help="Run Tier-1 Fritnet Client AI edge agent")
    p_client.add_argument("--host", default="", help="Host URL or IP (auto-discovers if omitted)")
    p_client.add_argument("--port", type=int, default=DEFAULT_HIVE_PORT)
    p_client.add_argument("--node-id", default=sanitize_node_id(socket.gethostname()))
    p_client.add_argument("--token-path", default=os.path.expanduser("~/.config/fritshield-net/node.token"))
    p_client.add_argument("--outbox-db", default=DEFAULT_OUTBOX_DB_PATH)
    p_client.add_argument("--quarantine-dir", default=os.path.expanduser("~/.local/state/fritnet-client/quarantine"))
    p_client.add_argument("--host-pubkey", default=DEFAULT_HOST_PUBKEY_PATH)
    p_client.add_argument("--nonce-db", default=DEFAULT_NONCE_DB_PATH)
    p_client.add_argument("--posture-state", default=DEFAULT_POSTURE_STATE_PATH)
    p_client.add_argument("--containment-lock", default=DEFAULT_CONTAINMENT_LOCK_PATH)
    p_client.add_argument("--host-ip", default="", help="Optional Hive Host IP for containment firewall rules")
    p_client.add_argument("--ssh-port", type=int, default=DEFAULT_SSH_PORT)
    p_client.add_argument("--hive-port", type=int, default=DEFAULT_HIVE_PORT)
    p_client.add_argument("--pair", default="", help="Single-use pairing code from Host (zero-scp enrollment)")
    p_client.add_argument("--ollama-url", default="http://127.0.0.1:11434/api/chat")
    p_client.add_argument("--ollama-model", default="gemma4-fast")
    p_client.add_argument("--once", action="store_true", help="Run one sync cycle and exit")
    p_client.add_argument("--interval", type=int, default=30)

    p_disc = sub.add_parser("discover", help="Discover Fritnet Host Hive on LAN/Tailscale")
    p_disc.add_argument("--port", type=int, default=DEFAULT_HIVE_PORT)
    p_disc.add_argument("--candidate", action="append", default=[])

    p_net = sub.add_parser("configure-network", help="Inspect/apply LAN & VPN UFW rules for Hive transport")
    p_net.add_argument("--port", type=int, default=DEFAULT_HIVE_PORT)
    p_net.add_argument("--apply", action="store_true")

    p_push = sub.add_parser("push-command", help="Push an allowlisted command to connected workstations")
    p_push.add_argument("--node", default="*", help="Target node_id or '*' for all connected nodes")
    p_push.add_argument("--cmd", required=True, choices=["suite_update", "reapply_tier", "clam_scan", "endpoint_check", "hash_lookup"])
    p_push.add_argument("--command-db", default="/var/lib/sentinel-healer/hive_commands.db")

    p_init_keys = sub.add_parser("init-c2-keys", help="Generate Ed25519 Host C2 keypair (0600 privkey, 0644 pubkey)")
    p_init_keys.add_argument("--privkey", default=DEFAULT_HOST_PRIVKEY_PATH)
    p_init_keys.add_argument("--pubkey", default=DEFAULT_HOST_PUBKEY_PATH)
    p_init_keys.add_argument("--force", action="store_true", help="Overwrite existing keypair")

    p_push_c2 = sub.add_parser("push-c2", help="Queue an Ed25519-authenticated C2 directive via hive_commands.db")
    p_push_c2.add_argument("--node", default="BROADCAST", help="Target node_id or 'BROADCAST'")
    p_push_c2.add_argument("--action", required=True, choices=list(ALLOWED_C2_ACTIONS))
    p_push_c2.add_argument("--params", default="{}", help="JSON object matching action schema")
    p_push_c2.add_argument("--ttl", type=int, default=60)
    p_push_c2.add_argument("--command-db", default="/var/lib/sentinel-healer/hive_commands.db")
    p_push_c2.add_argument("--c2-privkey", default=DEFAULT_HOST_PRIVKEY_PATH)
    p_push_c2.add_argument("--dry-run", action="store_true", help="Validate/sign without writing to command DB")

    args = parser.parse_args()

    if args.mode == "configure-network":
        res = configure_local_hive_network(port=args.port, apply=args.apply)
        print(json.dumps(res, indent=2))
        return 0 if not res["errors"] else 1

    if args.mode == "push-command":
        row_id = FritnetHostHive.enqueue_local_command(args.command_db, args.node, args.cmd)
        print(json.dumps({"ok": True, "command_id": row_id, "node": args.node, "cmd": args.cmd}))
        return 0

    if args.mode == "init-c2-keys":
        _priv, pub = save_ed25519_keypair(args.privkey, args.pubkey, overwrite=args.force)
        print(json.dumps({
            "ok": True,
            "privkey_path": os.path.abspath(args.privkey),
            "pubkey_path": os.path.abspath(args.pubkey),
            "pubkey_b64": export_ed25519_pubkey_raw_b64(pub),
        }, indent=2))
        return 0

    if args.mode == "push-c2":
        raw_params = json.loads(args.params)
        if not isinstance(raw_params, dict):
            raise ValueError("--params must be a JSON object")
        validated_params = ACTION_PARAM_MODELS[args.action].model_validate(raw_params).model_dump()
        norm_target = "BROADCAST" if args.node in ("BROADCAST", "*", "all") else sanitize_node_id(args.node)
        signed_dir = None
        if args.c2_privkey and os.path.exists(args.c2_privkey):
            signer = HostC2Signer(privkey_path=args.c2_privkey)
            signed_dir = signer.sign_directive(
                action=args.action,
                params=validated_params,
                target_node_id=norm_target,
                ttl_seconds=args.ttl,
            )
        if args.dry_run:
            print(json.dumps({
                "ok": True,
                "dry_run": True,
                "target_node": norm_target,
                "action": args.action,
                "params": validated_params,
                "signed": signed_dir is not None,
                "directive": signed_dir,
            }, indent=2))
            return 0
        row_id = FritnetHostHive.enqueue_local_c2_directive(
            args.command_db,
            norm_target,
            args.action,
            validated_params,
            ttl_seconds=args.ttl,
            signed_directive=signed_dir,
        )
        print(json.dumps({
            "ok": True,
            "row_id": row_id,
            "target_node": norm_target,
            "action": args.action,
            "signed": signed_dir is not None,
        }))
        return 0

    if args.mode == "discover":
        found = discover_hive_host(port=args.port, candidates=args.candidate)
        print(json.dumps(found or {"found": False}, indent=2))
        return 0 if found else 1

    if args.mode == "host":
        if args.configure_network:
            net_res = configure_local_hive_network(port=args.port, apply=True)
            print(json.dumps({"network": net_res}, indent=2))
        ledger = ForensicLedger(args.ledger_path) if os.access(os.path.dirname(args.ledger_path) or "/", os.W_OK) else None
        c2_priv_arg = args.c2_privkey if args.c2_privkey and os.path.exists(args.c2_privkey) else None
        hive = FritnetHostHive(
            ledger=ledger,
            token_dir=args.token_dir,
            snapshot_path=args.snapshot_path,
            c2_privkey_path=c2_priv_arg,
        )
        hive.auto_clam_on_redflag = True
        for nid in args.register_node:
            tok = hive.register_node(nid)
            print(f"[hive] Registered node '{sanitize_node_id(nid)}' (token file: {os.path.join(args.token_dir, sanitize_node_id(nid) + '.token')}, len={len(tok)})")
        if args.pair:
            code = hive.create_pairing_code(ttl_sec=args.pair_ttl)
            print(f"[hive] Single-use pairing code (valid {args.pair_ttl}s): {code}")
            print(f"[hive] On your laptop, run: python3 ~/sentinel-stack/fritnet_hive.py client --pair {code}")
        hive.export_hud_snapshot()
        srv = FritnetHiveServer(hive, bind_host=args.bind, port=args.port)
        host, port = srv.start()
        print(f"[fritnet-host-hive] Listening on {host}:{port} (snapshot: {args.snapshot_path})", flush=True)
        stop = False

        def _sig(*_a):
            nonlocal stop
            stop = True

        signal.signal(signal.SIGINT, _sig)
        signal.signal(signal.SIGTERM, _sig)
        last_maint = 0.0
        last_host_clam = 0.0
        while not stop:
            now = time.time()
            drained_cmd = hive.drain_local_commands(args.command_db)
            drained_c2 = hive.drain_local_c2_directives(args.command_db)
            if drained_cmd > 0 or drained_c2 > 0:
                hive.export_hud_snapshot()
            if now - last_maint >= 600.0:
                last_maint = now
                if (now - last_host_clam >= 3600.0) and hive.is_host_idle():
                    last_host_clam = now
                    clam_res = hive.run_host_clam_scan(["/tmp", "/var/tmp", "/dev/shm"])
                    c_status = str(clam_res.get("status") or "unknown").replace("\n", " ")
                    c_scanner = str(clam_res.get("scanner") or "unknown").replace("\n", " ")
                    c_infected = len(clam_res.get("infected") or [])
                    c_quarantined = len(clam_res.get("quarantined") or [])
                    c_paths = ",".join(str(p) for p in (clam_res.get("scanned_paths") or ["/tmp", "/var/tmp", "/dev/shm"])[:8]) or "none"
                    print(
                        f"[fritnet-host-hive] [CLAM_RESULT] node=host status={c_status} "
                        f"scanner={c_scanner} infected={c_infected} quarantined={c_quarantined} paths={c_paths}",
                        flush=True,
                    )
                ws_state = REPO_ROOT / "website-sentinel-agent" / "audit_state.json"
                if ws_state.is_file():
                    try:
                        with open(ws_state, "r", encoding="utf-8") as wf:
                            hive.ingest_website_sentinel_feed({"status": "active", "audit_state": json.load(wf)})
                    except Exception:
                        pass
                hive.schedule_idle_clam_scans(now=now)
                hive.export_hud_snapshot()
            time.sleep(0.5)
        srv.stop()
        return 0

    if args.mode == "client":
        outbox = OutboxStore(args.outbox_db)
        c2_dispatcher = None
        state_machine = None
        verifier = None
        c2_explicit = any(
            tok == flag or tok.startswith(flag + "=")
            for tok in sys.argv[1:]
            for flag in ("--host-pubkey", "--posture-state", "--nonce-db", "--containment-lock")
        )
        c2_active = bool(
            c2_explicit
            or (args.host_pubkey and os.path.lexists(args.host_pubkey))
            or (args.posture_state and os.path.lexists(args.posture_state))
        )
        if c2_active:
            nft_mgr = NftablesContainmentManager()
            pubkey_valid = False
            if args.host_pubkey and os.path.lexists(args.host_pubkey) and not os.path.islink(args.host_pubkey):
                try:
                    load_pinned_host_pubkey(args.host_pubkey)
                    pubkey_valid = True
                except Exception as exc:
                    print(
                        f"[fritnet-client-ai] Host public key invalid/unreadable at {args.host_pubkey}: {exc} (fail-closed C2)",
                        file=sys.stderr,
                        flush=True,
                    )
            elif args.host_pubkey and os.path.islink(args.host_pubkey):
                print(
                    f"[fritnet-client-ai] Refusing symlink host public key at {args.host_pubkey} (fail-closed C2)",
                    file=sys.stderr,
                    flush=True,
                )

            if pubkey_valid:
                verifier = WorkstationC2Verifier(
                    node_id=args.node_id,
                    host_pubkey_path=args.host_pubkey,
                    nonce_db_path=args.nonce_db,
                )

            state_machine = CollectiveBreachStateMachine(
                node_id=args.node_id,
                state_path=args.posture_state,
                lock_path=args.containment_lock,
                nft_manager=nft_mgr,
                outbox=outbox,
                verifier=verifier,
                default_ssh_port=args.ssh_port,
                default_hive_port=args.hive_port,
            )
            if args.host_ip:
                norm_hip = validate_host_ip(args.host_ip)
                with state_machine._lock:
                    if state_machine._hive_host_ip is None and norm_hip is not None:
                        state_machine._hive_host_ip = norm_hip
                        state_machine._persist_state(allow_symlink_skip=True)
            if verifier is not None:
                c2_dispatcher = C2CommandDispatcher(
                    verifier=verifier,
                    state_machine=state_machine,
                    nft_manager=nft_mgr,
                    outbox=outbox,
                    token_path=args.token_path,
                    host_pubkey_path=args.host_pubkey,
                )

        host_url = args.host.strip()
        if host_url and not host_url.startswith("http"):
            host_url = f"http://{host_url}:{args.port}"
        if not host_url:
            found = discover_hive_host(port=args.port, candidates=[f"{socket.gethostname()}.local"])
            if not found:
                print("[fritnet-client-ai] Could not auto-discover Fritnet Host on LAN/Tailscale.", file=sys.stderr)
                return 1
            host_url = found["url"]
            print(f"[fritnet-client-ai] Auto-discovered Host at {host_url}")

        if args.pair:
            pair_with_hive_host(host_url, args.pair, args.node_id, args.token_path)
            print(f"[fritnet-client-ai] Paired node '{args.node_id}' and saved 0600 token to {args.token_path}")

        client = FritnetClientAI(
            node_id=args.node_id,
            token_path=args.token_path,
            ollama_url=args.ollama_url,
            ollama_model=args.ollama_model if args.ollama_model != "gemma4-fast" else None,
            quarantine_dir=args.quarantine_dir,
            c2_dispatcher=c2_dispatcher,
            state_machine=state_machine,
            host_pubkey_path=args.host_pubkey,
            nonce_db_path=args.nonce_db,
            posture_state_path=args.posture_state,
            containment_lock_path=args.containment_lock,
            outbox_store=outbox,
        )
        if state_machine is not None and verifier is not None:
            state_machine.quorum_checker = lambda **kw: client.perform_quorum_check(
                host_url,
                trigger=kw["trigger"],
                evidence_summary=kw.get("evidence"),
                challenge_nonce=kw.get("challenge_nonce"),
                request_id=kw.get("request_id"),
            )

        while True:
            live_events = client.collect_live_events()
            res = run_client_sync_cycle(client, host_url, raw_events=live_events, outbox=outbox)
            print(json.dumps(res), flush=True)
            if args.once:
                break
            time.sleep(max(5, args.interval))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
