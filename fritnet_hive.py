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

from client.outbox import OutboxStore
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
    p_host.add_argument("--register-node", action="append", default=[], help="Pre-register a client node_id")
    p_host.add_argument("--pair", action="store_true", help="Print a single-use pairing code for a new client")
    p_host.add_argument("--pair-ttl", type=int, default=300, help="Pairing code TTL in seconds (default: 300)")
    p_host.add_argument("--configure-network", action="store_true", help="Apply LAN/VPN UFW rule via pkexec")

    p_client = sub.add_parser("client", help="Run Tier-1 Fritnet Client AI edge agent")
    p_client.add_argument("--host", default="", help="Host URL or IP (auto-discovers if omitted)")
    p_client.add_argument("--port", type=int, default=DEFAULT_HIVE_PORT)
    p_client.add_argument("--node-id", default=sanitize_node_id(socket.gethostname()))
    p_client.add_argument("--token-path", default=os.path.expanduser("~/.config/fritshield-net/node.token"))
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

    args = parser.parse_args()

    if args.mode == "configure-network":
        res = configure_local_hive_network(port=args.port, apply=args.apply)
        print(json.dumps(res, indent=2))
        return 0 if not res["errors"] else 1

    if args.mode == "push-command":
        row_id = FritnetHostHive.enqueue_local_command(args.command_db, args.node, args.cmd)
        print(json.dumps({"ok": True, "command_id": row_id, "node": args.node, "cmd": args.cmd}))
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
        hive = FritnetHostHive(
            ledger=ledger,
            token_dir=args.token_dir,
            snapshot_path=args.snapshot_path,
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
            if hive.drain_local_commands(args.command_db) > 0:
                hive.export_hud_snapshot()
            if now - last_maint >= 600.0:
                last_maint = now
                if (now - last_host_clam >= 3600.0) and hive.is_host_idle():
                    last_host_clam = now
                    clam_res = hive.run_host_clam_scan(["/tmp", "/var/tmp", "/dev/shm"])
                    print(f"[fritnet-host-hive] [CLAM] status={clam_res.get('status')} infected={len(clam_res.get('infected', []))}", flush=True)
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
        )
        outbox = OutboxStore()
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
