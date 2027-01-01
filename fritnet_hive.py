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
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if "/opt/sentinel-healer" not in sys.path and os.path.isdir("/opt/sentinel-healer"):
    sys.path.append("/opt/sentinel-healer")

from client.hardware_profiler import check_ollama_health, is_ollama_service_installed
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
from sentinel_modules.mobile_gateway import DEFAULT_MOBILE_TLS_PORT, MobileGateway
from sentinel_modules.mobile_tls import DEFAULT_TLS_DIR, LocalTLSAuthority
from sentinel_modules.wan_relay import start_host_wan_relay_if_configured
from sentinel_modules.nftables_containment import (
    DEFAULT_SSH_PORT,
    NftablesContainmentManager,
    validate_host_ip,
)


def ensure_fritshield_state_ownership(
    *,
    state_dir: str = "/var/lib/fritshield",
    etc_dir: str = "/etc/fritshield",
    run_dir: str = "/run/fritshield",
    token_path: str = "",
    pubkey_path: str = "",
) -> bool:
    """
    When root runs one-shot client CLI commands (e.g. `fritnet_hive.py client --once --pair`),
    ensure files created under `/var/lib/fritshield`, `/run/fritshield`, and `/etc/fritshield`
    remain owned by the unprivileged `fritshield` service account so `fritnet-client-ai.service`
    can open SQLite WAL ledgers (`nonce_ledger.db`, `outbox.db`) and state files.
    """
    if getattr(os, "geteuid", lambda: 1)() != 0:
        return False
    try:
        import grp
        import pwd

        uid = pwd.getpwnam("fritshield").pw_uid
        gid = grp.getgrnam("fritshield").gr_gid
    except Exception:
        return False

    def _safe_chown(path: str, owner_uid: int, owner_gid: int) -> None:
        try:
            if path and os.path.lexists(path) and not os.path.islink(path):
                os.chown(path, owner_uid, owner_gid)
        except OSError:
            pass

    if state_dir and os.path.isdir(state_dir) and not os.path.islink(state_dir):
        _safe_chown(state_dir, uid, gid)
        try:
            os.chmod(state_dir, 0o700)
        except OSError:
            pass
        for root_dir, dirnames, filenames in os.walk(state_dir, followlinks=False):
            for dname in dirnames:
                _safe_chown(os.path.join(root_dir, dname), uid, gid)
            for fname in filenames:
                _safe_chown(os.path.join(root_dir, fname), uid, gid)

    if run_dir and os.path.isdir(run_dir) and not os.path.islink(run_dir):
        _safe_chown(run_dir, uid, gid)
        try:
            for entry in os.listdir(run_dir):
                _safe_chown(os.path.join(run_dir, entry), uid, gid)
        except OSError:
            pass

    if token_path and os.path.isfile(token_path) and not os.path.islink(token_path):
        abs_tok = os.path.abspath(token_path)
        abs_state = os.path.abspath(state_dir) if state_dir else ""
        if abs_state and (abs_tok == abs_state or abs_tok.startswith(abs_state + os.sep)):
            _safe_chown(abs_tok, uid, gid)
            try:
                os.chmod(abs_tok, 0o600)
            except OSError:
                pass

    if etc_dir and os.path.isdir(etc_dir) and not os.path.islink(etc_dir):
        _safe_chown(etc_dir, 0, gid)
        try:
            os.chmod(etc_dir, 0o750)  # nosec B103 - config dir is owner rwx, group r-x only; no world access
        except OSError:
            pass

    if pubkey_path and os.path.isfile(pubkey_path) and not os.path.islink(pubkey_path):
        abs_pub = os.path.abspath(pubkey_path)
        abs_etc = os.path.abspath(etc_dir) if etc_dir else ""
        if abs_etc and (abs_pub == abs_etc or abs_pub.startswith(abs_etc + os.sep)):
            _safe_chown(abs_pub, 0, gid)
            try:
                os.chmod(abs_pub, 0o644)
            except OSError:
                pass

    return True


def _detect_local_lan_ip() -> str:
    """Detect the host's primary non-loopback IPv4 LAN address dynamically at runtime."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ip = str(s.getsockname()[0] or "").strip()
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        res = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3)
        for tok in (res.stdout or "").split():
            if "." in tok and not tok.startswith("127."):
                return tok.strip()
    except Exception:
        pass
    return "127.0.0.1"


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
    p_host.add_argument("--tls-port", type=int, default=DEFAULT_MOBILE_TLS_PORT, help="Local HTTPS port for MobileMan PWA & signed mobile API (default: 8791)")
    p_host.add_argument("--tls-dir", default=DEFAULT_TLS_DIR, help="Directory for local FritShield CA and server cert")
    p_host.add_argument("--mobileman-dir", default=str(REPO_ROOT / "mobileman"), help="Path to Host-served MobileMan PWA static assets")
    p_host.add_argument("--no-mobile-tls", action="store_true", help="Disable local TLS MobileMan gateway")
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
    p_client.add_argument("--ollama-model", default="fritshield-sniper")
    p_client.add_argument("--once", action="store_true", help="Run one sync cycle and exit")
    p_client.add_argument("--interval", type=int, default=90, help="Heartbeat interval in seconds (default: 90s; fast-follows at 15s when Host commands are in-flight)")
    p_client.add_argument("--deadman-contain", action="store_true", help="Escalate missed Host heartbeats to nftables drop-all CONTAINMENT (stationary servers only; laptops default to ELEVATED audit_lock)")
    p_client.add_argument("--host-cache-path", default="", help="Optional path to persist last discovered Host URL")

    p_pair = sub.add_parser("pair", help="Generate a single-use pairing code for the active Fritnet Host Hive service")
    p_pair.add_argument("--ttl", type=int, default=600, help="Pairing code TTL in seconds (default: 600)")
    p_pair.add_argument("--role", default="node", choices=["node", "mobile_operator", "mobile_viewer"], help="Pairing code role (default: node)")
    p_pair.add_argument("--node-id", default="", help="Optional node_id restriction for this pairing code")
    p_pair.add_argument("--command-db", default="/var/lib/sentinel-healer/hive_commands.db")
    p_pair.add_argument("--c2-pubkey", default=DEFAULT_HOST_PUBKEY_PATH)
    p_pair.add_argument("--tls-dir", default=DEFAULT_TLS_DIR, help="Local FritShield CA directory (for mobile pairing fingerprint)")
    p_pair.add_argument("--tls-port", type=int, default=DEFAULT_MOBILE_TLS_PORT, help="MobileMan HTTPS port (default: 8791)")
    p_pair.add_argument("--port", type=int, default=DEFAULT_HIVE_PORT, help="Host Hive listening port (default: 8790)")
    p_pair.add_argument("--start-if-inactive", action="store_true", help="Start fritnet-host-hive.service if not already active (requires root)")
    p_pair.add_argument("--force-host", action="store_true", help="Allow starting Host Hive even if fritnet-client-ai.service is active")
    p_pair.add_argument("--qr", "--barcode", action="store_true", dest="qr", help="Print a scannable ANSI QR barcode in the terminal")
    p_pair.add_argument("--ssh-user", default="", help="Prefill SSH username for mobile login (defaults to current desktop user)")
    p_pair.add_argument("--ssh-key", default="", help="Prefill SSH public key (string or path) for mobile login")
    p_pair.add_argument("--ssh-port", type=int, default=22, help="Host SSH port (default: 22)")

    p_disc = sub.add_parser("discover", help="Discover Fritnet Host Hive on LAN/Tailscale")
    p_disc.add_argument("--port", type=int, default=DEFAULT_HIVE_PORT)
    p_disc.add_argument("--candidate", action="append", default=[])

    p_net = sub.add_parser("configure-network", help="Inspect/apply LAN & VPN UFW rules for Hive transport")
    p_net.add_argument("--port", type=int, default=DEFAULT_HIVE_PORT)
    p_net.add_argument("--apply", action="store_true")

    p_push = sub.add_parser("push-command", help="Push an allowlisted command to connected workstations")
    p_push.add_argument("--node", default="*", help="Target node_id or '*' for all connected nodes")
    p_push.add_argument(
        "--cmd",
        required=True,
        choices=["suite_update", "suite_rollback", "sniper_probe", "reapply_tier", "clam_scan", "endpoint_check", "hash_lookup", "bashcraft_tool"],
    )
    p_push.add_argument("--command-db", default="/var/lib/sentinel-healer/hive_commands.db")

    p_revoke = sub.add_parser("revoke-node", help="Revoke a paired node's token and remove it from the Host Hive")
    p_revoke.add_argument("--node", required=True, help="Target node_id to revoke (e.g. laptop-02)")
    p_revoke.add_argument("--token-dir", default="/etc/sentinel-healer/hive_tokens")
    p_revoke.add_argument("--snapshot-path", default="/run/sentinel-healer/hive_snapshot.json")
    p_revoke.add_argument("--ledger-path", default="/var/lib/sentinel-healer/hive_ledger.jsonl")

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

    if args.mode == "revoke-node":
        ledger = ForensicLedger(args.ledger_path) if os.access(os.path.dirname(args.ledger_path) or "/", os.W_OK) else None
        hive = FritnetHostHive(
            ledger=ledger,
            token_dir=args.token_dir,
            snapshot_path=args.snapshot_path,
        )
        res = hive.revoke_node(args.node)
        print(json.dumps(res))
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

    if args.mode == "pair":
        if args.start_if_inactive and os.geteuid() == 0:
            cli_st = subprocess.run(
                ["systemctl", "is-active", "--quiet", "fritnet-client-ai.service"],
                capture_output=True,
                timeout=10,
            )
            if cli_st.returncode == 0 and not getattr(args, "force_host", False):
                print(
                    "[fritnet-host-hive] Refusing to start Host Hive on a Tier-1 client node "
                    "(fritnet-client-ai.service is active). Run `fritnet_hive.py pair` on the Host, "
                    "or pass --force-host to override.",
                    file=sys.stderr,
                )
                return 2
            st = subprocess.run(
                ["systemctl", "is-active", "--quiet", "fritnet-host-hive.service"],
                capture_output=True,
                timeout=10,
            )
            if st.returncode != 0:
                subprocess.run(["systemctl", "start", "fritnet-host-hive.service"], check=False, timeout=20)
        enq = FritnetHostHive.enqueue_local_pairing_code(
            args.command_db,
            node_id=args.node_id.strip() or None,
            ttl_sec=args.ttl,
            role=args.role,
        )
        code = enq["code"]
        lan_ip = _detect_local_lan_ip()
        hive_port = int(getattr(args, "port", DEFAULT_HIVE_PORT) or DEFAULT_HIVE_PORT)
        if str(args.role).startswith("mobile_"):
            tls_port = int(getattr(args, "tls_port", DEFAULT_MOBILE_TLS_PORT) or DEFAULT_MOBILE_TLS_PORT)
            ca_fp = ""
            try:
                ca_auth = LocalTLSAuthority(tls_dir=args.tls_dir)
                if os.path.isfile(os.path.join(args.tls_dir, "ca.crt")):
                    ca_auth.ensure_ca()
                    ca_fp = ca_auth.ca_fingerprint()[:16]
            except Exception:
                ca_fp = ""

            from sentinel_modules.ssh_auth import resolve_ssh_user
            ssh_user = getattr(args, "ssh_user", "") or resolve_ssh_user()[0]
            ssh_port = int(getattr(args, "ssh_port", 22) or 22)

            params = [f"pair={code}"]
            if ca_fp:
                params.append(f"fp={ca_fp}")
            if ssh_user:
                params.append(f"ssh_user={urllib.parse.quote(ssh_user)}")
            params.append(f"ssh_host={lan_ip}")
            params.append(f"ssh_port={ssh_port}")

            ssh_key_arg = getattr(args, "ssh_key", "")
            if ssh_key_arg:
                key_text = ""
                if os.path.isfile(ssh_key_arg):
                    try:
                        with open(ssh_key_arg, "r", encoding="utf-8") as kf:
                            key_text = kf.read().strip()
                    except OSError:
                        pass
                else:
                    key_text = ssh_key_arg.strip()
                if key_text:
                    params.append(f"ssh_key={urllib.parse.quote(key_text)}")

            pair_url = f"https://{lan_ip}:{tls_port}/app/#" + "&".join(params)
            print(f"[hive] MobileMan pairing code (role={args.role}, valid {enq['ttl_sec']}s): {code}")
            print(f"[hive] First-time CA setup (Android): http://{lan_ip}:{hive_port}/mobileman")
            print(f"[hive] MobileMan HTTPS pair URL: {pair_url}")
            if ca_fp:
                print(f"[hive] FritShield Local CA fingerprint: {ca_fp}")
            print(f"[hive] SSH Login for Phone: ssh {ssh_user}@{lan_ip} -p {ssh_port}")

            should_qr = bool(getattr(args, "qr", False) or sys.stdout.isatty())
            if should_qr:
                try:
                    from sentinel_modules.qr_code import render_terminal_qr
                    print("\n[hive] Scan with Phone Camera / MobileMan Barcode Reader:")
                    print(render_terminal_qr(pair_url))
                    print("")
                except Exception as qerr:
                    print(f"[hive] (barcode render skipped: {qerr})")
            return 0
        fp = ""
        if args.c2_pubkey and os.path.isfile(args.c2_pubkey) and not os.path.islink(args.c2_pubkey):
            try:
                with open(args.c2_pubkey, "rb") as pf:
                    fp = hashlib.sha256(pf.read()).hexdigest()[:16]
            except OSError:
                fp = ""
        print(f"[hive] Single-use pairing code (valid {enq['ttl_sec']}s): {code}")
        print(f"[hive] Host Hive Endpoint: http://{lan_ip}:{hive_port} (IP: {lan_ip}, Port: {hive_port})")
        if fp:
            print(f"[hive] Host Ed25519 C2 pubkey fingerprint: {fp}")
        print(f"[hive] On your laptop, run: pkexec /opt/sentinel-healer/fritnet_hive.py client --once --pair {code} --token-path /var/lib/fritshield/node.token --host-pubkey /etc/fritshield/host_pubkey.ed25519")
        print(f"[hive] Or during fresh install: pkexec ~/sentinel-stack/install-client.sh --pair {code}")
        return 0

    if args.mode == "discover":
        found = discover_hive_host(port=args.port, candidates=args.candidate)
        print(json.dumps(found or {"found": False}, indent=2))
        return 0 if found else 1

    if args.mode == "host":
        # Guard against port collision / clobbering snapshot when fritnet-host-hive.service already owns the port
        if int(args.port) > 0:
            probe_host = "127.0.0.1" if args.bind in ("0.0.0.0", "::", "") else args.bind
            try:
                with socket.create_connection((probe_host, int(args.port)), timeout=0.5):
                    print(
                        f"[fritnet-host-hive] Port {args.port} is already in use (fritnet-host-hive.service is likely already running).\n"
                        f"[fritnet-host-hive] To generate a pairing code for the active service, run:\n"
                        f"  pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py pair --ttl {args.pair_ttl}",
                        file=sys.stderr,
                        flush=True,
                    )
                    return 1
            except OSError:
                pass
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
            lan_ip = _detect_local_lan_ip()
            hive_port = int(args.port or DEFAULT_HIVE_PORT)
            print(f"[hive] Single-use pairing code (valid {args.pair_ttl}s): {code}")
            print(f"[hive] Host Hive Endpoint: http://{lan_ip}:{hive_port} (IP: {lan_ip}, Port: {hive_port})")
            print(f"[hive] On your laptop, run: pkexec /opt/sentinel-healer/fritnet_hive.py client --once --pair {code} --token-path /var/lib/fritshield/node.token --host-pubkey /etc/fritshield/host_pubkey.ed25519")
        gw = None
        ssl_ctx = None
        tls_port_arg = None
        if not args.no_mobile_tls:
            try:
                tls_auth = LocalTLSAuthority(tls_dir=args.tls_dir)
                tls_auth.ensure_ca()
                tls_auth.ensure_server_cert()
                ssl_ctx = tls_auth.server_ssl_context()
                tls_port_arg = int(args.tls_port)
                static_dir = args.mobileman_dir if os.path.isdir(args.mobileman_dir) else None
                state_parent = os.path.dirname(os.path.abspath(args.command_db)) or "/var/lib/sentinel-healer"
                local_tok_path = "/run/sentinel-healer/hive_chat.token"
                local_tok_gid = None
                try:
                    import grp
                    local_tok_gid = grp.getgrnam("adm").gr_gid
                except Exception:
                    local_tok_gid = None
                gw = MobileGateway(
                    hive,
                    static_dir=static_dir,
                    tls_authority=tls_auth,
                    tls_port=tls_port_arg,
                    chat_log_path=os.path.join(state_parent, "hive_chat.jsonl"),
                    lan_state_path=os.path.join(state_parent, "lan_watch.json"),
                    local_token_path=local_tok_path if os.geteuid() == 0 else None,
                    local_token_gid=local_tok_gid,
                )
            except Exception as exc:
                print(f"[fritnet-host-hive] WARNING: MobileMan TLS gateway disabled: {exc}", file=sys.stderr, flush=True)
                gw = None
                ssl_ctx = None
                tls_port_arg = None
        srv = FritnetHiveServer(hive, bind_host=args.bind, port=args.port, gateway=gw, tls_port=tls_port_arg, ssl_context=ssl_ctx)
        host, port = srv.start()
        wan_client = None
        try:
            wan_client = start_host_wan_relay_if_configured(hive)
        except Exception as exc:
            print(f"[fritnet-host-hive] WARNING: WAN Read-Only Relay disabled: {exc}", file=sys.stderr, flush=True)
            try:
                hive._record_ledger(
                    "wan_relay_startup_failed",
                    "warning",
                    "WAN_RELAY_STARTUP_FAILED",
                    f"WAN Read-Only Relay failed to start: {exc}",
                    {"error": str(exc)},
                )
            except Exception:
                pass
        hive.export_hud_snapshot()
        print(f"[fritnet-host-hive] Listening on {host}:{port} (snapshot: {args.snapshot_path})", flush=True)
        if srv.tls_address is not None and gw is not None and gw.tls is not None:
            lan_ip = _detect_local_lan_ip()
            print(
                f"[fritnet-host-hive] MobileMan HTTPS gateway on {srv.tls_address[0]}:{srv.tls_address[1]} "
                f"(app: https://{lan_ip}:{srv.tls_address[1]}/app/ | bootstrap: http://{lan_ip}:{port}/mobileman | "
                f"ca_fp={gw.tls.ca_fingerprint()[:16]})",
                flush=True,
            )
        stop = False

        def _sig(*_a):
            nonlocal stop
            stop = True

        signal.signal(signal.SIGINT, _sig)
        signal.signal(signal.SIGTERM, _sig)
        last_maint = 0.0
        last_gw_tick = 0.0
        last_host_clam = 0.0
        while not stop:
            now = time.time()
            drained_pair = hive.drain_local_pairing_codes(args.command_db)
            drained_cmd = hive.drain_local_commands(args.command_db)
            drained_c2 = hive.drain_local_c2_directives(args.command_db)
            if drained_cmd > 0 or drained_c2 > 0 or drained_pair > 0:
                hive.export_hud_snapshot()
            if gw is not None and now - last_gw_tick >= 5.0:
                last_gw_tick = now
                try:
                    gw.tick(now)
                except Exception:
                    pass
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
        if wan_client is not None:
            wan_client.stop()
        srv.stop()
        return 0

    if args.mode == "client":
        try:
            return _run_client_mode(args)
        finally:
            ensure_fritshield_state_ownership(
                token_path=args.token_path,
                pubkey_path=args.host_pubkey,
            )

    return 1


def _run_client_mode(args: argparse.Namespace) -> int:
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
            elif args.host_pubkey and not args.pair:
                print(
                    f"[fritnet-client-ai] WARNING: Host Ed25519 C2 pubkey missing at {args.host_pubkey}; C2 polling disabled until paired/pinned.",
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
                deadman_contain_on_missed_heartbeat=bool(args.deadman_contain),
                heartbeat_interval_sec=max(30.0, float(args.interval)),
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

        host_cache_path = args.host_cache_path.strip()
        if not host_cache_path:
            if os.path.isdir("/var/lib/fritshield") and os.access("/var/lib/fritshield", os.W_OK):
                host_cache_path = "/var/lib/fritshield/last_host.json"
            else:
                host_cache_path = os.path.expanduser("~/.local/state/fritnet-client/last_host.json")

        def _load_cached_host() -> str:
            try:
                if os.path.isfile(host_cache_path) and not os.path.islink(host_cache_path):
                    with open(host_cache_path, "r", encoding="utf-8") as cf:
                        data = json.load(cf)
                    val = str(data.get("url") or "").strip()
                    if val.startswith(("http://", "https://")):
                        return val
            except Exception:
                pass
            return ""

        def _save_cached_host(url: str) -> None:
            try:
                parent = os.path.dirname(os.path.abspath(host_cache_path))
                if parent:
                    os.makedirs(parent, mode=0o700, exist_ok=True)
                with open(host_cache_path, "w", encoding="utf-8") as cf:
                    json.dump({"url": url, "updated_epoch": round(time.time(), 3)}, cf)
            except Exception:
                pass

        host_url = args.host.strip()
        if host_url and not host_url.startswith("http"):
            host_url = f"http://{host_url}:{args.port}"
        if not host_url:
            cached = _load_cached_host()
            found = discover_hive_host(port=args.port, candidates=[cached.replace("http://", "").split(":")[0]] if cached else [])
            if found:
                host_url = found["url"]
                _save_cached_host(host_url)
                print(f"[fritnet-client-ai] Auto-discovered Host at {host_url}", flush=True)
            elif cached:
                host_url = cached
                print(f"[fritnet-client-ai] Host offline at startup; using cached Host URL {host_url} (outbox queuing active)", flush=True)
            elif args.once or args.pair:
                print("[fritnet-client-ai] Could not auto-discover Fritnet Host on LAN.", file=sys.stderr)
                return 1
            else:
                print("[fritnet-client-ai] Host not yet reachable on LAN; entering offline outbox & backoff discovery mode.", file=sys.stderr, flush=True)

        if args.pair:
            pair_with_hive_host(
                host_url,
                args.pair,
                args.node_id,
                args.token_path,
                host_pubkey_path=args.host_pubkey,
            )
            print(f"[fritnet-client-ai] Paired node '{args.node_id}' and saved 0600 token to {args.token_path}", flush=True)
            if args.host_pubkey and os.path.isfile(args.host_pubkey):
                print(f"[fritnet-client-ai] Host Ed25519 C2 pubkey pinned at {args.host_pubkey}", flush=True)
            if c2_active and verifier is None and args.host_pubkey and os.path.isfile(args.host_pubkey) and not os.path.islink(args.host_pubkey):
                try:
                    load_pinned_host_pubkey(args.host_pubkey)
                    verifier = WorkstationC2Verifier(
                        node_id=args.node_id,
                        host_pubkey_path=args.host_pubkey,
                        nonce_db_path=args.nonce_db,
                    )
                    if state_machine is not None:
                        state_machine.verifier = verifier
                        c2_dispatcher = C2CommandDispatcher(
                            verifier=verifier,
                            state_machine=state_machine,
                            nft_manager=NftablesContainmentManager(),
                            outbox=outbox,
                            token_path=args.token_path,
                            host_pubkey_path=args.host_pubkey,
                        )
                except Exception:
                    pass

        # Prevent system daemon from generating an unregistered random token into /var/lib/fritshield/node.token before pairing
        auto_create_tok = bool(args.pair or os.path.abspath(args.token_path) != "/var/lib/fritshield/node.token")
        client = FritnetClientAI(
            node_id=args.node_id,
            token_path=args.token_path,
            auto_create_token=auto_create_tok,
            ollama_url=args.ollama_url,
            ollama_model=args.ollama_model if args.ollama_model != "fritshield-sniper" else None,
            quarantine_dir=args.quarantine_dir,
            c2_dispatcher=c2_dispatcher,
            state_machine=state_machine,
            host_pubkey_path=args.host_pubkey,
            nonce_db_path=args.nonce_db,
            posture_state_path=args.posture_state,
            containment_lock_path=args.containment_lock,
            outbox_store=outbox,
        )
        if client.ai_mode == "ollama" or is_ollama_service_installed():
            ollama_health = check_ollama_health(timeout_sec=3, retries=1)
            if ollama_health.get("ok"):
                print(
                    "[fritnet-client-ai] Ollama startup health check OK "
                    "(ollama.service active & enabled, http://127.0.0.1:11434/api/tags reachable).",
                    flush=True,
                )
            else:
                issues_msg = "; ".join(str(x) for x in (ollama_health.get("issues") or [])) or "unknown"
                print(
                    f"[fritnet-client-ai] WARNING: Ollama startup health check failed: {issues_msg}. "
                    "Run 'sudo systemctl daemon-reload && sudo systemctl enable --now ollama.service' or wait for fritshield-updater.",
                    file=sys.stderr,
                    flush=True,
                )
        if not client.token and not args.pair:
            print(
                f"[fritnet-client-ai] Node is not yet paired ({args.token_path} missing). "
                "Local telemetry will queue in outbox until paired via Host HUD or install-client.sh --pair <CODE>.",
                file=sys.stderr,
                flush=True,
            )
        if state_machine is not None and verifier is not None:
            state_machine.quorum_checker = lambda **kw: client.perform_quorum_check(
                host_url,
                trigger=kw["trigger"],
                evidence_summary=kw.get("evidence"),
                challenge_nonce=kw.get("challenge_nonce"),
                request_id=kw.get("request_id"),
            )

        discovery_backoff = 30
        next_discovery_at = 0.0
        while True:
            # Reload token if paired externally after startup
            if not client.token and args.token_path and os.path.isfile(args.token_path):
                try:
                    with open(args.token_path, "r", encoding="utf-8") as tf:
                        loaded_tok = tf.read().strip()
                    if len(loaded_tok) >= 32:
                        client.token = loaded_tok
                except OSError:
                    pass

            if not host_url:
                now_t = time.time()
                if now_t >= next_discovery_at:
                    found = discover_hive_host(port=args.port)
                    if found:
                        host_url = found["url"]
                        _save_cached_host(host_url)
                        discovery_backoff = 30
                        print(f"[fritnet-client-ai] Discovered Host at {host_url}", flush=True)
                    else:
                        next_discovery_at = now_t + discovery_backoff
                        discovery_backoff = min(300, discovery_backoff * 2)

            sleep_sec = max(5, int(args.interval))
            live_events = client.collect_live_events()
            if host_url and client.token:
                res = run_client_sync_cycle(client, host_url, raw_events=live_events, outbox=outbox)
                print(json.dumps(res), flush=True)
                fu = res.get("follow_up_in_sec")
                if isinstance(fu, int) and not isinstance(fu, bool) and 5 <= fu < sleep_sec:
                    sleep_sec = fu
            else:
                # Offline or unpaired: still run local triage & queue digest in SQLite outbox
                digest = client.prepare_connection_handshake(raw_events=live_events)
                if outbox is not None and client.token:
                    outbox.enqueue(digest)
                print(
                    json.dumps({
                        "ok": False,
                        "status": "unpaired" if not client.token else "host_offline",
                        "outbox_queued": outbox.stats()["queued"] if outbox is not None else 0,
                        "risk_level": (digest.get("ai_report") or {}).get("risk_level", "low"),
                    }),
                    flush=True,
                )
            if args.once:
                break
            time.sleep(sleep_sec)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
