"""
Least-privilege nftables containment manager for FritShield / Fritnet workstations.

Strictly scopes all firewall mutations to ``table inet fritshield_lockdown`` so
existing system firewall tables (``ufw``, ``inet filter``, ``nat``, etc.) are
never flushed or modified. Supports atomic syntax pre-check (``nft -c``),
idempotent application/removal, ``--dry-run`` preview, hostless fail-closed
lockdown, IPv6 NDP allowance, optional VPN overlay underlay rules, and an
online-only rollback timer.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
import subprocess
import tempfile
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

FRITSHIELD_NFT_FAMILY = "inet"
FRITSHIELD_NFT_TABLE = "fritshield_lockdown"
FRITSHIELD_NFT_HELPER = "/usr/local/libexec/fritshield-nft-lockdown"
NFT_BIN = "/usr/sbin/nft"
SUDO_BIN = "/usr/bin/sudo"

DEFAULT_SSH_PORT = 22
DEFAULT_HIVE_PORT = 8790

LATERAL_IPV4_CIDRS: Tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
)
LATERAL_IPV6_CIDRS: Tuple[str, ...] = (
    "fc00::/7",
    "fe80::/10",
)
OVERLAY_VPN_SUBNETS: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("10.88.0.0/24"),
)

_TABLE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_PORT_TOKEN_RE = re.compile(r"^[0-9]{1,5}$")
_MAX_UNDERLAY_ITEMS = 32


def validate_table_name(table_name: str) -> str:
    """Validate nftables table identifier."""
    if not isinstance(table_name, str) or not _TABLE_NAME_RE.fullmatch(table_name):
        raise ValueError(f"Invalid nftables table name: {table_name!r}")
    return table_name


def validate_host_ip(host_ip: Optional[str]) -> Optional[str]:
    """Validate an optional IPv4/IPv6 host address (rejecting unspecified/multicast/zone IDs)."""
    if host_ip is None:
        return None
    if not isinstance(host_ip, str):
        raise ValueError(f"host_ip must be str or None, got {type(host_ip).__name__}")
    if not host_ip or host_ip != host_ip.strip():
        raise ValueError(f"Invalid host_ip whitespace/empty: {host_ip!r}")
    if "%" in host_ip or "/" in host_ip or any(ch.isspace() for ch in host_ip):
        raise ValueError(f"Invalid host_ip characters: {host_ip!r}")
    try:
        addr = ipaddress.ip_address(host_ip)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {host_ip!r}") from exc
    if addr.is_unspecified or addr.is_multicast:
        raise ValueError(f"Disallowed host_ip (unspecified/multicast): {host_ip!r}")
    return str(addr)


def validate_port(port: int) -> int:
    """Validate a TCP/UDP port integer in range 1..65535 (rejecting bool)."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"Port must be an integer 1..65535, got {type(port).__name__}")
    if port < 1 or port > 65535:
        raise ValueError(f"Port out of range (1..65535): {port}")
    return port


def validate_underlay_ports(ports: Optional[Sequence[int]]) -> Tuple[int, ...]:
    """Validate and deduplicate optional VPN underlay UDP ports."""
    if not ports:
        return ()
    if isinstance(ports, (str, bytes)):
        raise ValueError("vpn_underlay_udp_ports must be a sequence of integers")
    validated = sorted({validate_port(p) for p in ports})
    if len(validated) > _MAX_UNDERLAY_ITEMS:
        raise ValueError("Too many VPN underlay ports")
    return tuple(validated)


def validate_underlay_peers(peers: Optional[Sequence[str]]) -> Tuple[str, ...]:
    """Validate and deduplicate optional VPN underlay peer IP addresses."""
    if not peers:
        return ()
    if isinstance(peers, (str, bytes)):
        raise ValueError("vpn_underlay_peers must be a sequence of IP strings")
    validated_list: List[str] = []
    seen = set()
    for peer in peers:
        norm = validate_host_ip(peer)
        if norm is None:
            raise ValueError("vpn_underlay_peers cannot contain None")
        if norm not in seen:
            seen.add(norm)
            validated_list.append(norm)
    if len(validated_list) > _MAX_UNDERLAY_ITEMS:
        raise ValueError("Too many VPN underlay peers")
    return tuple(sorted(validated_list))


def is_overlay_vpn_ip(host_ip: Optional[str]) -> bool:
    """Return True if host_ip is an IPv4 address within overlay VPN ranges."""
    norm = validate_host_ip(host_ip)
    if norm is None:
        return False
    addr = ipaddress.ip_address(norm)
    if addr.version != 4:
        return False
    return any(addr in net for net in OVERLAY_VPN_SUBNETS)


def resolve_hive_host_ip(
    host_ip: Optional[str] = None,
    ssh_connection_env: Optional[str] = None,
) -> Optional[str]:
    """Resolve the Hive Host IP from explicit input or ``SSH_CONNECTION`` env var.

    Returns ``None`` if no valid peer IP can be determined, which triggers
    hostless fail-closed lockdown rather than skipping containment.
    """
    if host_ip is not None:
        return validate_host_ip(host_ip)

    raw_ssh = os.environ.get("SSH_CONNECTION", "") if ssh_connection_env is None else ssh_connection_env
    if not isinstance(raw_ssh, str) or not raw_ssh.strip():
        return None
    parts = raw_ssh.strip().split()
    if len(parts) < 1:
        return None
    try:
        return validate_host_ip(parts[0])
    except ValueError:
        return None


def encode_underlay_csv(
    vpn_underlay_udp_ports: Optional[Sequence[int]] = None,
    vpn_underlay_peers: Optional[Sequence[str]] = None,
) -> Optional[str]:
    """Encode validated underlay UDP ports and peer IPs into a strict CSV token."""
    ports = validate_underlay_ports(vpn_underlay_udp_ports)
    peers = validate_underlay_peers(vpn_underlay_peers)
    if peers and not ports:
        raise ValueError("vpn_underlay_udp_ports is required when vpn_underlay_peers is specified")
    tokens: List[str] = [str(p) for p in ports] + list(peers)
    if not tokens:
        return None
    if len(tokens) > _MAX_UNDERLAY_ITEMS:
        raise ValueError("Too many underlay tokens")
    return ",".join(tokens)


def parse_underlay_csv(underlay_csv: Optional[str]) -> Tuple[Tuple[int, ...], Tuple[str, ...]]:
    """Parse a strict underlay CSV token into ``(ports, peers)``."""
    if underlay_csv is None or underlay_csv == "":
        return (), ()
    if not isinstance(underlay_csv, str):
        raise ValueError("underlay_csv must be a string")
    if any(ch.isspace() for ch in underlay_csv) or ";" in underlay_csv:
        raise ValueError(f"Invalid underlay_csv characters: {underlay_csv!r}")
    parts = underlay_csv.split(",")
    if len(parts) > _MAX_UNDERLAY_ITEMS:
        raise ValueError("Too many underlay CSV entries")
    ports: List[int] = []
    peers: List[str] = []
    for raw_tok in parts:
        if not raw_tok:
            raise ValueError(f"Empty token in underlay_csv: {underlay_csv!r}")
        if _PORT_TOKEN_RE.fullmatch(raw_tok):
            ports.append(validate_port(int(raw_tok)))
        else:
            norm_ip = validate_host_ip(raw_tok)
            if norm_ip is None:
                raise ValueError(f"Invalid peer IP in underlay_csv: {raw_tok!r}")
            peers.append(norm_ip)
    if peers and not ports:
        raise ValueError("underlay_csv specifies peer IPs without any UDP ports")
    return tuple(sorted(set(ports))), tuple(sorted(set(peers)))


def _format_nft_set(items: Sequence[str]) -> str:
    if len(items) == 1:
        return items[0]
    return "{ " + ", ".join(items) + " }"


def render_lockdown_ruleset(
    host_ip: Optional[str] = None,
    ssh_port: int = DEFAULT_SSH_PORT,
    hive_port: int = DEFAULT_HIVE_PORT,
    vpn_underlay_udp_ports: Optional[Sequence[int]] = None,
    vpn_underlay_peers: Optional[Sequence[str]] = None,
    table_name: str = FRITSHIELD_NFT_TABLE,
) -> str:
    """Render an atomic, idempotent ``table inet fritshield_lockdown`` ruleset.

    - When ``host_ip`` is provided, allows only loopback and strictly scoped
      Hive Host SSH/Hive traffic (plus optional overlay VPN underlay UDP rules
      and IPv6 NDP when IPv6 host/peers are present).
    - When ``host_ip`` is ``None``, renders hostless fail-closed lockdown
      (loopback accept ONLY; drops all lateral LAN and external traffic).
    """
    tbl = validate_table_name(table_name)
    norm_host = validate_host_ip(host_ip)
    v_ssh = validate_port(ssh_port)
    v_hive = validate_port(hive_port)
    underlay_ports = validate_underlay_ports(vpn_underlay_udp_ports)
    underlay_peers = validate_underlay_peers(vpn_underlay_peers)
    if underlay_peers and not underlay_ports:
        raise ValueError("vpn_underlay_udp_ports is required when vpn_underlay_peers is specified")

    port_expr = _format_nft_set([str(p) for p in sorted({v_ssh, v_hive})])

    input_rules: List[str] = ['        iifname "lo" accept']
    output_rules: List[str] = ['        oifname "lo" accept']

    if norm_host is not None:
        host_addr = ipaddress.ip_address(norm_host)
        if host_addr.version == 4:
            input_rules.append(
                f"        ip saddr {norm_host} tcp sport {port_expr} ct state established,related accept"
            )
            input_rules.append(
                f"        ip saddr {norm_host} tcp dport {port_expr} ct state new,established,related accept"
            )
            output_rules.append(
                f"        ip daddr {norm_host} tcp dport {port_expr} ct state new,established,related accept"
            )
            output_rules.append(
                f"        ip daddr {norm_host} tcp sport {port_expr} ct state established,related accept"
            )
        else:
            input_rules.append(
                "        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept"
            )
            input_rules.append(
                f"        ip6 saddr {norm_host} tcp sport {port_expr} ct state established,related accept"
            )
            input_rules.append(
                f"        ip6 saddr {norm_host} tcp dport {port_expr} ct state new,established,related accept"
            )
            output_rules.append(
                "        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept"
            )
            output_rules.append(
                f"        ip6 daddr {norm_host} tcp dport {port_expr} ct state new,established,related accept"
            )
            output_rules.append(
                f"        ip6 daddr {norm_host} tcp sport {port_expr} ct state established,related accept"
            )

        if underlay_ports:
            udp_port_expr = _format_nft_set([str(p) for p in underlay_ports])
            if underlay_peers:
                v4_peers = [p for p in underlay_peers if ipaddress.ip_address(p).version == 4]
                v6_peers = [p for p in underlay_peers if ipaddress.ip_address(p).version == 6]
                if v4_peers:
                    peer_expr4 = _format_nft_set(v4_peers)
                    input_rules.append(
                        f"        ip saddr {peer_expr4} udp sport {udp_port_expr} ct state established,related accept"
                    )
                    input_rules.append(
                        f"        ip saddr {peer_expr4} udp dport {udp_port_expr} ct state new,established,related accept"
                    )
                    output_rules.append(
                        f"        ip daddr {peer_expr4} udp dport {udp_port_expr} ct state new,established,related accept"
                    )
                    output_rules.append(
                        f"        ip daddr {peer_expr4} udp sport {udp_port_expr} ct state established,related accept"
                    )
                if v6_peers:
                    if host_addr.version != 6:
                        ndp = "        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept"
                        input_rules.append(ndp)
                        output_rules.append(ndp)
                    peer_expr6 = _format_nft_set(v6_peers)
                    input_rules.append(
                        f"        ip6 saddr {peer_expr6} udp sport {udp_port_expr} ct state established,related accept"
                    )
                    input_rules.append(
                        f"        ip6 saddr {peer_expr6} udp dport {udp_port_expr} ct state new,established,related accept"
                    )
                    output_rules.append(
                        f"        ip6 daddr {peer_expr6} udp dport {udp_port_expr} ct state new,established,related accept"
                    )
                    output_rules.append(
                        f"        ip6 daddr {peer_expr6} udp sport {udp_port_expr} ct state established,related accept"
                    )
            elif is_overlay_vpn_ip(norm_host):
                # Without explicit underlay peer IPs, permit only already-established
                # overlay UDP tunnel flows on the designated UDP ports.
                input_rules.append(
                    f"        udp sport {udp_port_expr} ct state established,related accept"
                )
                output_rules.append(
                    f"        udp dport {udp_port_expr} ct state established,related accept"
                )

    lateral_v4 = _format_nft_set(LATERAL_IPV4_CIDRS)
    lateral_v6 = _format_nft_set(LATERAL_IPV6_CIDRS)
    input_rules.append(f"        ip saddr {lateral_v4} counter drop")
    input_rules.append(f"        ip6 saddr {lateral_v6} counter drop")
    output_rules.append(f"        ip daddr {lateral_v4} counter drop")
    output_rules.append(f"        ip6 daddr {lateral_v6} counter drop")

    lines = [
        f"table {FRITSHIELD_NFT_FAMILY} {tbl}",
        f"flush table {FRITSHIELD_NFT_FAMILY} {tbl}",
        f"table {FRITSHIELD_NFT_FAMILY} {tbl} {{",
        "    chain input {",
        "        type filter hook input priority -10; policy drop;",
        *input_rules,
        "    }",
        "",
        "    chain output {",
        "        type filter hook output priority -10; policy drop;",
        *output_rules,
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)


def _normalize_run_result(result: Any) -> Tuple[int, str, str]:
    if isinstance(result, tuple) and len(result) == 3:
        rc, out, err = result
        return int(rc), str(out or ""), str(err or "")
    rc = getattr(result, "returncode", 1)
    out = getattr(result, "stdout", "")
    err = getattr(result, "stderr", "")
    return int(rc), str(out or ""), str(err or "")


def _is_table_absent_output(stderr: str, stdout: str = "") -> bool:
    combined = f"{stderr}\n{stdout}".lower()
    return (
        "no such file or directory" in combined
        or "does not exist" in combined
        or "already absent" in combined
    )


class NftablesContainmentManager:
    """Manage ``table inet fritshield_lockdown`` containment safely and idempotently."""

    def __init__(
        self,
        helper_path: str = FRITSHIELD_NFT_HELPER,
        nft_bin: str = NFT_BIN,
        sudo_bin: str = SUDO_BIN,
        table_name: str = FRITSHIELD_NFT_TABLE,
        command_runner: Optional[Callable[[Sequence[str]], Any]] = None,
        euid_provider: Optional[Callable[[], int]] = None,
    ) -> None:
        self.helper_path = helper_path
        self.nft_bin = nft_bin
        self.sudo_bin = sudo_bin
        self.table_name = validate_table_name(table_name)
        self._custom_runner = command_runner
        self._euid_provider = euid_provider or os.geteuid
        self._lock = threading.RLock()
        self._rollback_timer: Optional[threading.Timer] = None
        self._rollback_armed = False
        self._rollback_triggered = False
        self._confirmed = False

    @property
    def rollback_armed(self) -> bool:
        with self._lock:
            return self._rollback_armed

    @property
    def rollback_triggered(self) -> bool:
        with self._lock:
            return self._rollback_triggered

    @property
    def confirmed(self) -> bool:
        with self._lock:
            return self._confirmed

    def _run_subprocess(self, cmd: Sequence[str]) -> Tuple[int, str, str]:
        if self._custom_runner is not None:
            return _normalize_run_result(self._custom_runner(list(cmd)))
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            check=False,
            shell=False,
        )
        return int(proc.returncode), str(proc.stdout or ""), str(proc.stderr or "")

    def _is_root(self) -> bool:
        return int(self._euid_provider()) == 0

    def _use_helper(self) -> bool:
        if not self._is_root():
            return True
        return (
            self.table_name == FRITSHIELD_NFT_TABLE
            and os.path.isfile(self.helper_path)
            and os.access(self.helper_path, os.X_OK)
        )

    def _build_helper_command(self, subcommand: str, *args: str) -> List[str]:
        base = [self.helper_path, subcommand, *args]
        if self._is_root():
            return base
        return [self.sudo_bin, "-n", *base]

    def _build_ruleset_cli_args(
        self,
        host_ip: Optional[str],
        ssh_port: int,
        hive_port: int,
        vpn_underlay_udp_ports: Optional[Sequence[int]],
        vpn_underlay_peers: Optional[Sequence[str]],
    ) -> List[str]:
        args = [host_ip if host_ip is not None else "NONE", str(ssh_port), str(hive_port)]
        underlay_csv = encode_underlay_csv(vpn_underlay_udp_ports, vpn_underlay_peers)
        if underlay_csv is not None:
            args.append(underlay_csv)
        return args

    def _run_nft_with_ruleset(self, ruleset: str, apply_changes: bool) -> Tuple[int, str, str, List[str]]:
        tmpdir = tempfile.mkdtemp(prefix="fritshield-nft-")
        os.chmod(tmpdir, 0o700)
        ruleset_path = os.path.join(tmpdir, "ruleset.nft")
        try:
            fd = os.open(
                ruleset_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
            try:
                os.write(fd, ruleset.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)

            check_cmd = [self.nft_bin, "-c", "-f", ruleset_path]
            rc, out, err = self._run_subprocess(check_cmd)
            if rc != 0 or not apply_changes:
                return rc, out, err, check_cmd

            apply_cmd = [self.nft_bin, "-f", ruleset_path]
            rc2, out2, err2 = self._run_subprocess(apply_cmd)
            return rc2, out2, err2, apply_cmd
        finally:
            try:
                if os.path.exists(ruleset_path):
                    os.unlink(ruleset_path)
            except OSError:
                pass
            try:
                os.rmdir(tmpdir)
            except OSError:
                pass

    def _cancel_timer_locked(self) -> bool:
        had_timer = self._rollback_armed or (self._rollback_timer is not None)
        if self._rollback_timer is not None:
            self._rollback_timer.cancel()
            self._rollback_timer = None
        self._rollback_armed = False
        return had_timer

    def cancel_rollback_timer(self) -> bool:
        """Disarm any active rollback timer without confirming."""
        with self._lock:
            return self._cancel_timer_locked()

    def confirm_lockdown(self) -> bool:
        """Confirm an active lockdown and disarm its pending rollback timer."""
        with self._lock:
            had_timer = self._cancel_timer_locked()
            self._confirmed = True
            return had_timer

    def _on_rollback_timeout(self) -> None:
        with self._lock:
            if not self._rollback_armed or self._confirmed:
                return
            self._rollback_armed = False
            self._rollback_timer = None
            self._rollback_triggered = True
        self.remove_lockdown(dry_run=False)

    def check_syntax(
        self,
        host_ip: Optional[str] = None,
        ssh_port: int = DEFAULT_SSH_PORT,
        hive_port: int = DEFAULT_HIVE_PORT,
        vpn_underlay_udp_ports: Optional[Sequence[int]] = None,
        vpn_underlay_peers: Optional[Sequence[str]] = None,
        resolve_from_ssh_env: bool = True,
    ) -> Dict[str, Any]:
        """Validate ruleset parameters and run syntax check (``nft -c``)."""
        resolved_ip = (
            resolve_hive_host_ip(host_ip)
            if (host_ip is None and resolve_from_ssh_env)
            else validate_host_ip(host_ip)
        )
        v_ssh = validate_port(ssh_port)
        v_hive = validate_port(hive_port)
        u_ports = validate_underlay_ports(vpn_underlay_udp_ports)
        u_peers = validate_underlay_peers(vpn_underlay_peers)
        ruleset = render_lockdown_ruleset(
            host_ip=resolved_ip,
            ssh_port=v_ssh,
            hive_port=v_hive,
            vpn_underlay_udp_ports=u_ports,
            vpn_underlay_peers=u_peers,
            table_name=self.table_name,
        )

        if self._use_helper():
            cli_args = self._build_ruleset_cli_args(resolved_ip, v_ssh, v_hive, u_ports, u_peers)
            cmd = self._build_helper_command("check", *cli_args)
            rc, out, err = self._run_subprocess(cmd)
        else:
            rc, out, err, cmd = self._run_nft_with_ruleset(ruleset, apply_changes=False)

        return {
            "ok": rc == 0,
            "host_ip": resolved_ip,
            "hostless": resolved_ip is None,
            "ssh_port": v_ssh,
            "hive_port": v_hive,
            "table_name": self.table_name,
            "ruleset": ruleset,
            "command": cmd,
            "returncode": rc,
            "stdout": out,
            "stderr": err,
        }

    def apply_lockdown(
        self,
        host_ip: Optional[str] = None,
        ssh_port: int = DEFAULT_SSH_PORT,
        hive_port: int = DEFAULT_HIVE_PORT,
        dry_run: bool = False,
        verify_syntax: bool = True,
        arm_rollback: bool = False,
        rollback_timeout_sec: float = 30.0,
        post_apply_probe: Optional[Callable[[], bool]] = None,
        vpn_underlay_udp_ports: Optional[Sequence[int]] = None,
        vpn_underlay_peers: Optional[Sequence[str]] = None,
        resolve_from_ssh_env: bool = True,
    ) -> Dict[str, Any]:
        """Atomically apply ``table inet fritshield_lockdown`` isolation."""
        if isinstance(dry_run, bool) is False:
            raise ValueError("dry_run must be bool")
        if isinstance(verify_syntax, bool) is False:
            raise ValueError("verify_syntax must be bool")
        if isinstance(arm_rollback, bool) is False:
            raise ValueError("arm_rollback must be bool")
        if isinstance(rollback_timeout_sec, bool) or not isinstance(rollback_timeout_sec, (int, float)):
            raise ValueError("rollback_timeout_sec must be a positive number")
        timeout = float(rollback_timeout_sec)
        if not math.isfinite(timeout) or timeout <= 0.0:
            raise ValueError("rollback_timeout_sec must be a finite number > 0")

        resolved_ip = (
            resolve_hive_host_ip(host_ip)
            if (host_ip is None and resolve_from_ssh_env)
            else validate_host_ip(host_ip)
        )
        v_ssh = validate_port(ssh_port)
        v_hive = validate_port(hive_port)
        u_ports = validate_underlay_ports(vpn_underlay_udp_ports)
        u_peers = validate_underlay_peers(vpn_underlay_peers)
        ruleset = render_lockdown_ruleset(
            host_ip=resolved_ip,
            ssh_port=v_ssh,
            hive_port=v_hive,
            vpn_underlay_udp_ports=u_ports,
            vpn_underlay_peers=u_peers,
            table_name=self.table_name,
        )

        cli_args = self._build_ruleset_cli_args(resolved_ip, v_ssh, v_hive, u_ports, u_peers)
        planned_cmd = (
            self._build_helper_command("apply", *cli_args)
            if self._use_helper()
            else [self.nft_bin, "-f", "<temp-ruleset.nft>"]
        )

        if dry_run:
            syntax_checked = False
            syntax_ok: Optional[bool] = None
            rc = 0
            out = ""
            err = ""
            if verify_syntax and (self._is_root() or self._custom_runner is not None):
                check_res = self.check_syntax(
                    host_ip=resolved_ip,
                    ssh_port=v_ssh,
                    hive_port=v_hive,
                    vpn_underlay_udp_ports=u_ports,
                    vpn_underlay_peers=u_peers,
                    resolve_from_ssh_env=False,
                )
                syntax_checked = True
                syntax_ok = bool(check_res["ok"])
                rc = int(check_res["returncode"])
                out = str(check_res["stdout"])
                err = str(check_res["stderr"])
                if not syntax_ok:
                    return {
                        "ok": False,
                        "applied": False,
                        "dry_run": True,
                        "syntax_checked": syntax_checked,
                        "syntax_ok": syntax_ok,
                        "host_ip": resolved_ip,
                        "hostless": resolved_ip is None,
                        "ssh_port": v_ssh,
                        "hive_port": v_hive,
                        "table_name": self.table_name,
                        "ruleset": ruleset,
                        "command": planned_cmd,
                        "check_command": check_res["command"],
                        "rollback_armed": False,
                        "rolled_back": False,
                        "returncode": rc,
                        "stdout": out,
                        "stderr": err,
                    }
            return {
                "ok": True,
                "applied": False,
                "dry_run": True,
                "syntax_checked": syntax_checked,
                "syntax_ok": syntax_ok,
                "host_ip": resolved_ip,
                "hostless": resolved_ip is None,
                "ssh_port": v_ssh,
                "hive_port": v_hive,
                "table_name": self.table_name,
                "ruleset": ruleset,
                "command": planned_cmd,
                "rollback_armed": False,
                "rolled_back": False,
                "returncode": rc,
                "stdout": out,
                "stderr": err,
            }

        with self._lock:
            self._cancel_timer_locked()
            self._rollback_triggered = False
            self._confirmed = False

        if verify_syntax and self._use_helper():
            check_res = self.check_syntax(
                host_ip=resolved_ip,
                ssh_port=v_ssh,
                hive_port=v_hive,
                vpn_underlay_udp_ports=u_ports,
                vpn_underlay_peers=u_peers,
                resolve_from_ssh_env=False,
            )
            if not check_res["ok"]:
                return {
                    "ok": False,
                    "applied": False,
                    "dry_run": False,
                    "syntax_checked": True,
                    "syntax_ok": False,
                    "host_ip": resolved_ip,
                    "hostless": resolved_ip is None,
                    "ssh_port": v_ssh,
                    "hive_port": v_hive,
                    "table_name": self.table_name,
                    "ruleset": ruleset,
                    "command": check_res["command"],
                    "rollback_armed": False,
                    "rolled_back": False,
                    "returncode": check_res["returncode"],
                    "stdout": check_res["stdout"],
                    "stderr": check_res["stderr"],
                }

        if self._use_helper():
            cmd = self._build_helper_command("apply", *cli_args)
            rc, out, err = self._run_subprocess(cmd)
        else:
            rc, out, err, cmd = self._run_nft_with_ruleset(ruleset, apply_changes=True)

        if rc != 0:
            return {
                "ok": False,
                "applied": False,
                "dry_run": False,
                "syntax_checked": verify_syntax,
                "syntax_ok": None,
                "host_ip": resolved_ip,
                "hostless": resolved_ip is None,
                "ssh_port": v_ssh,
                "hive_port": v_hive,
                "table_name": self.table_name,
                "ruleset": ruleset,
                "command": cmd,
                "rollback_armed": False,
                "rolled_back": False,
                "returncode": rc,
                "stdout": out,
                "stderr": err,
            }

        if arm_rollback:
            with self._lock:
                timer = threading.Timer(float(rollback_timeout_sec), self._on_rollback_timeout)
                timer.daemon = True
                self._rollback_timer = timer
                self._rollback_armed = True
                timer.start()

            if post_apply_probe is not None:
                probe_ok = False
                try:
                    probe_ok = bool(post_apply_probe())
                except Exception:
                    probe_ok = False
                if not probe_ok:
                    with self._lock:
                        self._cancel_timer_locked()
                        self._rollback_triggered = True
                    rm_res = self.remove_lockdown(dry_run=False)
                    return {
                        "ok": False,
                        "applied": False,
                        "dry_run": False,
                        "syntax_checked": verify_syntax,
                        "syntax_ok": True if verify_syntax else None,
                        "host_ip": resolved_ip,
                        "hostless": resolved_ip is None,
                        "ssh_port": v_ssh,
                        "hive_port": v_hive,
                        "table_name": self.table_name,
                        "ruleset": ruleset,
                        "command": cmd,
                        "rollback_armed": False,
                        "rolled_back": True,
                        "rollback_reason": "post_apply_probe_failed",
                        "rollback_remove_ok": bool(rm_res.get("ok")),
                        "returncode": rc,
                        "stdout": out,
                        "stderr": err,
                    }

        return {
            "ok": True,
            "applied": True,
            "dry_run": False,
            "syntax_checked": verify_syntax,
            "syntax_ok": True if verify_syntax else None,
            "host_ip": resolved_ip,
            "hostless": resolved_ip is None,
            "ssh_port": v_ssh,
            "hive_port": v_hive,
            "table_name": self.table_name,
            "ruleset": ruleset,
            "command": cmd,
            "rollback_armed": self.rollback_armed,
            "rolled_back": False,
            "returncode": rc,
            "stdout": out,
            "stderr": err,
        }

    def remove_lockdown(self, dry_run: bool = False) -> Dict[str, Any]:
        """Idempotently remove ``table inet fritshield_lockdown``."""
        if isinstance(dry_run, bool) is False:
            raise ValueError("dry_run must be bool")

        if self._use_helper():
            cmd = self._build_helper_command("remove")
        else:
            cmd = [self.nft_bin, "delete", "table", FRITSHIELD_NFT_FAMILY, self.table_name]

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "removed": False,
                "already_absent": False,
                "table_name": self.table_name,
                "command": cmd,
                "returncode": 0,
                "stdout": "",
                "stderr": "",
            }

        with self._lock:
            self._cancel_timer_locked()

        if self._use_helper():
            rc, out, err = self._run_subprocess(cmd)
            already_absent = rc == 0 and "already absent" in f"{out}\n{err}".lower()
            return {
                "ok": rc == 0,
                "dry_run": False,
                "removed": (rc == 0 and not already_absent),
                "already_absent": already_absent,
                "table_name": self.table_name,
                "command": cmd,
                "returncode": rc,
                "stdout": out,
                "stderr": err,
            }

        list_cmd = [self.nft_bin, "list", "table", FRITSHIELD_NFT_FAMILY, self.table_name]
        rc_list, out_list, err_list = self._run_subprocess(list_cmd)
        if rc_list != 0:
            if _is_table_absent_output(err_list, out_list):
                return {
                    "ok": True,
                    "dry_run": False,
                    "removed": False,
                    "already_absent": True,
                    "table_name": self.table_name,
                    "command": list_cmd,
                    "returncode": 0,
                    "stdout": out_list,
                    "stderr": err_list,
                }
            return {
                "ok": False,
                "dry_run": False,
                "removed": False,
                "already_absent": False,
                "table_name": self.table_name,
                "command": list_cmd,
                "returncode": rc_list,
                "stdout": out_list,
                "stderr": err_list,
            }

        rc_del, out_del, err_del = self._run_subprocess(cmd)
        return {
            "ok": rc_del == 0,
            "dry_run": False,
            "removed": rc_del == 0,
            "already_absent": False,
            "table_name": self.table_name,
            "command": cmd,
            "returncode": rc_del,
            "stdout": out_del,
            "stderr": err_del,
        }

    def status(self) -> Dict[str, Any]:
        """Inspect whether ``table inet fritshield_lockdown`` is currently active."""
        if self._use_helper():
            cmd = self._build_helper_command("status")
        else:
            cmd = [self.nft_bin, "list", "table", FRITSHIELD_NFT_FAMILY, self.table_name]

        rc, out, err = self._run_subprocess(cmd)
        if rc == 0:
            return {
                "ok": True,
                "active": True,
                "table_name": self.table_name,
                "command": cmd,
                "returncode": rc,
                "stdout": out,
                "stderr": err,
            }
        if _is_table_absent_output(err, out):
            return {
                "ok": True,
                "active": False,
                "table_name": self.table_name,
                "command": cmd,
                "returncode": rc,
                "stdout": out,
                "stderr": err,
            }
        return {
            "ok": False,
            "active": False,
            "table_name": self.table_name,
            "command": cmd,
            "returncode": rc,
            "stdout": out,
            "stderr": err,
        }


__all__ = [
    "DEFAULT_HIVE_PORT",
    "DEFAULT_SSH_PORT",
    "FRITSHIELD_NFT_FAMILY",
    "FRITSHIELD_NFT_HELPER",
    "FRITSHIELD_NFT_TABLE",
    "LATERAL_IPV4_CIDRS",
    "LATERAL_IPV6_CIDRS",
    "NFT_BIN",
    "OVERLAY_VPN_SUBNETS",
    "SUDO_BIN",
    "NftablesContainmentManager",
    "encode_underlay_csv",
    "is_overlay_vpn_ip",
    "parse_underlay_csv",
    "render_lockdown_ruleset",
    "resolve_hive_host_ip",
    "validate_host_ip",
    "validate_port",
    "validate_table_name",
    "validate_underlay_peers",
    "validate_underlay_ports",
]
