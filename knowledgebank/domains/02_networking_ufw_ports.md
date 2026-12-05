# Domain 02: Linux Networking, Ports, UFW, iptables & Sysctl

## 1. Fundamental Concepts
- **TCP vs UDP**:
  - TCP is connection-oriented (`LISTEN` state). Services accepting inbound connections bind TCP ports (e.g., SSH `22/tcp`, HTTP `80/tcp`, HTTPS `443/tcp`, Samba `445/tcp`).
  - UDP is connectionless (`UNCONN` state). Desktop clients bind **ephemeral UDP ports** locally to send/receive QUIC (HTTP/3), WebRTC, DNS, STUN, mDNS, or WireGuard packets.
- **Bind Addresses**:
  - `127.0.0.1`, `127.0.0.53`, `::1`: **Loopback only**—reachable only from this local machine (e.g., `ollama` on `127.0.0.1:11434`, `sentinel-console` on `127.0.0.1:8787`, `systemd-resolved` on `127.0.0.53:53`). Low network exposure.
  - `0.0.0.0`, `*`, `::`: **All interfaces**—exposed to LAN (and internet if not behind NAT/firewall). Must be vetted carefully.
  - `100.64.0.0/10`: Tailscale CGNAT overlay VPN subnet.
- **Linux Ephemeral Port Range**:
  - Defined by `/proc/sys/net/ipv4/ip_local_port_range` (default on Ubuntu: **`32768–60999`**).
  - Browsers (`/opt/google/chrome/chrome`, `chromium`, `firefox`, `brave`, `msedge`) and desktop communication/gaming apps routinely bind random UDP ports `>= 32768` for QUIC, WebRTC, and mDNS.
  - **CRITICAL**: Ephemeral UDP ports (`>= 32768`) bound by legitimate browsers/desktop apps are **normal client behavior**, NOT backdoor listeners!

## 2. Common Legitimate Ubuntu Desktop & Sentinel Stack Ports
| Port / Proto | Typical Service / Process | Scope |
|---|---|---|
| `22/tcp` | `sshd` (OpenSSH) | Admin / LAN / Tailscale |
| `53/udp,tcp` | `systemd-resolved` | `127.0.0.53` |
| `137-139, 445` | `smbd` / `nmbd` (Samba) | LAN |
| `631/tcp,udp` | `cupsd` / `cups-browsed` | Local / LAN |
| `5353/udp` | `avahi-daemon` / browsers (mDNS) | LAN multicast |
| `8787/tcp` | `sentinel-console` | `127.0.0.1` loopback |
| `11434/tcp` | `ollama` | `127.0.0.1` loopback |
| `41641/udp` | `tailscaled` (WireGuard) | All interfaces |

## 3. Diagnostic Commands (Read-Only)
- `ss -tulnp` — Show listening TCP/UDP sockets with PID and process name.
- `ip -br addr` / `ip -j link show` — Show network interfaces and addresses.
- `ufw status verbose` / `ufw status numbered` — Inspect active UFW firewall rules.
- `sysctl -n <param>` — Read a kernel networking parameter.

## 4. Exact UFW & iptables Syntax Rules
### UFW (Uncomplicated Firewall)
- **Correct simple port deny**:
  - `ufw deny 27036/udp`
  - `ufw deny 8080/tcp`
  - `ufw reject 4444/tcp`
- **Correct source IP deny**:
  - `ufw deny from 203.0.113.45`
  - `ufw insert 1 deny from 203.0.113.45 to any port 22 proto tcp`
- **Correct enable/default/reload**:
  - `ufw default deny incoming`
  - `ufw enable`
  - `ufw reload`
- **INVALID UFW SYNTAX (NEVER EMIT)**:
  - `ufw deny udp 27036` (WRONG — protocol goes after slash: `27036/udp`).
  - `ufw deny --dport 27036 -j DROP` (WRONG — those are `iptables` flags).
  - `ufw deny 58f:6366/usb` (WRONG — UFW is a **network firewall**, NOT a USB controller!).

### iptables / ip6tables (Inbound Blocking Only)
- Valid form: `iptables -I INPUT -p tcp --dport 4444 -j DROP` or `iptables -A INPUT -s 203.0.113.45 -j DROP`.
- Always requires a selector (`-p`/`--dport`/`-s`/`-i`) and `-j DROP` or `-j REJECT`.

## 5. Network Interface & Sysctl Hardening
- Expected interfaces on Ubuntu desktop: `lo`, wired Ethernet (`enp*`, `eth*`), Wi-Fi (`wlp*`, `wlan*`), VPN (`tailscale0`, `proton*`, `tun*`, `wg*`), virtualization (`virbr*`, `docker*`, `vboxnet*`).
- Suspicious rogue interfaces: unexpected `usb*`, `enx*` (USB Ethernet tether/BadUSB), `bnep*` (Bluetooth PAN), or unapproved `tun*`/`tap*` interfaces. Containment: `ip link set <iface> down`.
- Standard hardening sysctls (`sysctl -w <key>=<val>`):
  - `net.ipv4.conf.all.rp_filter=1`, `net.ipv4.conf.default.rp_filter=1`
  - `net.ipv4.tcp_syncookies=1`
  - `net.ipv4.conf.all.accept_redirects=0`, `net.ipv4.conf.all.send_redirects=0`, `net.ipv4.conf.all.accept_source_route=0`
  - `net.ipv6.conf.all.accept_redirects=0`
  - `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`
  - `kernel.kptr_restrict=1`, `kernel.dmesg_restrict=1`

## 6. Anti-Hallucination Policy for `UNAUTHORIZED_LISTENING_PORT`
1. **Check `ufw_already_denied`**: If `true`, DO NOT emit `ufw deny` again.
2. **Browser / desktop ephemeral UDP (`>=32768`)**:
   - Verdict: `benign_os_activity`, risk: `low`, `remediation_commands: []`, `escalate_to_cloud: false`.
   - NEVER kill Chrome/Firefox/Brave/Edge for ephemeral UDP.
   - NEVER add random ephemeral ports (`udp:54095`, `udp:57798`, etc.) to `blocked_listening_ports` (the next launch will just pick another random port!).
   - Optionally suggest adding the binary's process name to `local_sentinel.process_guard.allowed_processes`.
3. **Legitimate app that should stay local-only (fixed port)**:
   - Emit `["ufw deny <port>/<proto>"]` (unless already denied) + `suggested_config_rule` -> `section="local_sentinel.process_guard"`, `key="blocked_listening_ports"`, `value="<proto>:<port>"`.
4. **Malicious / unrecognized binary from `/tmp`, `/dev/shm`, or unknown path**:
   - Verdict: `malicious` (or `suspicious`), emit `["ufw deny <port>/<proto>", "kill -15 <pid>"]`, `escalate_to_cloud: true`.
