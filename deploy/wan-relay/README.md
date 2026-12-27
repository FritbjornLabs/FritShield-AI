# FritShield Single-Tenant WAN Relay Deployment Kit

This kit deploys `WanRelayServer` on a small VPS you control so your MobileMan phone PWA can receive **read-only, Host Ed25519-signed** status, node posture, and scrubbed alerts while off-LAN (on mobile data) — **with zero home router port-forwarding**.

## Architecture & Trust Boundaries

- **Home Host connects OUTBOUND only** over HTTPS to your VPS (`HostWanRelayClient`). Nothing at home becomes reachable from the internet.
- **Read-only allowlist enforced on the Host (`zone="wan"`):** Only `/wan/v1/status`, `/wan/v1/nodes`, `/wan/v1/events`, and `/wan/v1/push/register` exist. All mutating commands return `403 wan_read_only_zone`.
- **The relay is NOT an auth authority:** Every phone request is signed with a per-device HMAC key + timestamp + nonce; every Host response is signed with the Host's pinned Ed25519 identity key (`FRITSHIELD_WAN_RESP_V1`).
- **Allowlisted fields only:** Hostnames, private IPs, file paths, and command lines are stripped on the Host before leaving your LAN.

---

## 1. VPS Setup (Ubuntu / Debian)

```bash
# Create unprivileged service user
sudo useradd --system --no-create-home --shell /usr/sbin/nologin fritshield-relay

# Copy sentinel_modules into /opt/fritshield-wan-relay
sudo mkdir -p /opt/fritshield-wan-relay /etc/fritshield-wan-relay
sudo cp -r sentinel_modules /opt/fritshield-wan-relay/
sudo chown -R root:fritshield-relay /opt/fritshield-wan-relay
sudo chmod -R 0750 /opt/fritshield-wan-relay

# Create 0640 environment file
sudo cp deploy/wan-relay/wan-relay.config.example /etc/fritshield-wan-relay/wan-relay.env
sudo chown root:fritshield-relay /etc/fritshield-wan-relay/wan-relay.env
sudo chmod 0640 /etc/fritshield-wan-relay/wan-relay.env
# Edit WAN_RELAY_HOST_SECRET (use: python3 -c "import secrets; print(secrets.token_urlsafe(32))")

# Install and start the hardened systemd unit
sudo cp deploy/wan-relay/fritshield-wan-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fritshield-wan-relay.service
sudo systemctl status fritshield-wan-relay.service
```

Configure Caddy (or Nginx) using `Caddyfile.example` to terminate publicly trusted HTTPS on port 443 and reverse-proxy to `127.0.0.1:8890`. Verify health:

```bash
curl -sS https://relay.example.com/relay/health
# Expected: {"ok":true,"service":"fritshield-wan-relay"}
```

---

## 2. Home Host Opt-In Setup

On your FritShield Host, add a systemd drop-in for `fritnet-host-hive.service` (or set in a `0600` EnvironmentFile):

```ini
[Service]
Environment=FRITSHIELD_WAN_RELAY_URL=https://relay.example.com
Environment=FRITSHIELD_WAN_HOST_SECRET=<same-secret-as-vps>
```

Create `/var/lib/sentinel-healer/wan_devices.json` (`chmod 0600`) mapping each authorized phone `device_id` to its per-device HMAC key:

```json
{
  "phone-01": "<random-per-device-hmac-key>"
}
```

Restart `fritnet-host-hive.service` and check the journal for the Host's Ed25519 public key (`host_pubkey_b64` and `host_fp`) to pin in your phone's **MobileMan → WAN** tab.

---

## 3. External Verification

From a network outside your home (e.g., your VPS or mobile hotspot), verify that **zero** ports on your home WAN IP (e.g. `203.0.113.10`) are exposed (`nmap -Pn -p 8790,8791 203.0.113.10` should show filtered/closed).
