#!/usr/bin/env bash
# Configure UFW firewall for Valtry (outbound-only email OTP backend).
# Review carefully before running over SSH — SSH (22/tcp) is allowed first!
set -euo pipefail

echo "Configuring UFW rules for Valtry..."
sudo ufw default deny incoming
sudo ufw default allow outgoing

# Allow SSH (change port if you moved SSH)
sudo ufw allow OpenSSH

# Allow HTTP (Let's Encrypt ACME + redirect to HTTPS) and HTTPS (Valtry API)
sudo ufw allow 80/tcp comment 'HTTP for ACME challenge and HTTPS redirect'
sudo ufw allow 443/tcp comment 'HTTPS for Valtry API'

# Do NOT open inbound 25, 465, 587, 3000, or 8891!
# Node.js API (3000), Postfix (25), and OpenDKIM (8891) bind strictly to loopback.

sudo ufw --force enable
sudo ufw status verbose

echo ""
echo "Reminder — configure your cloud/VPS network firewall (e.g. OCI Security List/NSG, AWS Security Group, Hetzner/DigitalOcean Firewall):"
echo "  Ingress rules: 22/tcp (ideally restricted to your IP), 80/tcp, 443/tcp"
echo "  Egress rules:  allow outbound TCP (including 25/tcp if permitted by your provider, or 587/465 for relay)"
echo "  Do NOT add ingress rules for 25/tcp, 465/tcp, 587/tcp, 3000/tcp, or 8891/tcp."
