# DNS & Network Guide

This guide explains the DNS records, reverse DNS (PTR), firewall rules, and outbound SMTP considerations needed to self-host Valtry on **your own domain and Linux server** (whether Oracle Cloud, DigitalOcean, Hetzner, Linode/Akamai, Vultr, AWS, GCP, Azure, or a bare-metal server).

Replace every placeholder below before applying changes:
- `<YOUR_DOMAIN>` — your root domain (e.g., `example.com`)
- `<API_HOST>` — API subdomain (e.g., `api.example.com`)
- `<MAIL_HOST>` — SMTP server hostname / HELO identity (e.g., `mail.example.com`)
- `<DKIM_SELECTOR>` — selector passed to `scripts/generate-dkim.sh` (e.g., `valtry` or `otp`)
- `<STATIC_PUBLIC_IP>` — your server's reserved/static public IPv4 address (do **not** guess or hardcode)

---

## DNS Records to Publish

Add these records with your authoritative DNS provider (Cloudflare, Route 53, DigitalOcean DNS, Namecheap, etc.). **Do not delete** any existing TXT verification records (such as `google-site-verification=...`) on your root domain.

| Type | Name | Content | Proxy Status (if Cloudflare) | TTL | Purpose |
|------|------|---------|------------------------------|-----|---------|
| `A` | `api` | `<STATIC_PUBLIC_IP>` | **DNS only** (gray cloud) | 300 | HTTPS API endpoint (`api.<YOUR_DOMAIN>`) & Let's Encrypt Certbot |
| `A` | `mail` | `<STATIC_PUBLIC_IP>` | **DNS only** (gray cloud) | 300 | SMTP server hostname & HELO identity (`mail.<YOUR_DOMAIN>`) |
| `TXT` | `@` | `v=spf1 ip4:<STATIC_PUBLIC_IP> -all` | DNS only | 300 | SPF record authorizing only your server to send for `<YOUR_DOMAIN>` |
| `TXT` | `<DKIM_SELECTOR>._domainkey` | *(exact output of `scripts/generate-dkim.sh`)* | DNS only | 300 | OpenDKIM public key (2048-bit RSA) |
| `TXT` | `_dmarc` | `v=DMARC1; p=none; adkim=s; aspf=s; fo=1` | DNS only | 300 | DMARC alignment policy (start with `p=none`, tighten to `quarantine`/`reject` after verifying delivery) |

> If your server also sends over IPv6, add matching `AAAA` records for `api` and `mail`, and include `ip6:<STATIC_PUBLIC_IPV6>` in your SPF record.

### Why DNS-Only Mode (No HTTP Proxy)?
- Reverse proxies like Cloudflare's orange-cloud HTTP proxy only handle HTTP/HTTPS traffic—they **cannot** proxy SMTP (TCP port 25). `mail.<YOUR_DOMAIN>` **must** always be DNS-only.
- Keep `api.<YOUR_DOMAIN>` DNS-only while issuing and renewing Let's Encrypt certificates via Certbot (`--nginx`).

### Why No MX Record?
- Valtry is an **outgoing-only** OTP email service. An `MX` record tells other servers where to deliver *incoming* email to `@<YOUR_DOMAIN>`. It is not required for sending.
- Using an address like `otp@<YOUR_DOMAIN>` as the `From` address does **not** create an inbox. If you later want to receive replies or bounce reports, configure inbound email separately.

---

## Reverse DNS (PTR)

PTR records are controlled by your **IP address owner / cloud provider**, **not** your DNS registrar or Cloudflare.

### Option A: Oracle Cloud Infrastructure (OCI)
1. Reserve a **Static Public IPv4** in **OCI Console → Networking → Reserved Public IPs** and attach it to your VM's VNIC.
2. Set the reverse DNS (PTR) mapping via the OCI IP reverse DNS setting (or open an OCI support request where self-service isn't enabled for your tenancy):
   `<STATIC_PUBLIC_IP>` → `mail.<YOUR_DOMAIN>`

### Option B: Other VPS / Cloud Providers
- **DigitalOcean / Vultr / Linode (Akamai) / Hetzner:** Set the PTR/rDNS record directly in your server/IP networking settings in the control panel (often instant when your droplet/VPS hostname matches `mail.<YOUR_DOMAIN>`).
- **AWS EC2:** Request an Elastic IP reverse DNS update via the AWS EC2 console or support request (requires removing the port 25 restriction first).
- **GCP / Azure / Bare-Metal:** Configure PTR through your provider's networking console or ISP/hosting support ticket.

### Verify PTR Propagation
```bash
dig +short -x <STATIC_PUBLIC_IP>
```
It must return `mail.<YOUR_DOMAIN>.` (matching your `SMTP_EHLO_NAME` and Postfix `myhostname`).

---

## Outbound Port 25 (SMTP) Restrictions

Many cloud providers block outbound **TCP port 25** by default to prevent spam.

### Step 1: Test Reachability
Run on your server:
```bash
bash scripts/preflight-check.sh <YOUR_DOMAIN>
```
This checks DNS records and tests outbound TCP connectivity to port 25 with a short timeout.

### Step 2: If Port 25 Is Blocked
- **Do not** attempt to bypass provider restrictions.
- **Oracle Cloud (OCI):** Submit an official SMTP restriction removal request in the OCI Console (Service Limits / Support). Note that OCI may deny port 25 unblocking on Always Free tenancies.
- **AWS / Azure / GCP / Other VPS:** Request port 25 unblocking through your provider's official support form (GCP generally disallows outbound port 25 entirely).
- **If unblocking is not available:** Either configure `SMTP_HOST`, `SMTP_PORT` (`587` or `465`), `SMTP_SECURE`, `SMTP_USER`, and `SMTP_PASS` to use an authorized SMTP relay provider, or deploy on a VPS provider that allows outbound port 25 and custom PTR/rDNS records.

---

## Firewall / Security Group Rules

Configure **both** your host firewall (e.g., UFW) and your cloud provider's network firewall (OCI Security List / NSG, AWS Security Group, DigitalOcean Cloud Firewall, Hetzner Firewall, etc.):

| Direction | Protocol | Port | Source/Dest | Purpose |
|-----------|----------|------|-------------|---------|
| Ingress | TCP | `22` | Your IP `/32` (preferred) | SSH administration |
| Ingress | TCP | `80` | `0.0.0.0/0` | ACME HTTP-01 challenge & redirect to HTTPS |
| Ingress | TCP | `443` | `0.0.0.0/0` | HTTPS API |
| Egress | TCP | `25` (or relay `465`/`587`), `53`, `80`, `443` | `0.0.0.0/0` | Outbound SMTP, DNS, package updates |

Do **not** open ingress rules for TCP ports `25`, `465`, `587`, `3000`, or `8891`—Valtry binds Postfix, OpenDKIM, and the Node.js API strictly to loopback (`127.0.0.1`).

---

## Verifying DNS After Propagation

Run the bundled DNS verification script:
```bash
bash scripts/verify-dns.sh <YOUR_DOMAIN> <DKIM_SELECTOR>
```

Check that your `A`, `PTR`, `SPF`, `DKIM`, and `DMARC` records all resolve consistently before sending OTP emails. Note that correct DNS records are necessary for deliverability but do not guarantee inbox placement—new IPs and domains should warm up sending volume gradually.
