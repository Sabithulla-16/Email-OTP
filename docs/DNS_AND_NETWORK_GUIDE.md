# DNS & Oracle Cloud Network Guide for `valtry.dev`

## Verified Phase 1 DNS Findings (2026-12-21)

- **Authoritative DNS provider:** Cloudflare (`anahi.ns.cloudflare.com`, `eric.ns.cloudflare.com`)
- **Existing TXT record on `valtry.dev` (DO NOT DELETE):**
  `google-site-verification=HEGeAbKXufoFX4iAsBGIBOzHoemlRDHBpLoEX6ij0M8`
- **Existing A / AAAA / MX / DMARC records:** None found yet for `valtry.dev`, `api.valtry.dev`, `mail.valtry.dev`, or `_dmarc.valtry.dev`.

## Cloudflare DNS Records to Publish

Replace `<STATIC_PUBLIC_IP>` with your actual Oracle Cloud reserved static IPv4 address. Do **not** guess or hardcode an IP.

| Type | Name | Content | Proxy Status | TTL | Purpose |
|------|------|---------|--------------|-----|---------|
| `A` | `api` | `<STATIC_PUBLIC_IP>` | **DNS only** (gray cloud) | 300 | HTTPS API endpoint (`api.valtry.dev`) & Let's Encrypt Certbot |
| `A` | `mail` | `<STATIC_PUBLIC_IP>` | **DNS only** (gray cloud) | 300 | SMTP server hostname & HELO identity (`mail.valtry.dev`) |
| `TXT` | `@` | `v=spf1 ip4:<STATIC_PUBLIC_IP> -all` | DNS only | 300 | SPF record authorizing only this VM to send for `valtry.dev` |
| `TXT` | `valtry._domainkey` | *(exact output of `scripts/generate-dkim.sh`)* | DNS only | 300 | OpenDKIM public key (2048-bit RSA) |
| `TXT` | `_dmarc` | `v=DMARC1; p=none; adkim=s; aspf=s; fo=1` | DNS only | 300 | DMARC alignment policy (start with `p=none`, tighten after verifying delivery) |

### Why Cloudflare DNS-Only Mode?
- Cloudflare's HTTP proxy (orange cloud) only proxies HTTP/HTTPS traffic—it **cannot** proxy SMTP (TCP port 25). `mail.valtry.dev` **must** always be DNS-only.
- Keep `api.valtry.dev` DNS-only at least while issuing and verifying Let's Encrypt certificates via Certbot (`--nginx`).

### Why No MX Record?
- Valtry is an **outgoing-only** OTP email service. An `MX` record tells other servers where to deliver *incoming* email to `@valtry.dev`. It is not required for sending.
- Using `otp@valtry.dev` as the `From` address does **not** automatically create an inbox. If you later want to receive replies or bounce reports at `otp@valtry.dev`, configure inbound email separately.

## Reverse DNS (PTR) — Oracle Cloud Console

PTR records are controlled by the IP owner (Oracle Cloud), **not** Cloudflare.

1. Reserve a **Static Public IPv4** in OCI Console → Networking → Reserved Public IPs, and attach it to the VM's VNIC.
2. Open a support request or use the OCI IP reverse DNS setting (where available for your tenancy) to map:
   `<STATIC_PUBLIC_IP>` → `mail.valtry.dev`
3. Verify after propagation:
   `dig +short -x <STATIC_PUBLIC_IP>` (must return `mail.valtry.dev.`).

## Oracle Cloud Outbound Port 25 (SMTP) Restrictions

Oracle Cloud Infrastructure blocks outbound **TCP port 25** by default on many tenancies (especially Free Tier / Always Free accounts) to prevent spam.

### Step 1: Test Reachability
Run on the VM:
```bash
bash scripts/preflight-check.sh valtry.dev
```
This tests `gmail-smtp-in.l.google.com:25` with a 6-second timeout.

### Step 2: If Blocked
- **Do not** attempt to bypass OCI restrictions.
- Check eligibility and submit an **official SMTP restriction removal request** in the OCI Console (typically under Support / Service Limits or the Email Delivery / VCN request form depending on tenancy type).
- Be aware that OCI may deny port 25 unblocking on Always Free tenancies. If unblocking is not granted, direct-to-MX outbound SMTP from this VM will not work, and you would need either a paid/free-tier relay SMTP provider or a different VPS provider that permits outbound port 25.

## Oracle Cloud Security List / NSG Rules

| Direction | Protocol | Port | Source/Dest | Purpose |
|-----------|----------|------|-------------|---------|
| Ingress | TCP | `22` | Your IP `/32` (preferred) | SSH administration |
| Ingress | TCP | `80` | `0.0.0.0/0` | ACME HTTP-01 challenge & redirect to HTTPS |
| Ingress | TCP | `443` | `0.0.0.0/0` | Valtry HTTPS API |
| Egress | TCP | All / `25`, `53`, `80`, `443` | `0.0.0.0/0` | Outbound SMTP, DNS, package updates |

Do **not** open ingress rules for TCP ports `25`, `465`, `587`, `3000`, or `8891`.
