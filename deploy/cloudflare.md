# Running Notify Hub behind Cloudflare (Free plan)

Cloudflare's proxy absorbs floods and hides the server's IP. The hub itself
handles logins (username and password) and sender keys, so Cloudflare needs no
special rules for it.

```
browser / sender ──HTTPS──▶ Cloudflare ──HTTPS (origin pull cert)──▶ Apache/nginx ──▶ notifyhub 127.0.0.1:7865
```

## Cloudflare dashboard

1. **DNS:** the hub's hostname as a **proxied** (orange cloud) record pointing
   at your server. nginx/Apache sees the same hostname in SNI and `Host`.
2. **SSL/TLS → Overview:** encryption mode **Full (strict)**. In Flexible
   mode Cloudflare connects to your server over plain HTTP on port 80 instead.
   If other sites in the zone need another mode, set Full (strict) for this
   hostname only with a Configuration Rule.
3. **SSL/TLS → Origin Server → Authenticated Origin Pulls:** on. Cloudflare
   then presents its origin-pull certificate, and your web server accepts only
   connections that do.
4. **Security → Bots:** leave Bot Fight Mode off. It can serve challenge pages
   to `curl` and script senders.
5. Optional: a **rate-limiting rule** on `/api/login` for extra brute-force
   protection at the edge (the hub already limits logins per IP and per
   username).

Cloudflare connects on the port the visitor used (443). If your web server
listens elsewhere, forward the port or use an Origin Rule.

## Server

**Certificate** for the hostname, checked by Full (strict): an existing one
that covers the name (e.g. Let's Encrypt or a wildcard), or a free Cloudflare
Origin Certificate (SSL/TLS → Origin Server → Create Certificate).

**Cloudflare files** (real-IP list and origin-pull CA), written to
`/opt/notifyhub/config/cloudflare/`:

```bash
sudo /opt/notifyhub/scripts/cloudflare-sync.sh
```

By default it only writes those files. `--reload` also reloads the running
nginx/Apache when they change, e.g. weekly from cron:

```
17 4 * * 1  root  /opt/notifyhub/scripts/cloudflare-sync.sh --quiet --reload
```

`--apply-firewall` loads an nftables table that allows only Cloudflare on
ports 80 and 443. That applies to **every** site on the server, so don't use
it if other sites are reached directly.

**Web server:** `deploy/apache-notifyhub-cloudflare.conf` or
`deploy/nginx-notifyhub-cloudflare.conf`. Both use Authenticated Origin Pulls,
take the real client IP from `CF-Connecting-IP` (trusted only from
Cloudflare's ranges), and proxy to `127.0.0.1:7865`. For Apache:
`sudo a2enmod ssl proxy proxy_http headers remoteip`.

**fail2ban:** banning at the local firewall does nothing behind Cloudflare
(every connection comes from Cloudflare). Use
`deploy/fail2ban/jail.d/notifyhub-cloudflare.local`, which bans through
Cloudflare's API, with `deploy/fail2ban/filter.d/notifyhub.conf`. Failed logins
(401) count towards a ban.

## Check

```bash
curl -s https://notify.example.com/api/health                      # {"ok":true,"version":"…"}
curl -s -X POST https://notify.example.com/api/notify -d '{}'      # {"error":"invalid, revoked or missing sender key"}
```

Both answers come from the hub, so they show the whole path works.

| Cloudflare error | Cause |
|---|---|
| 520 | Origin answered with something invalid, e.g. the vhost speaks plain HTTP (no `SSLEngine on`) |
| 521 | Cloudflare couldn't connect: web server down, wrong port, firewall, or SSL mode Flexible with nothing on port 80 |
| 525 / 526 | TLS to the origin failed / certificate doesn't cover the hostname |
| 400 "No required SSL certificate was sent" | Authenticated Origin Pulls is off in Cloudflare while the web server requires it |
| 503 from Apache/nginx | The hub isn't running on 127.0.0.1:7865 |

Behind Cloudflare, Cloudflare decrypts the traffic to the hub, including
notification text and sender keys. Delivery to devices (hub → Apple/Google →
device) doesn't go through Cloudflare and stays end-to-end encrypted.
