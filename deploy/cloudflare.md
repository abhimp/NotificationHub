# Running Notify Hub behind Cloudflare (Free plan)

`RECEIVER_AUTH=cloudflare` puts the hub behind Cloudflare's proxy. Cloudflare
absorbs floods and hides the server's IP, and the hub keeps the same model:
bearer keys for senders, client certificates for your devices.

The difference from the default (`RECEIVER_AUTH=mtls`): Cloudflare terminates
TLS, so **Cloudflare** checks device certificates, not nginx. On the Free plan
those certificates must come from Cloudflare's own CA, so the hub registers
devices by fingerprint instead of issuing certificates itself.

## How a request is checked

```
device ──TLS + client cert──▶ Cloudflare edge
                               │ 1. mTLS: verifies the cert against Cloudflare's CA
                               │ 2. WAF rule: no valid cert → blocked
                               │    (except POST /api/notify and /api/register)
                               │ 3. Transform rule: sets X-NotifyHub-Cert-Sha256 = cert fingerprint
                               │                    sets X-NotifyHub-Edge = CF_EDGE_SECRET
                               ▼
                    your server: firewall allows only Cloudflare's IP ranges
                               │ 4. nginx: Authenticated Origin Pulls (only Cloudflare completes TLS),
                               │    real client IP from CF-Connecting-IP, rate limits,
                               │    adds X-NotifyHub-Proxy = PROXY_SECRET
                               ▼
                    notifyhub: checks PROXY_SECRET, CF_EDGE_SECRET, and the fingerprint
                               against registered, unrevoked devices
```

Why each piece is needed:

| Piece | Stops |
|---|---|
| WAF rule | Requests without a valid certificate, at Cloudflare's edge, before they reach you |
| Firewall allowlist + Authenticated Origin Pulls | Attackers connecting to your server's IP directly, bypassing Cloudflare |
| `X-NotifyHub-Edge` (`CF_EDGE_SECRET`) | Someone pointing **their own** Cloudflare zone at your IP. Their traffic would also pass the origin-pull check, because that certificate is shared by all Cloudflare customers, but they don't know your secret. |
| Transform rule with **Set** (not the managed transform) | Forged fingerprint headers. "Set" overwrites a client-sent header, and an empty value removes it. Cloudflare's docs don't say whether the "Add TLS client auth headers" managed transform strips client-sent `cf-cert-*` headers, so the hub doesn't rely on it. |
| `PROXY_SECRET` | Other processes on the server talking to the hub directly with forged headers |
| Device registry in the hub | Lets you revoke a device in the app immediately; also revoke it in Cloudflare |

### Which hostname does nginx see?

The public one. With the proxy on, DNS for `notify.example.com` returns
Cloudflare's addresses instead of yours. Cloudflare then connects to your
server's IP, taken from the same DNS record, and sends **the original name**
both as the TLS SNI and as the `Host` header. So nginx keeps
`server_name notify.example.com`, and the Cloudflare Origin Certificate is
issued for that same name.

This holds even if the record is a CNAME to your provider's hostname, such as
`myvps.provider.net`. Cloudflare only uses that name to find the IP.

You don't need a separate origin hostname. A public (grey-cloud) name for
the server, such as `origin.example.com`, would reveal its IP and let
attackers bypass Cloudflare. The name could differ only if you configure
Cloudflare Origin Rules to override the Host header or SNI, or use Cloudflare
Tunnel. This setup uses neither.

## Setup

Replace `notify.example.com` with your hostname throughout.

### 1. Cloudflare: DNS and TLS

1. Add the hostname as a **proxied** (orange cloud) DNS record pointing at
   your server.
2. **SSL/TLS → Overview**: set the encryption mode to **Full (strict)**.
3. **SSL/TLS → Origin Server**: create an **Origin Certificate** for the
   hostname. It's free and lasts up to 15 years. Save the certificate and key
   on the server as `/etc/ssl/notifyhub/origin.pem` and `origin.key` (key:
   `chmod 600`). A Let's Encrypt certificate works too.
4. **SSL/TLS → Origin Server**: turn on **Authenticated Origin Pulls**.
5. **SSL/TLS → Edge Certificates**: turn on **Always Use HTTPS**.

### 2. Cloudflare: client certificates (mTLS)

1. **SSL/TLS → Client Certificates → Edit hosts**: add `notify.example.com`.
2. Per device: **Create Certificate**. Let Cloudflare generate the key, or
   paste a CSR. Download the certificate (PEM) and, if Cloudflare generated
   it, the private key.

### 3. Cloudflare: WAF rule

**Security → WAF → Custom rules → Create rule**, action **Block**, expression:

```
(http.host eq "notify.example.com"
 and not (cf.tls_client_auth.cert_verified and not cf.tls_client_auth.cert_revoked)
 and not (http.request.method eq "POST"
          and http.request.uri.path in {"/api/notify" "/api/register"}))
```

### 4. Cloudflare: transform rule

**Rules → Transform Rules → Modify Request Header → Create rule**:

- **When incoming requests match**: `http.host eq "notify.example.com"`.
  Don't add other conditions. The rule must run on **every** request so that
  it always overwrites or removes a client-sent header.
- **Then**:
  - **Set dynamic** `X-NotifyHub-Cert-Sha256` = `cf.tls_client_auth.cert_fingerprint_sha256`
  - **Set static** `X-NotifyHub-Edge` = the `CF_EDGE_SECRET` value from
    `/opt/notifyhub/config/notifyhub.env`

### 5. Cloudflare: leave Bot Fight Mode off

**Security → Bots**: keep Bot Fight Mode off. It can serve challenge pages to
`curl` and script senders on `/api/notify`.

### 6. Server: hub config

In `/opt/notifyhub/config/notifyhub.env`:

```
RECEIVER_AUTH=cloudflare
# CF_EDGE_SECRET and PROXY_SECRET were generated by the installer
```

Then run `sudo systemctl restart notifyhub`.

### 7. Server: Cloudflare IP ranges, origin-pull CA, firewall

Run this as part of the web server setup in step 8. By default it only
writes the files. Add `--apply-firewall` once the web server works, to load
the firewall allowlist.

```bash
sudo /opt/notifyhub/scripts/cloudflare-sync.sh                    # files only
sudo /opt/notifyhub/scripts/cloudflare-sync.sh --apply-firewall   # also load the firewall allowlist
```

This writes the following to `/opt/notifyhub/config/cloudflare/`:

- `realip.conf`: nginx trusts `CF-Connecting-IP` only from Cloudflare's ranges.
- `origin-pull-ca.pem`: the CA for Authenticated Origin Pulls.
- `nftables.nft`: only Cloudflare may connect to ports 80 and 443. It's
  loaded only with `--apply-firewall`, after a check with `nft -c`.

To keep these current, run it weekly, for example from
`/etc/cron.d/notifyhub-cloudflare`:

```
17 4 * * 1  root  /opt/notifyhub/scripts/cloudflare-sync.sh --quiet --reload
```

The firewall rules don't survive a reboot on their own. Add
`include "/opt/notifyhub/config/cloudflare/nftables.nft"` to
`/etc/nftables.conf`.

Don't also load `deploy/nftables-notifyhub.nft`. Its per-IP connection limit
would throttle Cloudflare itself.

### 8. Server: nginx

Do this before step 7 loads the firewall, so you can still test directly.

1. **Check nginx.** Any version works. It needs the realip module, which the
   Debian, Ubuntu and nginx.org packages include:

   ```bash
   nginx -v
   nginx -V 2>&1 | grep -o with-http_realip_module    # must print the module name
   ```

2. **Origin certificate** (from step 1.3):

   ```bash
   sudo install -d -m 0755 /etc/ssl/notifyhub
   sudo install -m 0644 origin.pem /etc/ssl/notifyhub/origin.pem
   sudo install -m 0600 origin.key /etc/ssl/notifyhub/origin.key
   ```

3. **Cloudflare files without the firewall yet** (real-IP list and
   origin-pull CA):

   ```bash
   sudo /opt/notifyhub/scripts/cloudflare-sync.sh
   ```

4. **Site file.**

   On Debian/Ubuntu:

   ```bash
   sudo cp deploy/nginx-notifyhub-cloudflare.conf /etc/nginx/sites-available/notifyhub
   sudo sed -i 's/notify\.example\.com/hub.yourdomain.com/g' /etc/nginx/sites-available/notifyhub
   sudo ln -sf /etc/nginx/sites-available/notifyhub /etc/nginx/sites-enabled/notifyhub
   sudo rm -f /etc/nginx/sites-enabled/default        # only if nothing else uses it
   ```

   On RHEL/Fedora, copy the file to `/etc/nginx/conf.d/notifyhub.conf`
   instead and run the same `sed` on it.

   If `LISTEN` in `notifyhub.env` isn't `127.0.0.1:8080`, change the three
   `proxy_pass` lines.

5. **Turn on Authenticated Origin Pulls in Cloudflare first** (step 1.4),
   then load the config:

   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```

   With `ssl_verify_client on`, nginx refuses every connection that doesn't
   present Cloudflare's origin-pull certificate. That includes your own direct
   tests, and Cloudflare too if origin pulls are still off.

6. **Test through Cloudflare:**

   ```bash
   curl -s -o /dev/null -w '%{http_code}\n' https://hub.yourdomain.com/                 # 403 (Cloudflare WAF)
   curl -s https://hub.yourdomain.com/api/notify -X POST -d '{}'                        # {"error":"invalid, revoked or missing sender key"}
   sudo tail -n 3 /var/log/nginx/notifyhub.access.log                                   # your real IP, not a Cloudflare one
   ```

   The second response comes from the hub. It proves the whole path works:
   Cloudflare → origin pull → nginx → hub.

7. **Then load the firewall:**

   ```bash
   sudo /opt/notifyhub/scripts/cloudflare-sync.sh --apply-firewall
   ```

   Only ports 80 and 443 are restricted. SSH isn't affected.

#### Troubleshooting

| Symptom | Cause |
|---|---|
| Cloudflare error page **521** | nginx isn't reachable: not running, not listening on 443, or the firewall is dropping Cloudflare (re-run `cloudflare-sync.sh`) |
| **525** / **526** | TLS between Cloudflare and nginx: the origin certificate is missing, or doesn't match the hostname in Full (strict) mode |
| **400** "No required SSL certificate was sent" | Authenticated Origin Pulls is off in Cloudflare while nginx requires it |
| **403** HTML page from Cloudflare | WAF rule: no valid client certificate. Expected without one. |
| **403** JSON `client certificate not recognised` | From the hub: transform rule missing or wrong (header names, `CF_EDGE_SECRET` value), or the device isn't registered (`notifyhub devices`) |
| **502** | The hub isn't running: `systemctl status notifyhub`, `journalctl -u notifyhub` |
| **429** | Rate limit (nginx or hub) |
| Cloudflare IPs in `notifyhub.access.log` | `realip.conf` not included, or out of date |
| `nginx -t`: unknown directive `set_real_ip_from` | nginx built without the realip module; use a distro or nginx.org package |
| `nginx -t`: `"http2" directive is unknown` | An old config with `http2 on;` on nginx < 1.25.1; use `listen 443 ssl http2;` as in the shipped file |

### 8b. Using Apache instead of nginx

Use `deploy/apache-notifyhub-cloudflare.conf` in place of the nginx file:

```bash
sudo a2enmod ssl proxy proxy_http headers remoteip
sudo /opt/notifyhub/scripts/cloudflare-sync.sh   # writes apache-remoteip.conf + origin-pull CA only
# merge apache-notifyhub-cloudflare.conf into your <VirtualHost *:443>, set ServerName
sudo apache2ctl configtest && sudo systemctl reload apache2
```

The installer writes `/opt/notifyhub/config/apache-proxy.conf`, which the
site includes for the `PROXY_SECRET` header. Apache has no built-in per-IP
request limiting like nginx's `limit_req`, so the hub's own rate limits are
the ones that apply. With `--reload`, `cloudflare-sync.sh` reloads
Apache (`apache2` or `httpd`) when the Cloudflare lists change.

### 9. Server: fail2ban

Banning at the local firewall does nothing behind Cloudflare, because every
connection comes from Cloudflare. Ban through Cloudflare's API instead:

```bash
sudo cp deploy/fail2ban/filter.d/notifyhub.conf /etc/fail2ban/filter.d/
sudo cp deploy/fail2ban/jail.d/notifyhub-cloudflare.local /etc/fail2ban/jail.d/
sudo chmod 640 /etc/fail2ban/jail.d/notifyhub-cloudflare.local
# fill in cfzone (Zone ID) and cftoken (API token, Zone > Firewall Services > Edit)
sudo fail2ban-client reload
```

Use it **instead of** `notifyhub.local`. Bans become IP Access Rules on your
zone.

### 10. Devices

For each device:

1. Build a `.p12` from the certificate and key downloaded from Cloudflare.
   Use `-legacy` encryption so iOS can import it.

   ```bash
   openssl pkcs12 -export -legacy -inkey phone.key -in phone.pem \
     -name "Notify Hub phone" -out phone.p12
   ```

2. Install it on the device:
   - iPhone: open it, then **Settings → Profile Downloaded → Install**.
   - Android: **Settings → Security → Install a certificate → VPN & app user
     certificate**.
3. Register the certificate with the hub. Send only the certificate, never the
   key:

   ```bash
   sudo /opt/notifyhub/bin/notifyhub device add "My iPhone" -cert phone.pem
   ```

   Or, from a device that already works: **Device → Add a device**, and paste
   the PEM.
4. Delete `phone.key` and `phone.p12` from wherever you built them.

`notifyhub cert issue` isn't available in this mode, because the hub's own CA
isn't trusted by Cloudflare on the Free plan.

### 11. Check it

```bash
# Direct to the origin IP: must fail (firewall drops it)
curl -m 5 -k https://<server-ip>/ ; echo "exit $?"

# Through Cloudflare without a client certificate: 403 from Cloudflare
curl -s -o /dev/null -w '%{http_code}\n' https://notify.example.com/

# With the device certificate: 200
curl -s -o /dev/null -w '%{http_code}\n' --cert phone.pem --key phone.key https://notify.example.com/api/admin/me

# Sender: no certificate, bearer key
curl -X POST https://notify.example.com/api/notify \
  -H "authorization: Bearer <senderKey>" -H 'content-type: application/json' -d '{"body":"hello"}'
```

## Revoking a device

Do both:

- In the hub: in the app, **Device → Revoke**, or
  `sudo /opt/notifyhub/bin/notifyhub device revoke ID`. This takes effect immediately.
- In Cloudflare: **SSL/TLS → Client Certificates → Revoke**. The WAF rule
  then blocks the device at the edge.

## Trade-offs

**What you gain**
- Cloudflare absorbs floods and hides the server's IP.

**What it costs**
- **Privacy:** Cloudflare decrypts all traffic to the hub, including
  notification text and sender keys. Push delivery to devices (hub →
  Apple/Google → device) doesn't go through Cloudflare and stays end-to-end
  encrypted.
- **Origin IP:** if the hub was reachable directly before, its IP may be in
  DNS history, certificate transparency logs or scanner data. A new IP is
  the clean option.
- **Certificate management:** certificates come from the Cloudflare
  dashboard, at most 100 per zone on the Free plan, plus an `openssl` step.
- **More pieces:** the WAF rule, the transform rule, Authenticated Origin
  Pulls, the sync job and the Cloudflare fail2ban action.
- **Still unverified:** whether the iPhone Home Screen app presents the
  client certificate. That's the same open question as in `mtls` mode.

To go back, set `RECEIVER_AUTH=mtls`, use `nginx-notifyhub.conf` and remove
the `notifyhub_cloudflare` nftables table. Devices registered by certificate
stay in the hub's list; revoke them if they're no longer used.

## Sources

- [Enable mTLS](https://developers.cloudflare.com/ssl/client-certificates/enable-mtls/)
- [Create a client certificate](https://developers.cloudflare.com/ssl/client-certificates/create-a-client-certificate/)
- [Bring your own CA (Enterprise only)](https://developers.cloudflare.com/ssl/client-certificates/byo-ca/)
- [Request header transform rules](https://developers.cloudflare.com/rules/transform/request-header-modification/)
- [Available Managed Transforms](https://developers.cloudflare.com/rules/transform/managed-transforms/reference/)
- [`cf.tls_client_auth.cert_fingerprint_sha256`](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.tls_client_auth.cert_fingerprint_sha256/)
- [Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/)
- [Cloudflare IP ranges](https://www.cloudflare.com/ips/)
- [fail2ban `cloudflare-token` action](https://github.com/fail2ban/fail2ban/blob/master/config/action.d/cloudflare-token.conf)
