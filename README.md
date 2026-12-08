# Notify Hub

A self-hosted notification hub. Any service can `POST` a message to it, and it
delivers the message as a native push notification to your phone and desktop
through the open Web Push standard. You don't need a native app or a
third-party notification service: the client is an installable web app (PWA).

The server is a single Go binary with the PWA embedded. It listens on loopback
behind nginx, keeps its state in one JSON file and is managed by systemd.

```
 senders ── bearer key ──▶ ┐
                           ├─ nginx :443 ─▶ notifyhub (127.0.0.1:8080) ── Web Push ──▶ Apple / Google / Mozilla ──▶ devices
 your devices ─ client cert ▶ ┘
```

## Security model

One domain and one port serve both kinds of client. nginx asks every client for
a certificate but requires one only outside the sender endpoints.

| Who | Paths | How they authenticate |
|---|---|---|
| **Senders** (scripts, CI, services) | `POST /api/notify`, `POST /api/register` | Bearer **sender key** (`SENDER_AUTH=key`), checked by the hub. A one-time registration token is exchanged for the key. |
| **Receivers** (your phone and PC) | everything else: the app, the service worker, the admin API | **Client certificate (mTLS)** (`RECEIVER_AUTH=mtls`). nginx verifies it against the hub's private CA and returns 403 without one. The hub maps the certificate's fingerprint to a device, so revoking a device takes effect immediately. |
| **You, on the server** | the local API | The admin key in `data/admin-key.txt`, used by the `notifyhub` CLI |

nginx sends a `PROXY_SECRET` header with every request. Without it, the hub
ignores the certificate headers, so other processes on the server can't forge
them.

Rejections happen in layers, cheapest first:

1. **nftables** (optional, `deploy/nftables-notifyhub.nft`): a per-IP limit on
   new connections, enforced in the kernel.
2. **fail2ban** (`deploy/fail2ban/`): bans IPs that keep getting 400, 401, 403
   or 429 responses.
3. **nginx**: rejects clients without a certificate, limits connections and
   requests per IP, caps body size and times out slow clients.
4. **The hub**:
   - per-IP limits on `/api/notify` (default 60/min) and on the API (300/min);
   - a hub-wide cap on notifications (120/min), so many IPs together can't
     flood your devices;
   - bad keys are rejected without touching the disk or sending any push.

Two more measures:
- Use a wildcard TLS certificate (`*.example.com`). Every Let's Encrypt
  certificate appears in public Certificate Transparency logs, which scanners
  watch for new hostnames. A wildcard keeps the hub's hostname out of them.
- Pick an unguessable subdomain.

**Behind Cloudflare** (`RECEIVER_AUTH=cloudflare`): Cloudflare's proxy
absorbs floods and hides the server's IP. It checks the client certificates
itself, using Cloudflare-issued certificates on the Free plan, and the hub
recognises devices by the fingerprint a Cloudflare transform rule forwards.
Setup and trade-offs: [deploy/cloudflare.md](deploy/cloudflare.md).

Fallbacks: `RECEIVER_AUTH=token` uses pairing codes and device tokens instead
of certificates, and `none` turns the check off (as does `SENDER_AUTH=none`).

## Quick start

On the server:

```bash
make build                         # dist/notifyhub-<version>-linux-{amd64,arm64}
sudo deploy/install.sh install     # installs to /opt/notifyhub and starts the service
```

1. Edit `/opt/notifyhub/config/notifyhub.env`: set `VAPID_SUBJECT` to your
   contact address, then run `sudo systemctl restart notifyhub`.
2. Set up nginx:

   ```bash
   sudo cp deploy/nginx-notifyhub.conf /etc/nginx/sites-available/notifyhub
   # edit server_name and the certificate paths
   sudo ln -s /etc/nginx/sites-available/notifyhub /etc/nginx/sites-enabled/
   sudo nginx -t && sudo systemctl reload nginx
   ```

3. Set up fail2ban, and optionally nftables:

   ```bash
   sudo cp deploy/fail2ban/filter.d/notifyhub.conf /etc/fail2ban/filter.d/
   sudo cp deploy/fail2ban/jail.d/notifyhub.local  /etc/fail2ban/jail.d/
   sudo fail2ban-client reload
   sudo nft -c -f deploy/nftables-notifyhub.nft && sudo nft -f deploy/nftables-notifyhub.nft
   ```

4. Issue a certificate for your phone:

   ```bash
   sudo notifyhub cert issue "My iPhone"   # writes My-iPhone.p12 and prints its password
   ```

   Send the file to the phone (AirDrop, or email it to yourself), install it,
   then delete the file. On iPhone: open the file, then **Settings → Profile
   Downloaded → Install**. On Android: **Settings → Security → Install a
   certificate → VPN & app user certificate**.
5. On the phone, open `https://notify.example.com` and add it to the Home
   Screen. On iPhone, Web Push works only from the Home Screen app (iOS 16.4
   or later). Open it from there and tap **Device → Enable notifications**.
6. Add a sender, either in the app under **Senders → Add sender** or with
   `sudo notifyhub sender add CI https://ci.example.com`. The service exchanges
   the one-time token for its key, then sends:

   ```bash
   curl -X POST https://notify.example.com/api/register \
     -H 'content-type: application/json' -d '{"token":"<oneTimeToken>"}'
   # → {"senderId":"…","name":"CI","key":"<senderKey>"}

   curl -X POST https://notify.example.com/api/notify \
     -H 'authorization: Bearer <senderKey>' -H 'content-type: application/json' \
     -d '{"title":"Build","body":"v1.2 finished","url":"https://ci.example.com/runs/42"}'
   ```

More devices: **Device → Add a device** in the app issues and downloads a
`.p12`, or run `sudo notifyhub cert issue NAME` again.

## Installation layout

```
/opt/notifyhub/
├── archive/
│   ├── notifyhub-0.1.0          every installed version, kept side by side
│   ├── notifyhub-0.2.0
│   └── .activations             versions that came up healthy (used by rollback)
├── bin/notifyhub -> /opt/notifyhub/archive/notifyhub-0.2.0
├── config/
│   ├── notifyhub.env            root:<your group> 0640, created once, never overwritten
│   └── nginx-proxy.conf         root 0600, proxy headers incl. PROXY_SECRET (regenerated)
└── data/                        <you>:<your group> 0700
    ├── state.json
    ├── admin-key.txt, admin-key.sha256
    ├── ca/ca.pem, ca/ca-key.pem client CA (nginx's master process reads ca.pem as root)
    └── backups/                 state.json copied before every upgrade (10 kept)
/usr/local/bin/notifyhub -> /opt/notifyhub/bin/notifyhub
```

The systemd unit (`/etc/systemd/system/notifyhub.service`) runs
`/opt/notifyhub/bin/notifyhub -config /opt/notifyhub/config/notifyhub.env serve`.
That's the **symlink**, so switching versions is an atomic link swap plus a
restart. The service runs as the user who ran the installer (the one who
invoked `sudo`), under systemd
sandboxing and can write only to `data/`.

## Installer

```
sudo deploy/install.sh install [BINARY]   # first install or upgrade (same command)
sudo deploy/install.sh upgrade [BINARY]   # alias of install
sudo deploy/install.sh rollback [VERSION] # previous healthy version, or the given one
sudo deploy/install.sh list               # archived versions, * = active
sudo deploy/install.sh status             # active version, service state, health
sudo deploy/install.sh uninstall [--purge]
```

Options: `--keep N` keeps N archived versions (default 5, and the active one is
never pruned); `--force` replaces an archived build with the same version but
different content; `--no-start` installs without restarting.

An install or upgrade does the following:

1. Reads the version from `BINARY version`.
2. Creates the directories. No OS user is created: the service runs as the
   user who ran the installer.
3. Writes the default config if none exists, otherwise migrates the existing
   one: an old `AUTH=` line is converted, and a missing `PROXY_SECRET` is added.
4. Regenerates `nginx-proxy.conf`.
5. Archives the binary and rewrites the unit.
6. Backs up `state.json` and swaps the symlink.
7. Restarts the service and waits until `/api/health` reports the new version.
8. If the health check fails, puts the previous version back, removes the
   failed build and exits non-zero.
9. Prunes old versions.

`make package` builds `dist/notifyhub-<version>-linux-<arch>.tar.gz`. It
contains the binary, `install.sh`, the nginx, fail2ban and nftables files, and
this README.

The version comes from git tags. Release with `git tag -a v0.2.0 -m v0.2.0`
followed by `make package`. A build from commits after the last tag is
versioned like `0.1.0-3-gabc1234`, and uncommitted changes add `-dirty`.

## CLI

```
notifyhub serve | version | healthcheck
sudo notifyhub cert issue NAME [-out FILE]   # client certificate for a device (.p12 + password; mtls)
sudo notifyhub device add NAME -cert FILE    # register a device by certificate PEM (cloudflare)
sudo notifyhub devices                       # list devices and certificate expiry
sudo notifyhub device revoke ID              # its certificate stops working immediately
sudo notifyhub sender add NAME URL           # one-time sender registration token
sudo notifyhub reset-admin                   # rotate the admin key; devices keep working
sudo notifyhub approve CODE [NAME]           # pairing (RECEIVER_AUTH=token only)
```

The admin commands talk to the running server with the admin key. The CLI
reads `/opt/notifyhub/config/notifyhub.env` unless `-config` or
`NOTIFYHUB_CONFIG` says otherwise.

Certificates last 2 years (`CERT_DAYS`). Before one expires, issue a new
certificate for the device and revoke the old one. An expired or revoked
certificate gets 400 or 403 from nginx or the hub.

## Configuration

`/opt/notifyhub/config/notifyhub.env` holds `KEY=VALUE` lines. Real
environment variables take precedence.

| Key | Default | Purpose |
|---|---|---|
| `LISTEN` | `127.0.0.1:8080` | Bind address; nginx proxies to it |
| `DATA_DIR` | `./data` (installer sets `/opt/notifyhub/data`) | State, keys, client CA |
| `SENDER_AUTH` | `key` | `key` or `none` |
| `RECEIVER_AUTH` | `mtls` | `mtls`, `cloudflare`, `token` or `none` |
| `PROXY_SECRET` | — (installer generates it) | Shared with nginx; required for `mtls` and `cloudflare` |
| `CF_EDGE_SECRET` | — (installer generates it) | Sent by your Cloudflare transform rule; required for `cloudflare` |
| `CERT_DAYS` | `730` | Lifetime of issued client certificates |
| `VAPID_SUBJECT` | `mailto:admin@localhost` | Contact sent to push services |
| `TRUST_PROXY` | `true` | Rate-limit by `X-Real-IP` / `X-Forwarded-For` |
| `NOTIFY_RATE_PER_IP` | `60` | `/api/notify` requests per IP per minute |
| `NOTIFY_RATE_GLOBAL` | `120` | Notifications per minute, all senders combined |
| `API_RATE_PER_IP` | `300` | App/admin API requests per IP per minute |
| `TOKEN_TTL_MINUTES` | `15` | Sender registration-token lifetime |
| `HISTORY_MAX` | `500` | Inbox size |
| `ADMIN_KEY` | — | Supply the admin key instead of `admin-key.txt` |
| `AUTO_PAIR`, `PAIR_TTL_MINUTES` | `false`, `10` | `RECEIVER_AUTH=token` only |

## API

| Method | Path | Auth | Notes |
|---|---|---|---|
| POST | `/api/notify` | `Bearer <senderKey>` | `{title?, body, url?}`; `url` must share the sender's origin |
| POST | `/api/register` | one-time token in body | `{token}` → `{senderId, name, key}` (10/min per IP) |
| GET | `/api/health` | receiver | `{ok, version}` |
| GET | `/api/vapid` | receiver | VAPID public key |
| GET | `/api/admin/me` | receiver | current device, auth modes |
| POST | `/api/admin/subscribe` | receiver | `{subscription}` |
| POST | `/api/admin/certs` | receiver | `{name}` → new device + `.p12` (base64) and password, returned once (`mtls`) |
| POST | `/api/admin/devices` | receiver | `{name, cert}` (PEM) → register a device by certificate (`cloudflare`, `mtls`) |
| GET/POST | `/api/admin/senders` | receiver | list; create one-time token `{name, url}` |
| POST | `/api/admin/senders/{id}/revoke` | receiver | |
| DELETE | `/api/admin/senders/{id}` | receiver | |
| DELETE | `/api/admin/pending/{id}` | receiver | cancel an unused registration token |
| GET | `/api/admin/devices` | receiver | devices (and pairing requests in token mode) |
| POST | `/api/admin/devices/{id}/revoke` | receiver | |
| DELETE | `/api/admin/devices/{id}` | receiver | |
| GET/DELETE | `/api/admin/history` | receiver | |
| POST | `/api/admin/test` | receiver | test push to all subscriptions |
| POST | `/api/pair/request`, `/api/pair/status` | none | `RECEIVER_AUTH=token` only |
| POST | `/api/admin/pair/approve`, DELETE `/api/admin/pair/{id}` | receiver | `RECEIVER_AUTH=token` only |

"Receiver" means a client certificate (checked by nginx, or by Cloudflare in
`cloudflare` mode), or the admin key locally.
`body` is truncated to 500 characters and `title` to 100. Subscriptions that
the push service reports as gone (404 or 410) are removed automatically.

`scripts/notify.sh` is a small curl wrapper:
`NOTIFYHUB_URL=https://notify.example.com NOTIFYHUB_KEY=<senderKey> scripts/notify.sh "Deploy done" "Prod"`.

## Development

```bash
make test       # go vet + go test -race
make build      # static linux binaries in dist/
make icons      # regenerate PWA icons (tools/genicons)
RECEIVER_AUTH=none LISTEN=127.0.0.1:8080 DATA_DIR=./data go run ./cmd/notifyhub
```

Limitations:
- Run a single instance only, because state is one JSON file and the rate
  limiter is in memory.
- Notification text appears on lock screens, so don't put secrets in messages.
- Push delivery doesn't depend on mTLS (the server connects out to the push
  services), but opening the app does. Test the certificate on your iPhone's
  Home Screen app before relying on it.
