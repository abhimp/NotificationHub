# Notify Hub

A self-hosted notification hub. Any service can `POST` a message to it, and it
delivers the message as a native push notification to phones and desktops
through the open Web Push standard. It works on Android, and on iPhone/iPad
(iOS 16.4+) from the Home Screen app. You don't need a native app or a
third-party notification service: the client is an installable web app (PWA).

The server is a single Go binary with the PWA embedded. It listens on loopback
behind a web server (Apache or nginx), keeps its state in one JSON file and
runs under systemd.

```
 senders ── bearer key ───────┐
                              ├─ web server :443 ─▶ notifyhub (127.0.0.1:7865) ── Web Push ──▶ Apple / Google / Mozilla ──▶ devices
 people ── username/password ─┘
```

## Users and senders

- **Users** log in to the app with a username and password. Each user has their
  own senders, devices and notifications, isolated from other users.
- **Roles:** `user` (the default) or `admin`. Admins create and delete users,
  change users' roles (at least one admin is always kept), set users' passwords, and can view and manage any user's senders, devices and
  notifications (the "Viewing" selector in the app). Everyone can change their
  own password.
- **Devices:** each login is a device. Turning on notifications in the app
  subscribes that device. A password change logs out the user's other devices;
  an admin setting a user's password logs out all of that user's devices.
- **Senders** belong to a user. A user creates a one-time registration token in
  the app (Senders tab); the service exchanges it for a **bearer sender key**
  and uses that key on `POST /api/notify` or the MCP endpoint `/mcp`.
  Notifications go only to that user's devices.
- **Notifications** have a body, and optionally a title, a Markdown
  description and a link. Only the title and body travel in the push; tapping
  the notification opens it in the app, where the description is shown and the
  link opens in a new tab. A notification stays in the Inbox for 3 days (or the
  `expires_in` the sender gives), then moves to the Archive, and is deleted 30
  days later. Users can also archive or delete it themselves.

Passwords are stored as bcrypt hashes; login tokens and sender keys as SHA-256
hashes. Rate limits: login attempts per IP and per username (10/min),
`/api/notify` per IP (60/min), all notifications together (120/min), and the
app's API per IP (300/min).

## Install / update

From a clone of this repo on the server (needs git, make and Go 1.22+):

```bash
git checkout v0.2.0          # or the tag you want
./build-install.sh           # builds, then installs or updates; listens on 127.0.0.1:7865
```

Create the first admin, then log in to the app with it:

```bash
sudo /opt/notifyhub/bin/notifyhub user add yourname --admin     # asks for the password
```

Put your web server in front of `127.0.0.1:7865` (examples in `deploy/`;
behind Cloudflare see [deploy/cloudflare.md](deploy/cloudflare.md)), open the
site on your phone, add it to the Home Screen (needed on iPhone), log in and
tap **Devices → Enable notifications**.

### What the installer writes

The installer writes only under `/opt/notifyhub`, plus the systemd unit.

```
/opt/notifyhub/
├── archive/notifyhub-<version>   every installed version, kept side by side
├── bin/notifyhub                 symlink to the active version
├── config/
│   ├── notifyhub.env             settings (0600, created once)
│   ├── apache-proxy.conf         Apache include (client IP header)
│   └── nginx-proxy.conf          nginx include (proxy headers)
├── data/                         state.json, local admin key
└── scripts/cloudflare-sync.sh
/etc/systemd/system/notifyhub.service
```

The unit runs `/opt/notifyhub/bin/notifyhub -config /opt/notifyhub/config/notifyhub.env serve`
(the symlink), so an update is a link swap plus a restart. The installer runs
`systemctl daemon-reload` and `systemctl restart notifyhub` and checks the hub
answers. It doesn't enable the service at boot; run
`sudo systemctl enable notifyhub` if you want that.

Switch back to an older version:

```bash
sudo ln -sfn /opt/notifyhub/archive/notifyhub-<version> /opt/notifyhub/bin/notifyhub
sudo systemctl restart notifyhub
```

`deploy/purge.sh` removes everything that installers before v0.1.6 created.

The version comes from git tags starting with `v` (`v0.2.0` builds `0.2.0`).
Commits after a tag build as e.g. `0.2.0-3-gabc1234`, uncommitted changes add
`-dirty`.

## CLI (on the server)

The CLI talks to the running hub with a local admin key in
`/opt/notifyhub/data/admin-key.txt`, so run it with `sudo`.

```
sudo /opt/notifyhub/bin/notifyhub users                      # list users
sudo /opt/notifyhub/bin/notifyhub user add NAME [--admin]    # asks for the password
sudo /opt/notifyhub/bin/notifyhub user passwd NAME           # logs out their devices
sudo /opt/notifyhub/bin/notifyhub user role NAME user|admin  # change role; at least one admin is kept
sudo /opt/notifyhub/bin/notifyhub user del NAME              # deletes their senders, devices and notifications too
sudo /opt/notifyhub/bin/notifyhub sender add USER NAME       # one-time sender registration token
sudo /opt/notifyhub/bin/notifyhub reset-admin                # rotate the local admin key
/opt/notifyhub/bin/notifyhub version | healthcheck
```

Passwords are read from the terminal, or from stdin when piped. Usernames:
1–32 characters from `a-z 0-9 . _ -`. Passwords: 8–72 bytes.

## Sending a notification

```bash
# once: exchange the one-time token from the app for a sender key
curl -X POST https://notify.example.com/api/register \
  -H 'content-type: application/json' -d '{"token":"<oneTimeToken>"}'
# → {"senderId":"…","name":"CI","key":"<senderKey>"}

curl -X POST https://notify.example.com/api/notify \
  -H 'authorization: Bearer <senderKey>' -H 'content-type: application/json' \
  -d '{"title":"Build","body":"v1.2 finished","description":"**All tests passed**","url":"https://ci.example.com/runs/42","expires_in":"12h"}'
# → {"id":"…","sent":2,"delivered":2,"expiresAt":"…"}
```

| Field | | |
|---|---|---|
| `body` | required | Shown in the push (up to 500 characters) |
| `title` | optional | Shown after the sender's name (up to 100) |
| `description` | optional | Markdown, up to 10000 characters; shown in the app only, not sent in the push |
| `url` | optional | Absolute http(s) link; shown in the app, opens in a new tab |
| `expires_in` | optional | Time in the Inbox before archiving: `30m`, `12h`, `3d`… (1m–90d, default 3d) |

`scripts/notify.sh` wraps this: `NOTIFYHUB_URL=https://notify.example.com NOTIFYHUB_KEY=<key> scripts/notify.sh "Deploy done" "Prod"`.

### As an MCP server

`/mcp` speaks the Model Context Protocol (Streamable HTTP, JSON-RPC over
POST) with one tool, `send_notification`, taking the same fields as above.
Authenticate with the sender key as a bearer token:

```bash
# Claude Code
claude mcp add --transport http notifyhub https://notify.example.com/mcp \
  --header "Authorization: Bearer <senderKey>"
```

In Claude.ai / Claude Desktop custom connectors, choose sign-in method "API
key", sent as "Authorization: Bearer". The endpoint is stateless (no sessions,
no SSE stream) and supports protocol revisions 2025-11-25, 2025-06-18 and
2025-03-26.

## Configuration

`/opt/notifyhub/config/notifyhub.env` holds `KEY=VALUE` lines; real
environment variables take precedence. Unknown keys are ignored.

| Key | Default | Purpose |
|---|---|---|
| `LISTEN` | `127.0.0.1:7865` | Bind address; the web server proxies to it |
| `DATA_DIR` | `./data` (installer: `/opt/notifyhub/data`) | State and the local admin key |
| `VAPID_SUBJECT` | `mailto:admin@localhost` | Contact sent to push services |
| `TRUST_PROXY` | `true` | Rate-limit by `X-Real-IP` / `X-Forwarded-For` from the web server |
| `LOGIN_RATE_PER_IP` | `10` | Login attempts per minute, per IP and per username |
| `NOTIFY_RATE_PER_IP` | `60` | `/api/notify` requests per IP per minute |
| `NOTIFY_RATE_GLOBAL` | `120` | Notifications per minute, all senders combined |
| `API_RATE_PER_IP` | `300` | App API requests per IP per minute |
| `TOKEN_TTL_MINUTES` | `15` | Sender registration-token lifetime |
| `HISTORY_MAX` | `500` | Inbox size per user |
| `ADMIN_KEY` | — | Supply the local admin key instead of `admin-key.txt` |

## API

| Method | Path | Who | Notes |
|---|---|---|---|
| POST | `/api/notify` | sender key | `{body, title?, description?, url?, expires_in?}` |
| POST | `/mcp` | sender key | MCP endpoint (tool `send_notification`) |
| POST | `/api/register` | one-time token | `{token}` → `{senderId, name, key}` |
| POST | `/api/login` | — | `{username, password, device?}` → `{token, user, role}` |
| GET | `/api/health`, `/api/vapid` | — | |
| POST | `/api/logout` | user | ends this device's login |
| GET | `/api/me` | user | |
| POST | `/api/me/password` | user | `{current, new}`; logs out your other devices |
| POST | `/api/subscribe` | user | `{subscription}` from the browser |
| GET | `/api/sessions` | user | logged-in devices |
| DELETE | `/api/sessions/{id}` | user | log a device out |
| GET / POST | `/api/senders` | user | list; create a one-time token `{name}` |
| POST | `/api/senders/{id}/revoke` | user | |
| DELETE | `/api/senders/{id}`, `/api/pending/{id}` | user | |
| GET / DELETE | `/api/history?state=active\|archived` | user | list or clear the Inbox or the Archive |
| GET | `/api/messages/{id}` | user | one notification, with description and link |
| POST | `/api/messages/{id}/archive` | user | archive now |
| DELETE | `/api/messages/{id}` | user | delete now |
| POST | `/api/test` | user | test push to the user's devices |
| GET / POST | `/api/users` | admin | list; create `{username, password, role}` |
| DELETE | `/api/users/{name}` | admin | the last admin can't be deleted |
| POST | `/api/users/{name}/password` | admin | `{password}`; logs out that user's devices |
| POST | `/api/users/{name}/role` | admin | `{role}`: `user` or `admin`; the last admin can't be demoted |

User endpoints take `?user=NAME` to act on another user; only admins may use it
for someone else. Logged-in requests send `Authorization: Bearer <token>`.

## Development

```bash
make test       # go vet + go test -race
make build      # static linux binaries in dist/
make icons      # regenerate PWA icons (tools/genicons)
LISTEN=127.0.0.1:7865 DATA_DIR=./data go run ./cmd/notifyhub
```

Limitations: run a single instance (state is one JSON file, rate limits are in
memory). Notification text appears on lock screens, so don't put secrets in
messages.
