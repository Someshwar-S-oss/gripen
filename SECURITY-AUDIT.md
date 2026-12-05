# Gripen security audit

Date: 2026-12-05 · Commit: `043ddcf` · Scope: all Go code (`cmd/`, `internal/`), the Preact UI, generated config (Caddy, systemd, nftables), dependencies.

Method: manual source review of every file in the web, API and root layers, against the OWASP Top 10 (2021); `govulncheck`, `go vet`, `go test`, `npm audit`; secret scan of the repo. This is a static review: no live server was attacked.

## Remediation status (2026-12-05)

All findings below have been fixed in the working tree, which isn't committed yet. `go vet` and `go test` pass, `govulncheck` is clean, and the arm64 build compiles.

| # | Fix | How it was checked |
|---|---|---|
| C1 | `runBuild` gives root's `systemd-run` a fixed env. The site env and command travel on stdin to `gripen _build`, which applies them only after the drop to the site user, points stdin at `/dev/null`, and execs `/bin/sh`. ([release.go](internal/root/release.go)) | Reproduced in WSL with a real `LD_PRELOAD` .so. With the old code it loaded as uid 0; with the new code it loads only as the unprivileged uid. The build still sees its variables. |
| C2 | Restore imports run through `runClient`: as the new `gripen-sql` user, logged in as the database's own user (not MariaDB root), in a scope that is stopped afterwards. MariaDB also gets `--sandbox` when the client supports it. ([dbclient.go](internal/root/dbclient.go), [backup.go](internal/root/backup.go)) | `TestClientArgs` |
| H1 | Every site response served on the panel's host gets `+Content-Security-Policy: sandbox …` (no `allow-same-origin`), and `Service-Worker-Allowed` and `Clear-Site-Data` are stripped. The page gets an opaque origin, so its requests to `/admin` are cross-site: the Strict cookie isn't sent and `CrossOriginProtection` rejects them. The panel now also sends `CORP: same-origin`, and it ignores planted same-name cookies. `/admin` and `/<site>` both keep working on the same host. ([system.go](internal/root/system.go), [web.go](internal/web/web.go)) | `caddy validate` passes on the generated config. A live Caddy check showed the app's own CSP is kept and the sandbox policy added. In a real browser, the page's origin was `null`, `fetch('/admin/…')` was blocked, and localStorage and cookies were blocked. `TestCaddyMachineHost`, `TestSessionCookieShadowing` |
| H2 | `sealRelease` runs before every static go-live, and at root startup for releases already live. `releases/` becomes sticky and root-owned, each directory in the release becomes root-owned and not group/other-writable (taken over before it is read), symlinks must resolve inside the release (checked via `os.Root`), and the release's inode is re-checked at the end. | `TestSeal`, run as root: absolute, `..` and chained-link escapes are all refused. |
| M1 | The panel's console, import and export call root's `POST /dbclient/{engine}/{name}`, which uses the same `runClient`. gripen-web runs no programs anymore, and its unit adds `NoExecPaths=/`. The unit is refreshed on upgrade. | `TestClientArgs`, `TestRoutes`, existing `TestDBOutput` |
| M2 | Attempts are counted before bcrypt (`take`). IPv6 clients are grouped by /64. A full limiter map evicts expired and non-blocking entries instead of clearing everything. After 10 wrong TOTP codes sent with the correct password, sign-in locks for 15 minutes and an alert is sent. | `TestLimiter` |
| M3 | `install` and `admin-reset` write the panel's state as the gripen user (`gripen _webstate`). `chownTree` walks through `os.Root`, and gripen-web is stopped during a reset. | Compiles; not run on a server |
| L1 | Each release log is capped at 8 MB. `releaseLog` streams the last 8 MB. | — |
| L2 | The deploy key is opened with `O_NONBLOCK` and must be a regular file. | — |
| L3 | The downloaded Caddy is checked, and `caddy validate` is run, as the caddy user through `runuser`. It still can't be pinned to a hash, because caddyserver.com builds it on request. | — |
| L4 | The site user gets a read-only descriptor of the restore file. | — |
| L5 | `InternalHost` rejects link-local, metadata, unspecified and multicast addresses for proxy upstreams, Git hosts and the SMTP host. | `TestNormalize` cases |

Not changed (informational): update-manifest expiry, Node GPG verification, webhook replay IDs, and `Host`-derived URLs in token and webhook dialogs. Also, a hostname that *resolves* to a metadata address isn't caught, since checks happen when the setting is saved.

**Checked on the test server (2026-12-05),** through gripen-root's socket as the `gripen` user after upgrading with the new install script:
- An upload deploy with an install command ran as the site user, with the site's `LD_PRELOAD` in its environment only.
- A static deploy with a symlink to `/etc/caddy/Caddyfile` was refused. Clean static deploys and a rollback went live sealed (directories `root:root 755`), and the release from before the upgrade was sealed at startup.
- `HOST/` and `HOST/<site>` send `Content-Security-Policy: sandbox …`; `/admin/` doesn't.
- On both engines, the SQL console, import and export work. MariaDB refuses `\!` ("Not allowed in the sandbox mode"), also inside a restored dump. psql's `\!` runs as `gripen-sql`. No `gripen-sql-*` scopes are left afterwards.
- Backup and restore with both databases, staged and live, work.

This run found one bug that tests had missed: the new client route clashed with `POST /db/engine/{engine}/{action}`, and gripen-root panicked at startup. The route is now `POST /dbclient/{engine}/{name}`, and `TestRoutes` registers every route.

**Not run:** `admin-reset` (it would remove the test panel's admin) and installing the WAF (not installed on the test server). The `runuser -u caddy` path for Caddy commands did run at startup.

## Summary

| Severity | Count |
|---|---|
| Critical | 2 |
| High | 2 |
| Medium | 3 |
| Low | 5 |

The groundwork is good. Validation is strict, there's a real privilege split with peer-credential checks, nftables, Caddy and systemd config is generated safely, signed updates are correct, and the crypto is sound.

The serious problems are places where root runs something the tenant or the panel controls: the environment, a SQL client, or a symlink. Put together, they form a chain:

> any hosted site's JS (H1) → admin's panel session → set `LD_PRELOAD` + deploy (C1) → **root**

Fix H1 and C1 first.

---

## Critical

### C1. Root code execution through a site environment variable (`LD_PRELOAD`)
- **Where:** [release.go:129](internal/root/release.go:129) `runBuild`, [release.go:459](internal/root/release.go:459) `installEnv`, [api.go:265](internal/api/api.go:265) `ValidateEnv`
- **Problem:** `systemd-run` is executed by gripen-root as uid 0, with no `Credential`, and `cmd.Env` includes every site env var. `ValidateEnv` accepts any `[A-Za-z_]` key, so `LD_PRELOAD` gets through. glibc honours it for root here, because this is not a setuid exec.
- **Exploit:** a panel admin or a compromised gripen-web:
  1. Deploys an archive containing `p.so`.
  2. Sets `LD_PRELOAD=/srv/sites/x/releases/<id>/p.so`.
  3. Sets any install command and redeploys.

  The constructor in `p.so` runs as root. A crafted backup's `env.json` gets there too.
- **Fix:** Don't pass site env to root's `systemd-run`. Run it with a fixed minimal env, and hand the site env to the child only, for example through `-p EnvironmentFile=` / `--setenv`, or through a wrapper that runs after the uid drop. As defence in depth, also reject `LD_*`, `GCONV_PATH`, `MALLOC_*` and similar keys in `ValidateEnv`.

### C2. Backup restore pipes untrusted SQL into a root-run `mariadb`/`psql` client
- **Where:** [backup.go:442](internal/root/backup.go:442) `importDump`
- **Problem:** The `db/*.sql` file inside an uploaded backup is fed to the client's stdin:
  - `mariadb --protocol=socket` runs as OS root and is MariaDB root through unix_socket auth.
  - `psql` also runs as OS root.

  Both clients run meta-commands found in their input: `\! cmd` runs a shell command, and psql also has `\copy … from program` and `\i /etc/shadow`. On top of that, MariaDB-root SQL can grant itself access to every tenant's database.
- **Exploit:** Restore a backup whose dump contains `\! id > /root/pwned`, with "restore databases" ticked.
- **Fix:**
  - Run the import client as an unprivileged OS user, logged in as the database's own user, not as root.
  - Pass `--sandbox` to `mariadb`.
  - For psql, reject any line that starts with `\`, or prepend `\restrict` on psql 17.6 or later.

## High

### H1. Every hosted site shares the panel's origin
- **Where:** [system.go:404](internal/root/system.go:404) `caddyConfig`
- **Problem:** With a panel host set, every site is served at `https://HOST/<site>/`, the same origin as `https://HOST/admin/`. Script on any site page can `fetch('/admin/...')` with the admin's cookie and read the response.

  None of the existing defences block this, because they only stop cross-site requests:
  - SameSite=Strict on the cookie
  - `CrossOriginProtection`
  - CSP

  The README tip only advises giving sites their own domains. The `/NAME/` routes are generated anyway.
- **Exploit:** A tenant, a malicious repo, or an XSS bug in any hosted app needs the admin to open one page under `HOST/<site>/`. That gives full panel control, and through C1, root.

  A site can also claim the panel host as its domain and be served at `/` on the same origin. A site can also plant a `__Secure-gripen` cookie with `Path=/admin` to fix the admin's session.
- **Fix:** Never serve tenant content on the panel's host. Either serve path routes on a separate host such as `sites.HOST`, or drop them and use only the site's own domains. Refuse `panel.Host` as a site domain.

### H2. Static sites can serve any file the caddy user can read, including all TLS private keys
- **Where:** [extract.go:126](internal/root/extract.go:126), [system.go:350](internal/root/system.go:350)
- **Problem:** The extractor's symlink check is purely lexical: `IsLocal(path.Join(dir, link))`. Links can be chained so that each one passes the check but physically climbs one directory, for example `s -> .`, `t -> s/..`, `u -> t/..`, and so on. That reaches `/`.

  Caddy's `file_server` follows symlinks. There are also easier ways in:
  - Git clones can contain absolute symlinks.
  - A static site's install command can simply run `ln -s`.
- **Exploit:** A deploy-token holder, a malicious repo or a malicious archive requests `GET https://site/k`, which serves Caddy's ACME and TLS private keys for every domain, including the panel's.
- **Fix:**
  - When extracting, resolve each link target against the links already created, or reject link targets that pass through another symlink.
  - After a clone or build, reject symlinks that resolve outside the release.
  - Don't let the serving user read Caddy's data directory. One way is to serve static sites from a separate Caddy process or user.

## Medium

### M1. The panel's SQL console and `.sql` import run unsandboxed CLI clients, giving a shell as gripen-web
- **Where:** [dbweb.go:121](internal/web/dbweb.go:121), [dbweb.go:435](internal/web/dbweb.go:435)
- **Problem:** This is the same meta-command issue as C2, with lower privilege: the clients run as the `gripen` user. An admin who imports a third-party dump containing `\! …` gives the dump's author a shell inside gripen-web. That user can read and change `state.json`, which holds:
  - TOTP secret and password hash
  - backup AES key
  - Google refresh token
  - SMTP and Telegram secrets

  The same user can also talk to the root socket, which chains to C1.

  SQLite is already handled correctly, because it runs with `sqlite3 -safe`.
- **Fix:** Use `mariadb --sandbox`. For psql, reject `\` meta-command lines on import and in the console, or use `\restrict` on psql 17.6 or later.

### M2. Login rate limiting can be bypassed
- **Where:** [web.go:356](internal/web/web.go:356), [auth.go:197](internal/web/auth.go:197)
- **Problem:** There are three gaps:
  - `blocked()` is checked before bcrypt, but the strike is recorded after it. Parallel requests from one IP all pass the check.
  - The limit is per exact IP. One IPv6 /64 gives an attacker 2^64 fresh addresses.
  - `clear(l.m)` at 10 000 entries wipes every IP's strikes, the attacker's included.

  There is no per-account lockout.
- **Impact:** Someone who already has the password can keep guessing TOTP codes at about 8 tries a second, limited by bcrypt. That is an expected success in about 12 hours.
- **Fix:**
  - Count the strike before checking the password.
  - Key IPv6 addresses by /64.
  - Add a global or per-account failure budget, for example a short delay after N failures in a window.
  - Evict the oldest entries instead of clearing the whole map.

### M3. `chown` race during `admin-reset` and `install`
- **Where:** [server_linux.go:363](cmd/gripen/server_linux.go:363)
- **Problem:** Root runs `WalkDir` and `Lchown` over `/var/lib/gripen/web`, a directory owned by gripen, while gripen-web is still running. A compromised gripen-web can swap a subdirectory for a symlink between the walk and the chown. `Lchown` only protects the last path component, so this can make root chown files like `/etc/shadow` to gripen.
- **Fix:** Stop gripen-web first, and chown only the files root itself just created, using `f.Chown` on the open file descriptor or walking with `os.Root` and `O_NOFOLLOW`.

## Low

| # | Issue | Where | Fix |
|---|---|---|---|
| L1 | Build logs grow without limit, and `releaseLog` reads the whole file with `os.ReadFile`. A noisy build can fill the disk or run gripen-root out of memory. | [release.go:80](internal/root/release.go:80), [release.go:815](internal/root/release.go:815) | Cap each log file's size and read only its tail. |
| L2 | `deployKey` opens a file in the site's home directory without `O_NONBLOCK`. A FIFO at that path hangs a root goroutine on every site read. | [release.go:675](internal/root/release.go:675) | Open with `O_NONBLOCK` and require a regular file. |
| L3 | The WAF Caddy build is downloaded with only HTTPS as a check, run as root, and installed as `/usr/bin/caddy`. | [security.go:65](internal/root/security.go:65) | Pin a hash or verify a signature. |
| L4 | The restore temp file is handed to the site-user child as a read-write file descriptor, and root reads it again afterwards. With `ptrace_scope=0`, the tenant could rewrite the dump in between. | [backup.go:322](internal/root/backup.go:322) | Pass the child a read-only file descriptor. |
| L5 | The proxy upstream, git repo host and SMTP host accept internal addresses such as `127.0.0.1` and `169.254.169.254`. Only the admin can set these, so this is SSRF by an admin only. | [api.go:250](internal/api/api.go:250), [alerts.go:59](internal/web/alerts.go:59) | Optionally block link-local and metadata ranges. |

Informational:
- The update manifest has no expiry, so a mirror could keep serving an old version (a freeze attack).
- The Node runtime is checked against `SHASUMS256.txt` fetched over HTTPS only, with no GPG signature check.
- GitHub webhooks have no replay protection on the delivery ID. A replay only re-triggers a build.
- The token and webhook URLs shown to the admin are built from the request's `Host` header.

---

## OWASP Top 10 (2021) results

| Category | Result | Notes |
|---|---|---|
| **A01 Broken Access Control** | ❌ Fail | H1 (sites share the panel origin), H2 (symlink file read), M3 (chown race). Otherwise good: every panel route needs a session, deploy tokens are scoped to one site, and root checks the caller's uid on its socket (`SO_PEERCRED`, root and gripen only). |
| **A02 Cryptographic Failures** | ✅ Pass | bcrypt cost 12; 72-byte password limit enforced; `crypto/rand` everywhere; AES-256-GCM in STREAM form for backups; ed25519-signed updates; TLS 1.2 minimum; HSTS; secrets stored 0600 and never sent back to the UI. |
| **A03 Injection** | ❌ Fail | C1 (env injection), C2 and M1 (SQL client meta-commands). Clean elsewhere: Caddyfile, systemd and nftables output is built from validated fields; DB names follow strict regexes; the table browser only uses table names that match a regex and exist; git args use `--` and `GIT_ALLOW_PROTOCOL`; Preact escapes everything it renders, and there's no `innerHTML` anywhere. |
| **A04 Insecure Design** | ⚠ Partial | The privilege split is the right design, but C1 and C2 cross it, and H1 is a design choice. L1 and L2 are resource-exhaustion issues. |
| **A05 Security Misconfiguration** | ✅ Pass (one exception) | Strict CSP (`script-src 'self'`, `frame-ancestors 'none'`), nosniff, COOP, Referrer-Policy, `no-store` caching; gripen-web and site units are tightly sandboxed by systemd; DB engines are off by default. The exception is the H1 routing default. |
| **A06 Vulnerable Components** | ✅ Pass | `govulncheck`: no vulnerabilities. `npm audit`: 0 across 136 packages. Only two Go dependencies (`x/crypto`, `rsc.io/qr`). L3 is the one unpinned download. |
| **A07 Identification & Auth Failures** | ⚠ Partial | Strong: password plus TOTP, TOTP codes can't be replayed, constant-time comparisons, a dummy hash for unknown usernames, 30-minute idle and 12-hour absolute session limits, `HttpOnly`, `Secure` and `SameSite=Strict` cookies, all sessions ended on password change. Weak: the M2 rate-limiter bypasses. |
| **A08 Software & Data Integrity** | ⚠ Partial | Signed self-update is done right (signature, hash and size checked, no downgrade, version re-checked). Weak: C2 (untrusted backup data reaches a root client), L3, L4, and Node checked by hash only. |
| **A09 Logging & Monitoring** | ✅ Pass | Auth failures are logged in a fail2ban-ready format; every root operation records the acting user; alerts go out by Discord, Telegram or email; secrets are redacted from errors. One suggestion: also alert on successful admin sign-in from a new IP. |
| **A10 SSRF** | ✅ Pass | Unauthenticated requests can't trigger any outbound fetch. Outbound targets set by the admin are limited (L5). The Discord URL is restricted by regex, Telegram's host is fixed, and Drive upload URLs are checked against `googleapis.com`. |

## Tool output

- `govulncheck ./...`: No vulnerabilities found (Go 1.27.4)
- `go vet ./...`: clean · `go test ./...`: pass
- `npm audit`: 0 vulnerabilities
- Secret scan (API keys, private keys, tokens, webhook URLs) over all tracked files: nothing found
