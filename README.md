<p align="center">
  <img src="docs/logo.svg" width="88" height="88" alt="Gripen logo">
</p>

<h1 align="center">Gripen</h1>

<p align="center">
  <strong>A lightweight, Docker-free hosting panel for small servers.</strong><br>
  Deploy Node.js, Python and static sites to a $5 VPS with automatic HTTPS, zero-downtime releases and a clean web UI. One Go binary, nothing else to run.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-d9b77e?style=flat-square"></a>
  <img alt="Go" src="https://img.shields.io/badge/go-1.27-0b1426?style=flat-square&logo=go">
  <img alt="Platforms" src="https://img.shields.io/badge/runs%20on-Ubuntu%20%7C%20Debian-0b1426?style=flat-square">
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
    <img alt="Gripen dashboard" src="docs/screenshots/dashboard-light.png" width="900">
  </picture>
</p>

---

## Why Gripen?

Most self-hosted panels assume a big machine and a container runtime. Gripen is built for the opposite: a 1 vCPU / 1 GB server where every megabyte counts.

- **No Docker.** Apps run as sandboxed systemd services. Caddy handles routing and HTTPS.
- **Small footprint.** The panel itself uses about 25 MB of memory. Databases and extras stay off until you turn them on.
- **One binary.** The server, the web UI and the deploy CLI are the same ~10 MB executable.
- **Secure by default.** The web panel never runs as root, sign-in requires two-factor authentication, and every input that reaches the system is validated twice.

## Features

| | |
|---|---|
| **Deploys** | Upload a `.tar.gz` / `.zip` from the browser or the CLI, or build from a Git branch. Every deploy is a release you can roll back to in one click. |
| **Zero downtime** | New releases start next to the live one and only take traffic after passing a health check. |
| **Staged & scheduled releases** | Upload now, go live later, or pick a go-live time. |
| **Git & webhooks** | Build on the server from public or private repositories, automatically on every push. |
| **Site types** | Node.js, Python, static sites (with single-page-app mode) and reverse proxies. |
| **HTTPS** | Free Let's Encrypt certificates for every domain, plus a built-in DNS check. |
| **Databases** | One-click MariaDB and PostgreSQL, SQLite discovery, and a built-in browser with SQL console, import and export. |
| **Backups** | Download or restore any site, or schedule encrypted daily backups to Google Drive. |
| **Security** | nftables firewall with lock-out protection, fail2ban, an optional web application firewall (OWASP Core Rule Set) and real client IPs behind Cloudflare. |
| **Monitoring & alerts** | Live server and per-site resource graphs. Alerts to Discord, Telegram or email. |
| **Updates** | Signed self-updates, verified before they're installed. |
| **Themes** | Light and dark, following your system or chosen from the sidebar. |

<table>
  <tr>
    <td><img alt="Site page" src="docs/screenshots/site-dark.png"></td>
    <td><img alt="New site wizard" src="docs/screenshots/new-site-dark.png"></td>
  </tr>
  <tr>
    <td><img alt="Database browser" src="docs/screenshots/db-browser-light.png"></td>
    <td><img alt="Security" src="docs/screenshots/security-dark.png"></td>
  </tr>
</table>

## Quick start

**You need:** a fresh Ubuntu 22.04+/Debian 12+ server (x86-64 or ARM64) with root access, ports 80 and 443 open, and a domain pointing at it.

Any provider works: AWS, Azure, Google Cloud, DigitalOcean, Hetzner, Linode, Vultr, Oracle Cloud, or your own hardware. If your provider has a cloud firewall (security groups, network security groups, firewall rules), allow TCP 80 and 443 there too.

On the server, run:

```sh
curl -fsSL https://github.com/Someshwar-S-oss/gripen/releases/latest/download/install.sh | sudo sh
```

The script downloads the binary for your CPU, checks its checksum and asks for the panel's domain. It then installs Caddy and the Gripen services and prints a one-time setup link. Open it to create your admin account and connect an authenticator app. To skip the questions, use `sudo env GRIPEN_DOMAIN=panel.example.com sh`. Running the script again later upgrades Gripen in place.

Then open **`https://panel.example.com/admin/`**. Each site is reachable on its own domains and at `https://panel.example.com/<site-name>/`.

> [!TIP]
> Give each site its own domain for production. On the panel's address (`https://panel.example.com/<site>/`) sites run sandboxed, so they can't reach the panel: JavaScript there can't use cookies, `localStorage` or service workers, and requests to the site's own API need CORS. On their own domains, sites run without these limits.

<details>
<summary>No domain yet?</summary>

Leave the domain empty when the script asks. The panel is then served on `https://<server-ip>:2610/admin/` with a self-signed certificate. Check that the fingerprint your browser shows matches the one printed by the installer, and pass it once to the CLI with `gripen link --pin <fingerprint>`. You can add a domain later under **Settings → Server address**.
</details>

## Deploy from your computer or CI

Install the `gripen` command:

```sh
curl -fsSL https://github.com/Someshwar-S-oss/gripen/releases/latest/download/install.sh | sh     # macOS, Linux
```

```powershell
irm https://github.com/Someshwar-S-oss/gripen/releases/latest/download/install.ps1 | iex        # Windows
```

Create a deploy token on the site's page, then link your project folder to the site once:

```sh
cd my-shop-api
gripen link                    # asks for the panel URL, the site and the token
gripen link --dir dist         # also make `gripen deploy` upload ./dist by default
```

`gripen link` writes a `.gripen.json` with the panel URL and site name. Commit it: it holds no secrets. The token is stored in your user config folder, one per panel and site, so each repository deploys to its own server and site and you never switch environment variables. From anywhere inside the project:

```sh
gripen deploy                                   # upload the project (or its --dir) and go live
gripen deploy --stage ./dist                    # upload without going live
gripen deploy --at "2026-12-24 03:00"           # go live at a set time
gripen build                                    # build the site's Git branch on the server
gripen rollback                                 # back to the previous release
gripen releases                                 # list releases
gripen logs -n 100                              # recent app logs
```

In CI, set the `GRIPEN_TOKEN` secret; the committed `.gripen.json` supplies the rest. Flags (`--url`, `--site`) override the file, and `GRIPEN_URL` / `GRIPEN_SITE` are used when there is no file.

`.git`, `node_modules`, `.venv` and `.env*` are left out of uploads. Your site's install command (e.g. `npm ci --omit=dev`) runs on the server. A token can only act on its own site.

## How it works

```
                     ┌───────────────────────────── your server ─────────────────────────────┐
 browser / CLI ──▶ Caddy (HTTPS) ──▶ gripen-web ──unix socket──▶ gripen-root ──▶ systemd units
                     │                (unprivileged,              (root, fixed set      gs-<site>-a/b
                     │                 sandboxed)                  of operations)       (one user per site)
                     └──▶ your sites (by domain, or /<site-name>)
```

- **gripen-web** serves the panel and the deploy API. It runs as an unprivileged, heavily sandboxed user and can't run arbitrary commands as root.
- **gripen-root** performs a fixed set of operations (create a site, switch a release, write a Caddy route…) and re-validates every request.
- **Sites** run as their own system users in sandboxed systemd units with memory limits. Uploads are unpacked as the site user, so archive tricks can't escape the site folder.
- Sign-in uses bcrypt passwords plus TOTP codes that can't be replayed. Repeated failures are rate-limited and reported to fail2ban.
- The UI is a small Preact app embedded in the binary and served with a strict Content Security Policy.

## Server layout

| Path | Contents |
|---|---|
| `/srv/sites/<name>/` | releases, shared files and the live release of each site |
| `/etc/gripen/env/<name>.env` | environment variables (readable by root only) |
| `/etc/systemd/system/gs-<name>-{a,b}.service` | the site's service units |
| `/etc/caddy/gripen-sites.caddy` | generated routes |
| `/opt/gripen/runtimes/` | installed Node.js runtimes |
| `/var/lib/gripen/` | panel state and per-release build logs |

## Development

```sh
go test ./...                                        # Go tests
cd internal/web/ui && npm install && npm run build   # rebuild the web UI
```

The UI lives in [`internal/web/ui`](internal/web/ui) (Vite + Preact). Its build output in `ui/dist` is committed and embedded with `go:embed`, so building the Go binary never needs Node. Every page URL also answers JSON when requested with `Accept: application/json`; the UI is a thin client over those endpoints.

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### Releases

Pushing a tag such as `v0.7.0` runs [`.github/workflows/release.yml`](.github/workflows/release.yml). It builds the binaries for Linux, macOS and Windows and publishes them as a GitHub release, together with `SHA256SUMS` and the install scripts. To build one yourself:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o gripen ./cmd/gripen
```

### Signed updates

To let servers update themselves from the GitHub releases, create a key with `gripen keygen`. Store the key file's contents as the repository secret `GRIPEN_SIGNING_KEY` and the printed public key as the variable `GRIPEN_UPDATE_KEY`. The release workflow then signs every release.

You can also publish updates from your own server:

```sh
gripen keygen release.key                        # prints the public key
go build -ldflags "-X main.updateKey=<public key> -X main.updateURL=https://example.com/gripen" ./cmd/gripen
gripen sign --key release.key --version v1.2.3 --out ./out linux-amd64=./gripen
```

Upload `./out` to the update URL. Servers install a release only if its signature, checksum and size match and it's newer than what's running.

## Roadmap

- Per-site SSH/SFTP access and a file manager
- Scheduled jobs (cron) per site
- Custom certificates
- Table structure editing in the database browser

Ideas and pull requests are welcome.

## License

Gripen is free software under the [GNU Affero General Public License v3.0](LICENSE).
