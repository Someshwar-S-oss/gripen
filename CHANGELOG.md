# Changelog

## Unreleased

- `gripen link` connects a project folder to a panel and site. It writes a committable `.gripen.json` and stores the deploy token per panel and site in your user config folder, so each repository deploys to its own server without changing environment variables. `gripen deploy` with no folder uploads the linked `--dir`.
- Install scripts and GitHub releases: `curl -fsSL …/install.sh | sudo sh` on a server downloads and checks the binary, then sets up the panel. The same script (or `install.ps1` on Windows) installs the CLI on your computer. Tagged releases build Linux, macOS and Windows binaries, and sign them for self-update when a signing key is configured.
- The UI build gives the same bytes on Windows and Linux (the gzip header's OS byte is now fixed), so CI's check for an up-to-date build passes.

### Security fixes

- Install and build commands no longer pass the site's environment to a root process (an `LD_PRELOAD` variable could run code as root).
- The `mariadb`/`psql` clients for the SQL console, import, export and backup restore now run through gripen-root as an unprivileged `gripen-sql` user, logged in as the database's own user, in a scope that is stopped afterwards. Backslash commands such as `\!` in an imported dump no longer run as root or as the panel. MariaDB clients that support it also get `--sandbox`. gripen-web no longer runs any programs, and its unit now forbids it.
- Sites served at `https://<panel host>/<site>/`, and a site using the panel's host as its domain, now get a `Content-Security-Policy: sandbox` header. That gives them an opaque origin, so they can't act on the panel with the admin's session. On their own domains, sites are unchanged.
- Static releases are sealed before they go live. Their directories become root-owned, and a symlink leading outside the release refuses the go-live, so Caddy can't be made to serve the server's TLS keys. Live releases from earlier versions are sealed when gripen-root starts.
- Sign-in rate limiting counts attempts up front, groups IPv6 clients by /64, and locks sign-in for 15 minutes (with an alert) after 10 wrong authenticator codes sent with the correct password.
- `install` and `admin-reset` write the panel's state as the gripen user and chown through `os.Root`.
- Release logs are capped at 8 MB. A FIFO can no longer hang gripen-root. The downloaded WAF build of Caddy is never run as root. Proxy upstreams, Git hosts and the SMTP host can't be link-local or cloud-metadata addresses.

## v0.6.1

- Theme switch in the sidebar: system, light or dark, remembered per browser.
- Long domain names no longer overflow site cards.

## v0.6.0

- Redesigned interface: a new visual style for every page and form, in light and dark themes, with shorter, plainer wording.
- The CLI help describes domain-based installs.

## v0.5.1

- The database browser now uses the `mariadb` and `psql` clients. No SQL drivers are compiled into the binary anymore, which makes it smaller.

## v0.5.0

- New web UI: a fast single-page app embedded in the binary, with light and dark themes.
- The panel is served by Caddy at `https://<domain>/admin/` with a trusted certificate (`gripen install --domain`). The direct port is optional.
- Every site is also reachable at `https://<domain>/<site-name>/`.
- MariaDB and PostgreSQL are installed stopped and can be started and stopped from the Databases page.
- Smaller binary, assets served precompressed.

## v0.4.0

- Alerts (Discord, Telegram, email), nftables firewall, Cloudflare real IPs, per-site resource usage, database browser, signed self-updates and encrypted Google Drive backups.
