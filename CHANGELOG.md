# Changelog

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
