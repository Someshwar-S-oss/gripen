# Security policy

Gripen manages servers and runs code as root, so we take security reports seriously.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **Report a vulnerability** button on the repository's Security tab. Don't open a public issue.

Include what you found, how to reproduce it, and the version (`gripen version`). We aim to acknowledge reports within a few days and to ship a fix as soon as possible, crediting you if you'd like.

## Supported versions

Security fixes go into the latest release. Please update before reporting.

## Scope

In scope: the panel, the deploy API and CLI, the privileged `gripen-root` service, and the configuration Gripen generates (systemd units, Caddy routes, firewall rules).

Out of scope: vulnerabilities in the applications you deploy, and in third-party software Gripen installs (Caddy, MariaDB, PostgreSQL, fail2ban) unless Gripen configures it insecurely.
