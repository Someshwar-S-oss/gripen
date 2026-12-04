# Contributing to Gripen

Thanks for helping out. Bug reports, ideas and pull requests are all welcome.

## Principles

Gripen targets 1 vCPU / 1 GB servers, so every change is weighed against three things:

1. **Security.** The web process stays unprivileged. Anything that needs root goes through a narrow, validated operation in `internal/root`.
2. **Efficiency.** Avoid background work, polling and memory that isn't needed.
3. **Lightness.** Prefer the Go standard library and existing code over new dependencies.

## Project layout

| Directory | What's in it |
|---|---|
| `cmd/gripen` | the single binary: installer, services and deploy CLI |
| `internal/api` | shared types and input validation |
| `internal/root` | the privileged service (systemd, Caddy, firewall, databases) |
| `internal/web` | the unprivileged web service and its JSON endpoints |
| `internal/web/ui` | the Preact web UI |

## Making changes

```sh
go vet ./... && go test ./...
```

If you change the UI:

```sh
cd internal/web/ui
npm install
npm run build
```

Commit the updated `internal/web/ui/dist` along with your source changes; the Go binary embeds it.

- Keep pull requests focused on one change.
- Add or update a test for any logic you change, especially validation and anything in `internal/root`.
- Run `gofmt`. Use LF line endings.
- Keep UI text short and plain.

## Reporting security issues

Please don't open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the [AGPL-3.0](LICENSE).
