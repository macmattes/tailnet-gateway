# tailnet-gateway (tlsgw)

TLS-Reverse-Proxy-Gateway fürs Tailnet (Headscale) mit Config-Plane.

- **Datenplane:** Caddy (aus `www/caddy`) terminiert TLS auf der Tailnet-IP und proxyt
  pro Hostname auf beliebige Upstreams.
- **Steuerung:** `tlsgw` (Go, ein Binary, keine Runtime) – CLI + Web-Config-Plane.
- **Config:** bleibt lokal im Jail unter `/usr/local/etc/tlsgw` (Rollback über Jail-Snapshots).
  Das Git-Repo enthält nur Code/Port, keine Config.
- **Auth pro Route:** `tailnet` (nur Headscale-ACL), `whois` (whois-Muster,
  `tailscale whois`-Header), `authelia` (forward_auth mit MFA), `none`.

## Layout

- `port/` – FreeBSD-Port (poudriere), baut/installiert das Binary + rc.d
- `cmd/tlsgw/` – Go-Quellcode (Config-Plane + CLI)
- `etc/Caddyfile` – Basis-Caddyfile (importiert `generated/*.caddy`)
- `routes/` – Beispiel-Service-Definitionen (YAML) für die Config-Plane
- `docs/` – Architektur / Betrieb

## Service-Definition

```yaml
name: paperless
host: paperless.apps.hs.example.com
upstream: 10.0.0.20:8000
auth: authelia
```

Auth-Werte: `tailnet`, `whois`, `authelia`, `none`.

## CLI

```
tlsgw list
tlsgw add --name paperless --host paperless.apps.hs.example.com --upstream 10.0.0.20:8000 --auth authelia
tlsgw render          # YAML -> generated/*.caddy + Caddyfile neu schreiben
tlsgw apply           # render + caddy validate + caddy reload
tlsgw serve           # Web-Config-Plane (:8088, nur Loopback/Tailnet)
```

## pkg

```
poudriere bulk -j 144-quarterly www/tlsgw
pkg install tlsgw
```

Der Port liegt in `port/` und wird als lokaler Port (Overlay) gebaut.

## Release-Workflow (GitHub Actions)

`.github/workflows/release-pkg.yml` holt ein fertiges Poudriere-Paket und hängt es als
Release-Asset an.

- Trigger: GitHub Actions -> "Release package" -> Run workflow (Inputs: `package`, `version`).
- Repo-Variable `POUDRIERE_URL`: Basis-URL des Poudriere-Repos (z. B. `http://poudriere.example.com:8098`).
- Läuft auf einem Self-hosted-Runner mit Label `freebsd`; nutzt das eingebaute `GITHUB_TOKEN`
  (Workflow setzt `permissions: contents: write`).
- Der Workflow lädt `<package>-<version>.pkg` samt `.sha256`, legt das Release
  `v<version>` an (falls nötig) und ersetzt vorhandene Assets gleichen Namens.
