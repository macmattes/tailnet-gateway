# Config-Plane-Konzept

- **Daten:** `/usr/local/etc/tlsgw/services/*.yaml` (Quellwahrheit, bleibt im Jail)
- **Render:** `tlsgw render` erzeugt `generated/*.caddy`; `Caddyfile` importiert sie.
- **Apply:** render → `caddy validate` → `caddy reload`.
- **Kein Config-Repo:** Die Config wird nicht in Git geschrieben; Rollback läuft über
  Jail-Snapshots (das Jail wird ohnehin gesnapshottet). Das Git-Repo enthält nur
  Code/Port.
- **Web-UI:** `tlsgw serve` auf 127.0.0.1:8088; Zugriff nur hinter Authelia
  (`forward_auth`), Header `Remote-User` Pflicht (außer `TLSGW_ALLOW_ANON=1`).
- **Auth-Modi:** `tailnet` (Bind + ACL), `whois` (nginx-auth-Socket),
  `authelia` (forward_auth), `none`.
