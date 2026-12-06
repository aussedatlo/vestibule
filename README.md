# vestibule

A tiny Rust service that a reverse proxy asks before each request: Caddy `forward_auth`, nginx
`auth_request`, Traefik `forwardAuth`, or anything that sends a subrequest and acts on its status.
It writes every request to a log file, delays new IPs, and refuses scanners. It calls no other
service.

| Situation | Answer |
|---|---|
| URI is `/.well-known/acme-challenge/…` | 200 at once, nothing written |
| always, before anything else | one line appended to `vestibule.log`: `<unix ms> <ip> <host> <method> <uri>` |
| URI matches `scanner.regex` | mark the IP as a scanner, 403 |
| IP marked | 403 |
| IP first seen less than 10 s ago | wait 100 ms, then 403 if the IP was marked meanwhile, otherwise 200 |
| otherwise | 200 at once |

A scanner's burst from a new IP waits in the vestibule; its first trap request marks the IP, and
every request still waiting gets the 403 too. The proxy refuses them, or drops the connection if
it is set to. A log-watching ban tool reads `vestibule.log` with a rule
built from the same `scanner.regex` and bans the IP in the firewall, for later connections.

Why the vestibule refuses itself: a scanner often sends a burst of dozens of requests in under
100 ms, and a ban tool that watches the proxy's access log only sees each request once it has been
answered. A firewall ban only drops what the scanner sends next; requests already inside the
proxy (one HTTP/2 or HTTP/3 connection can carry the whole burst) would be answered anyway.

The only state is in memory: per IP (IPv6: per /64), when it was first and last seen and whether
it is marked. An IP idle for 10 minutes is forgotten, mark included; the firewall ban covers the
long term. A restart forgets every IP.

The proxy must send the client IP in a header (`X-Real-IP` by default) and the original request
in `X-Forwarded-Uri`, `X-Forwarded-Host` and `X-Forwarded-Method` (Caddy's `forward_auth` and
Traefik's `forwardAuth` do; with nginx, set them in the `auth_request` location).

## Settings (environment)

| Variable | Default | |
|---|---|---|
| `VESTIBULE_LISTEN` | `0.0.0.0:8080` | |
| `VESTIBULE_HOLD_MS` | `100` | how long each request of a new IP waits |
| `VESTIBULE_WATCH_MS` | `10000` | how long after its first request an IP counts as new |
| `VESTIBULE_FORGET_MS` | `600000` | an IP idle this long is forgotten |
| `VESTIBULE_LOG_FILE` | `/logs/vestibule.log` | for the ban tool; the vestibule exits if it can't open it |
| `VESTIBULE_TRAP_REGEX` | `scanner.regex` (built in) | matched against the URI (path + query) |
| `VESTIBULE_BYPASS_PREFIXES` | `/.well-known/acme-challenge/` | comma separated |
| `VESTIBULE_IP_HEADER` | `X-Real-IP` | set by the proxy |

## Deployment

```sh
docker compose up -d --build
```

`docker-compose.yml` runs the vestibule on an external `caddy` network, where the proxy reaches
it as `vestibule:8080`, and writes `logs/vestibule.log` (git-ignored). Change the network to the
one your proxy uses.

Caddy:

```caddyfile
@gated not path /.well-known/acme-challenge/*
forward_auth @gated vestibule:8080 {
    uri /check
    header_up X-Real-IP {remote_host}
}
```

If the vestibule is down, `forward_auth` fails and Caddy answers 502.

Ban tool: match `vestibule.log` lines with `^\S+ <IP> \S+ \S+ ` followed by `scanner.regex`
without its leading `^`, and ban on the first match.

## Tests

```sh
cargo test
```

- `src/main.rs`: unit tests for config, the trap regex, marking, hold, watch, forget, ACME,
  IPv6 and the HTTP routes.
- `tests/e2e.rs`: runs the real binary, sends it requests as a proxy would, and checks the
  log file: one whole line per request, in order, written on arrival (before the hold), for
  refused requests too, nothing for ACME, `/healthz` or requests without an IP, appended across
  restarts, and an exit when the file can't be opened.
