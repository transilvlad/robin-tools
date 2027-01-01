# Configuration

## Environment

The frontend needs no environment variables in module mode.

| Variable | Required | Purpose |
|----------|----------|---------|
| `MODULE_PROXY_SECRET` | Yes | Secret Robin Admin sends with proxied requests |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` | Yes | PostgreSQL connection |
| `DEPLOYMENT_MODE` | No | `module` (default) or `standalone` |
| `PORT`, `NODE_ENV`, `LOG_LEVEL` | No | Server runtime settings |
| `ROBIN_PTR_RESOLVERS` | No | Resolvers used for PTR lookups |
| `ROBIN_TOOLS_ALLOW_PRIVATE_PROBES` | No | `true` allows probes of private and local networks; trusted labs only |
| `ROBIN_TOOLS_HISTORY_RETENTION_DAYS` | No | Days to keep check history; `0` (default) keeps it until it is deleted by hand |
| `ROBIN_TOOLS_TRUSTED_PROXIES` | No | Standalone mode: comma-separated IP addresses or CIDR ranges of reverse proxies to trust besides loopback. Unset in the Compose files: the Docker gateway, only while the port is published on loopback |
| `ROBIN_ADMIN_IDENTITY_TRUST_FILE`, `ROBIN_ADMIN_IDENTITY_TRUST_JSON` | Module mode | Pinned Robin Admin identity keys |

Standalone mode adds `ROBIN_TOOLS_AUTH_MODE`, `ROBIN_TOOLS_AUTH_USERNAME` and
`ROBIN_TOOLS_AUTH_PASSWORD_HASH`.

## Standalone authentication

- `basic` (default, recommended): single-user HTTP Basic Auth with a bcrypt
  password hash.
- `none`: no login. Only for a trusted local machine with no network exposure.

Ten failed logins from one address within 15 minutes lock that address out until
the 15 minutes end. An IPv6 client is counted by its /64 network, as it can send
from every address in it. A request without credentials is not a failed login. The
client address is taken from `X-Forwarded-For` only when the connection comes
from loopback or from `ROBIN_TOOLS_TRUSTED_PROXIES`. The server refuses to start
if that setting holds anything but IP addresses and CIDR ranges.

A reverse proxy on the host reaches the container from the gateway of its Docker
network. The standalone Compose files therefore fix that network and trust
exactly its gateway. If the range is taken on your host, set both
`ROBIN_TOOLS_SUBNET` and `ROBIN_TOOLS_GATEWAY`; the defaults are `10.213.47.0/28`
and `10.213.47.1` in `deploy/`, and `10.213.48.0/28` and `10.213.48.1` in the
root file.

Check the range before you upgrade from a version without a fixed network
(1.2.0 or earlier), or change it later. Compose removes the old network before
it creates the new one, so if the range is taken the start fails with `Pool
overlaps with other one on this address space` and the application stays
stopped. To see the ranges in use:

```bash
docker network ls -q | xargs docker network inspect \
  -f '{{.Name}}{{range .IPAM.Config}} {{.Subnet}}{{end}}'
```

If it already happened, set both variables to a free range and run the same
`up -d` command again; the database volume is not affected. The Ansible playbook
makes this check itself and stops before it changes anything.

Any process on the host that connects to the published port also arrives from
the gateway, so it can claim any client address. Keep the port on `127.0.0.1`,
the default, so that others can only come through the proxy.

If `ROBIN_TOOLS_BIND_ADDRESS` is another address, Docker can pass outside
connections through the gateway too. The server then does not trust the gateway,
says so in its log at start, and counts failed logins by the address that
connects. To trust a reverse proxy in that layout, name it in
`ROBIN_TOOLS_TRUSTED_PROXIES` yourself; a value you set is used as it is.

## Security model

Robin Admin hosts the frontend inside a Shadow DOM mount, so module styles stay
isolated from the host UI. Browser requests go to Robin Admin under
`/api/modules/robin-tools/*`; Admin authenticates the session, enforces CSRF and
proxies them to the backend.

Hosted requests need both the proxy secret and a request-bound Ed25519
assertion. Verified browser identities include an immutable `uid`. API keys
have their own principals and do not inherit their creator's grants. Unsigned
identity headers are not authorization credentials. See
[the host protocol](https://github.com/transilvlad/robin-admin/blob/main/doc/module-protocol.md)
for claims, upload policies, scoped directory access and lifecycle events.

The verifier accepts each assertion once. Used assertion IDs are kept in the
`robin_tools_module.module_identity_replay` table, so replicas share them and a
restart does not reopen the replay window; while the database is unreachable,
signed requests get 503. Clocks must be synchronized; an assertion issued up to
5 seconds in the future is accepted.

## Behaviour

- The health endpoint returns HTTP 503 until the database is reachable.
- MTA-STS passes when there is exactly one valid DNS record with an `id`, the
  policy is valid and the mode is `enforce` or `testing`; mode `none` is a
  warning. Policy retrieval accepts only HTTP status 200, refuses redirects and
  rejects private, loopback, reserved and other non-public addresses.
- SPF records are expanded by the rules of RFC 7208: at most ten lookups,
  repeated includes counted each time, at most two lookups that find nothing, no
  loops, no unknown or repeated terms. An include matches only on a pass.
- `exists`, `ptr` and terms with macros can depend on the sending IP. A check with
  a `focusIp` evaluates them for that IP; a check without one names them as not
  listed in the authorized ranges. Macros for the sender's local part and the HELO
  name (`%{s}`, `%{l}`, `%{h}`) and the discouraged `%{p}` are not evaluated. When
  the answer depends on one, or a reverse DNS lookup for `ptr` failed, the check
  reports the coverage as not determined and names the terms. A term that expands
  to an invalid host name does not match; an `include` or `redirect` to one is an
  SPF error.
- A lookup that fails, times out or is refused makes the check an error, "could
  not be checked". It is not reported as a missing record and not saved to
  history. A blocklist check is still saved when only some of its lookups failed.
- At most 40 DNS lookups run at a time per request, 60 per user and 200 in total.
  When slots are short, the users with the fewest running lookups go first.
  Waiting lookups are dropped when their request ends.
- DNS answers are cached for up to six hours; failed lookups are not cached.
  Checks run from the UI always ask DNS again. API callers get the same with
  `"refresh": true` in the body of `/checks/run`, `/domains/bulk-check`,
  `/ips/bulk-check` or `/mail-tests/message-analysis/run`.
- Message analysis examines at most 20 DKIM signatures per message.
- History keeps the findings of a message analysis, not the message or its
  headers. Entries saved by version 1.2.0 or earlier still contain them until
  they are deleted, either from **Recent checks** or by the retention setting,
  which also applies to entries saved before it was set.
- Server diagnostics verify TLS trust and hostnames; certificate failures are
  reported as failed checks.
- Email uploads accept RFC 822 `.eml` and plain-text files. Outlook `.msg`
  files are not supported.
