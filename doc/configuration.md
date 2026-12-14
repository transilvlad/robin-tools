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
| `ROBIN_ADMIN_IDENTITY_TRUST_FILE`, `ROBIN_ADMIN_IDENTITY_TRUST_JSON` | Module mode | Pinned Robin Admin identity keys |

Standalone mode adds `ROBIN_TOOLS_AUTH_MODE`, `ROBIN_TOOLS_AUTH_USERNAME` and
`ROBIN_TOOLS_AUTH_PASSWORD_HASH`.

## Standalone authentication

- `basic` (default, recommended): single-user HTTP Basic Auth with a bcrypt
  password hash.
- `none`: no login. Only for a trusted local machine with no network exposure.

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
signed requests get 503. Clocks must be synchronized.

## Behaviour

- The health endpoint returns HTTP 503 until the database is reachable.
- MTA-STS policy retrieval validates every redirect target and rejects private,
  loopback, reserved and other non-public addresses.
- Server diagnostics verify TLS trust and hostnames; certificate failures are
  reported as failed checks.
- Email uploads accept RFC 822 `.eml` and plain-text files. Outlook `.msg`
  files are not supported.
