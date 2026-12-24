# Robin Tools

![Robin Tools — Mail and DNS diagnostics](doc/splash.svg)

Robin Tools helps operators investigate delivery problems. Start with a rejected message, inspect its headers, check the sending domain’s DNS and authentication records, then repeat the checks after a change. Each administrator can review their own saved results.

Run Tools inside Robin Admin using the existing session or deploy it independently with its own PostgreSQL database and login.

## Features

- **DNS Lookup** — A, AAAA, CNAME, NS, TXT, PTR, CAA, SOA and DNSSEC evidence.
- **Mail Posture** — MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, DANE, BIMI, FCrDNS
  and mail-service SRV checks.
- **Reputation** — configurable RBL and DBL providers, seeded with a small
  curated example set.
- **Mail Tests** — message, header and raw-message analysis, plus port tests for
  mail servers.
- **Transforms** — browser-local text, transport, hash, JWT and timestamp
  utilities. Input never leaves the browser.

Check history is stored server-side, scoped to the administrator who ran it.
Probes of private and local networks are blocked by default.

## Development

Use Node.js 22.23.4+, 24.22.1+ or 26.12.1+ within those release lines. From the repository root, install both dependency sets, build the backend and start the frontend development server.

```bash
npm ci
npm --prefix server ci
npm --prefix server run build
npm run dev
```

The frontend exposes `/modules/robin-tools/remoteEntry.js` on port 4175. For a complete local installation, choose the Admin module or use `compose.standalone.yaml` for standalone access.

Follow the [development guide](doc/development.md) to start the backend and UI together with Compose.

## Production

Use the release images and Compose files in `deploy/`. In module mode, Robin Admin forwards the signed user identity. For a separate host, see the [standalone Ansible example](deploy/ansible/README.md).

See the [production guide](doc/production.md) for deployment requirements.

## Configuration

Environment variables, authentication modes and the security model are covered
in [Configuration](doc/configuration.md).

## Testing

```bash
npm test
npm run lint
npm run format:check

cd server
npm test
npm run lint
```

CI also audits dependencies, validates the module manifest, scans for secrets
and builds both container images.

## Releases

A `vX.Y.Z` tag runs CI, checks the tag against the package and manifest
versions, then publishes signed `robin-tools` and `robin-tools-server` images to
GHCR. Each GitHub release includes `image-digests.json`. Use the recorded digests
to identify the exact frontend and backend images for that release.

## License

Apache 2.0. See [LICENSE](LICENSE).

- [Contributing](contributing.md)
- [Code of conduct](code_of_conduct.md)
- [Security policy](SECURITY.md)
