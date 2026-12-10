# Robin Tools

![Robin Tools](doc/splash.jpg)

Mail and DNS diagnostics for Robin Admin. Robin Tools runs as a federated
module inside Robin Admin, or standalone with its own database and login.

## Features

- **DNS Lookup**: A, AAAA, CNAME, NS, TXT, PTR, CAA, SOA and DNSSEC evidence.
- **Mail Posture**: MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, DANE, BIMI, FCrDNS
  and mail-service SRV checks.
- **Reputation**: configurable RBL and DBL providers, seeded with a small
  curated example set.
- **Mail Tests**: message, header and raw-message analysis, plus port tests for
  mail servers.
- **Transforms**: browser-local text, transport, hash, JWT and timestamp
  utilities. Input never leaves the browser.

Check history is stored server-side, scoped to the administrator who ran it.
Probes of private and local networks are blocked by default.

## Development

```bash
npm install
npm run dev

cd server
npm install
npm run build
```

`docker compose up -d --build` joins a local Robin suite as a module, and
`compose.standalone.yaml` runs standalone mode from source. See
[Development](doc/development.md).

## Production

Production uses the hardened Compose files in `deploy/`, which run fixed
release images. An Ansible example for a standalone host is in
`deploy/ansible/`. See [Production](doc/production.md).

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
GHCR. The GitHub release carries `image-digests.json`, the source of image
digests for Sheriff catalogue sync and deployment.

## License

Apache 2.0. See [LICENSE](LICENSE).

- [Contributing](contributing.md)
- [Code of conduct](code_of_conduct.md)
- [Security policy](SECURITY.md)
