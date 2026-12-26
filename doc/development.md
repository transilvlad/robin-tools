# Development

Use Node.js 22.23.4+, 24.22.1+ or 26.12.1+ within the 22.x, 24.x or 26.x
release lines. Docker builds and CI use Node.js 26.12.1, which includes the
[October 2026 security fixes](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases).
The frontend runtime uses digest-pinned nginx 1.31.8 on Alpine.

## Frontend and backend

```bash
npm install
npm run dev
npm run build
npm run preview

cd server
npm install
npm run build
```

- Remote scope: `robinTools`
- Exposed module: `./RobinToolsApp`
- Default hosted route: `/modules/robin-tools/dns-lookup/a`
- Default local remote entry: `http://localhost:4175/modules/robin-tools/remoteEntry.js`

## Module mode with a local Robin suite

`compose.yaml` builds from source and joins the shared `suite` Docker network:

- `suite-tools-ui` is reachable as `tools-frontend`. No host port is published;
  Robin Admin loads `http://tools-frontend/modules/robin-tools/remoteEntry.js`.
- `suite-tools` is reachable as `tools-backend`, which Robin Admin proxies to.

```bash
cd ../robin-admin
docker compose up -d --build

cd ../robin-tools
docker compose up -d --build
```

Start Robin Admin first. The module mounts Admin's public identity volume
read-only; `ROBIN_ADMIN_IDENTITY_VOLUME` selects another Admin project.

When the local bootstrap configuration includes Robin Tools, Admin lists it
under **Modules** at startup. The sidebar entry appears when the module is
active and reachable. Use the sidebar to open Tools and the tabs inside each
page to switch views.

## Standalone mode

```bash
cp .env.standalone.example .env.standalone
# Set DB_PASSWORD, MODULE_PROXY_SECRET and ROBIN_TOOLS_AUTH_PASSWORD_HASH.

docker compose -f compose.standalone.yaml --env-file .env.standalone up -d --build
```

This starts one `robin-tools` container, with Express serving the API under
`/api` and the frontend at `/`, plus a private PostgreSQL container on the
internal Compose network. Open `http://localhost:3003`, or the port set in
`ROBIN_TOOLS_PORT`. The port is published on `127.0.0.1`; see
[Standalone authentication](configuration.md#standalone-authentication) before
setting `ROBIN_TOOLS_BIND_ADDRESS` to another address.

Generate the password hash with:

```bash
cd server
npm run hash-password -- 'your-password'
```
