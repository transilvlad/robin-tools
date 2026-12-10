# Production

The root Compose files build from source and are for development. Production
uses `deploy/`, which runs fixed images with read-only root filesystems, dropped
capabilities, resource limits and rotated logs.

| File | Mode | Images |
|------|------|--------|
| `deploy/compose.module.yaml` | Module, embedded in Robin Admin | Published `robin-tools` and `robin-tools-server` releases, preferably by digest |
| `deploy/compose.standalone.yaml` | Standalone, with its own PostgreSQL and login | A release-specific tag built locally from `Dockerfile.standalone` |

```bash
install -m 600 deploy/production.env.example /etc/robin-tools/production.env
# Fill in the values for your mode, then:
docker compose --env-file /etc/robin-tools/production.env -f deploy/compose.module.yaml up -d
```

## Module mode

Give Robin Tools its own database and role rather than the suite superuser, and
set `ROBIN_TOOLS_MODULE_PROXY_SECRET` to the secret Robin Admin sends to this
module. The module needs Admin's public identity key: mount Admin's identity
volume, or pin `ROBIN_ADMIN_IDENTITY_TRUST_FILE` or
`ROBIN_ADMIN_IDENTITY_TRUST_JSON`. Modules never receive the private signing
key. Restart the module after changing key pins.

## Standalone mode

Standalone mode publishes on loopback by default; put an HTTPS reverse proxy in
front of it.

`deploy/ansible/` installs standalone mode on a Debian or Ubuntu host with
Nginx, Let's Encrypt, systemd and Ansible Vault secrets. It builds the image
from the checked-out version and runs `deploy/compose.standalone.yaml`. See its
[README](../deploy/ansible/README.md).
