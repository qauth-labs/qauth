---
name: nx-docker
description: Docker and containerization for Nx projects. Use when building images, managing containers, or working with docker-compose.
---

# Docker & Containerization

## Development Stack

```bash
# Start services
docker compose up -d
docker compose up -d postgres redis

# Logs
docker compose logs -f

# Stop
docker compose down
docker compose down -v  # Remove volumes
```

## Services

| Service    | Port                 | Purpose                                  |
| ---------- | -------------------- | ---------------------------------------- |
| `postgres` | 5432 (loopback only) | PostgreSQL 18, password `DB_PASSWORD`    |
| `redis`    | 6379 (loopback only) | Redis 7 cache, password `REDIS_PASSWORD` |

## Building Images

```bash
# Build with Nx: dist/apps/auth-server, one folder that Node runs alone
pnpm nx build auth-server

# Build Docker image
docker build -t qauth/auth-server:latest -f apps/auth-server/Dockerfile .
```

## Multi-Stage Build Pattern

Every image carries its tag and its digest (`scripts/image-refs` fails otherwise); a directory with a
new Dockerfile or Compose image is listed in `.github/dependabot.yml`, which moves the digests.

```dockerfile
# Stage 1: Build
FROM node:26-trixie-slim@sha256:<digest> AS builder
WORKDIR /app
RUN npm install --global pnpm@12.14.0
COPY . .
RUN pnpm install --frozen-lockfile
RUN pnpm nx build auth-server

# Stage 2: Run. The build output is a bundle: no install, no package manager.
FROM node:26-trixie-slim@sha256:<digest> AS runner
WORKDIR /app
COPY --from=builder /app/dist/apps/auth-server/ ./
ENTRYPOINT ["node", "/app/main.js"]
```

## Fresh Dev Setup

```bash
docker compose up -d postgres redis
docker compose exec postgres pg_isready -U postgres
pnpm nx run infra-db:db:migrate
pnpm nx serve auth-server          # its first start creates the realm, `master`
```

Then, in another terminal, a client for your app's redirect URI:

```bash
cat > local-clients.json <<'JSON'
{
  "realm": "master",
  "clients": [
    {
      "client_id": "dev-client",
      "name": "Development client",
      "grant_types": ["authorization_code", "refresh_token"],
      "redirect_uris": ["http://localhost:4200/callback"],
      "scopes": ["openid", "profile", "email", "offline_access"],
      "token_endpoint_auth_method": "none"
    }
  ]
}
JSON
pnpm nx run infra-db:db:seed-oauth-clients -- --manifest="$PWD/local-clients.json"
```

## Debugging

```bash
docker compose exec postgres bash
docker compose exec postgres psql -U postgres -d qauth
docker compose exec redis redis-cli
```

## Cleanup

```bash
docker compose down           # Stop containers
docker compose down -v        # Remove volumes
docker compose down --rmi local  # Remove images
```

## Testcontainers

```typescript
import { PostgreSqlContainer } from '@testcontainers/postgresql';

const container = await new PostgreSqlContainer()
  .withDatabase('qauth_test')
  .start();
```
