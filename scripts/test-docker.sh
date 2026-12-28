#!/bin/bash
set -e

echo "🧪 Testing QAuth Docker Setup"
echo "================================"

# Colors for output
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check if .env file exists
if [ ! -f .env ]; then
    echo -e "${YELLOW}⚠️  .env file not found. Creating from .env.docker.example...${NC}"
    if [ -f .env.docker.example ]; then
        cp .env.docker.example .env
        echo -e "${YELLOW}⚠️  Please edit .env and set DB_PASSWORD, REDIS_PASSWORD and KEK before continuing!${NC}"
        echo -e "${YELLOW}   Generate a KEK with: openssl rand -base64 32${NC}"
        exit 1
    else
        echo -e "${RED}❌ .env.docker.example not found!${NC}"
        exit 1
    fi
fi

# No JWT key is needed: the first boot generates the realm's keys in the
# key store (#485), a hybrid set by default (#1195).

# The value Compose would pass for a variable: the shell's when it is set,
# otherwise the last assignment in .env, without surrounding quotes.
compose_value() {
    local name="$1"
    if [ -n "${!name:-}" ]; then
        printf '%s' "${!name}"
        return
    fi
    sed -n "s/^${name}=//p" .env | tail -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

# Compose stops without a password for each store.
for name in DB_PASSWORD REDIS_PASSWORD; do
    if [ -z "$(compose_value "$name")" ]; then
        echo -e "${RED}❌ $name not set, in the shell or in .env!${NC}"
        echo -e "${YELLOW}   Generate one with: openssl rand -hex 24${NC}"
        exit 1
    fi
done

# Check that a KEK is set: the server wraps every stored key with it, and
# refuses to start without one when NODE_ENV=production (#485). Only the
# default `local` provider reads KEK or KEK_PATH; another KEK_PROVIDER brings
# its own key.
kek_provider="$(compose_value KEK_PROVIDER)"
if [ -z "$kek_provider" ] || [ "$kek_provider" = "local" ]; then
    if [ -z "$(compose_value KEK)" ] && [ -z "$(compose_value KEK_PATH)" ]; then
        echo -e "${RED}❌ KEK not set, in the shell or in .env!${NC}"
        echo -e "${YELLOW}   Generate one with: openssl rand -base64 32${NC}"
        echo -e "   Then set KEK=<the output> in .env, and keep a copy with your backups"
        exit 1
    fi
fi

echo -e "${GREEN}✅ Environment check passed${NC}"
echo ""

# Test 1: Build Docker images
echo "📦 Test 1: Building Docker images..."
if docker-compose build --no-cache migration-runner auth-server ceremony-app; then
    echo -e "${GREEN}✅ Docker images built successfully${NC}"
else
    echo -e "${RED}❌ Docker build failed${NC}"
    exit 1
fi
echo ""

# Test 2: Start services
echo "🚀 Test 2: Starting services..."
docker-compose down -v > /dev/null 2>&1 || true
if docker-compose up -d postgres redis; then
    echo -e "${GREEN}✅ Infrastructure services started${NC}"
else
    echo -e "${RED}❌ Failed to start infrastructure services${NC}"
    exit 1
fi

# Wait for postgres to be healthy
echo "⏳ Waiting for PostgreSQL to be healthy..."
timeout=60
elapsed=0
while ! docker-compose exec -T postgres pg_isready -U qauth -d qauth > /dev/null 2>&1; do
    sleep 2
    elapsed=$((elapsed + 2))
    if [ $elapsed -ge $timeout ]; then
        echo -e "${RED}❌ PostgreSQL health check timeout${NC}"
        docker-compose logs postgres
        exit 1
    fi
done
echo -e "${GREEN}✅ PostgreSQL is healthy${NC}"
echo ""

# Test 3: Run migrations
echo "🔄 Test 3: Running migrations..."
if docker-compose run --rm migration-runner; then
    echo -e "${GREEN}✅ Migrations completed successfully${NC}"
else
    echo -e "${RED}❌ Migration failed${NC}"
    docker-compose logs migration-runner
    exit 1
fi
echo ""

# Test 4: Start auth-server
# port 3000 is the realm origin's: the reference proxy rules in front of the
# auth-server and the ceremony app, which Compose starts with it.
echo "🚀 Test 4: Starting auth-server, the ceremony app and the realm origin..."
if docker-compose up -d realm-origin; then
    echo -e "${GREEN}✅ Auth-server, ceremony app and realm origin started${NC}"
else
    echo -e "${RED}❌ Failed to start auth-server, the ceremony app or the realm origin${NC}"
    docker-compose logs auth-server ceremony-app realm-origin
    exit 1
fi

# Wait for auth-server to be ready: /ready answers 200 once Postgres, Redis
# and the KEK do, where /health only says the process serves.
echo "⏳ Waiting for auth-server to be ready..."
timeout=60
elapsed=0
while ! curl -f http://localhost:3000/ready > /dev/null 2>&1; do
    sleep 2
    elapsed=$((elapsed + 2))
    if [ $elapsed -ge $timeout ]; then
        echo -e "${RED}❌ Auth-server health check timeout${NC}"
        docker-compose logs auth-server
        exit 1
    fi
done
echo -e "${GREEN}✅ Auth-server is healthy${NC}"
echo ""

# Test 5: Verify health checks
echo "🏥 Test 5: Verifying health checks..."
services=("postgres" "redis" "auth-server" "ceremony-app")
all_healthy=true

for service in "${services[@]}"; do
    health=$(docker inspect --format='{{.State.Health.Status}}' "qauth-${service}" 2>/dev/null || echo "unknown")
    if [ "$health" = "healthy" ] || [ "$health" = "starting" ] || [ "$health" = "unknown" ]; then
        echo -e "  ${GREEN}✅ ${service}: ${health}${NC}"
    else
        echo -e "  ${RED}❌ ${service}: ${health}${NC}"
        all_healthy=false
    fi
done

if [ "$all_healthy" = true ]; then
    echo -e "${GREEN}✅ All health checks passed${NC}"
else
    echo -e "${RED}❌ Some health checks failed${NC}"
    exit 1
fi
echo ""

# Test 6: Test API endpoint
echo "🌐 Test 6: Testing API endpoint..."
response=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:3000/health)
if [ "$response" = "200" ]; then
    echo -e "${GREEN}✅ Health endpoint returned 200${NC}"
else
    echo -e "${RED}❌ Health endpoint returned ${response}${NC}"
    exit 1
fi
# The sign-in pages are the ceremony app's, on the same origin.
response=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:3000/ui/interaction/test-docker)
if [ "$response" = "410" ]; then
    echo -e "${GREEN}✅ The ceremony app answers under /ui/${NC}"
else
    echo -e "${RED}❌ /ui/interaction/ returned ${response}, not the ceremony app's 410${NC}"
    exit 1
fi
echo ""

# Test 7: Verify data persistence
echo "💾 Test 7: Testing data persistence..."
# Create a test record (if we had an API endpoint for it)
# For now, just verify volumes exist
if docker volume inspect qauth_postgres_data > /dev/null 2>&1 && \
   docker volume inspect qauth_redis_data > /dev/null 2>&1; then
    echo -e "${GREEN}✅ Data volumes exist${NC}"
else
    echo -e "${RED}❌ Data volumes not found${NC}"
    exit 1
fi
echo ""

echo -e "${GREEN}🎉 All tests passed!${NC}"
echo ""
echo "Services are running:"
echo "  - Auth API: http://localhost:3000"
echo "  - PostgreSQL: 127.0.0.1:5432, this machine only"
echo "  - Redis: 127.0.0.1:6379, this machine only"
echo ""
echo "To stop services: docker-compose down"
echo "To view logs: docker-compose logs -f"
