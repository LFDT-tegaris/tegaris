#!/bin/sh
# Build exactly one image at a time; Compose v5 otherwise delegates all to Bake.
set -eu
cd "$(dirname "$0")/../.."
# Retain the network independently of container startup order and Compose down.
# New networks allocate dynamic addresses outside Identity's fixed address.
if ! docker network inspect openpc-local_default >/dev/null 2>&1; then
  docker network create --driver bridge --subnet 172.18.0.0/16 \
    --ip-range 172.18.128.0/17 --gateway 172.18.0.1 openpc-local_default
fi
network_configuration=$(docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}}|{{.IPRange}}|{{.Gateway}}{{end}}' openpc-local_default)
if [ "$network_configuration" != '172.18.0.0/16|172.18.128.0/17|172.18.0.1' ]; then
  printf '%s\n' 'Retained Docker network must exclude Identity 172.18.0.2 from dynamic allocation. Perform the documented network maintenance before building or starting services.' >&2
  exit 1
fi
for service in init identity-service participant-service policy-service control-api control-worker fact-service admin-web; do
  docker compose build "$service"
done
docker compose up -d --no-build
