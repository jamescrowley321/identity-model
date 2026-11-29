#!/usr/bin/env bash
# Usage: compose-port-preflight.sh <compose-project> <host-port>...
#
# Fails before `docker compose up` when a host port the stack publishes is
# already published by a container outside <compose-project>, naming the
# container and its compose project. The stack's own containers are fine
# (compose recreates or reuses them); another project's are never adopted.
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "usage: $0 <compose-project> <host-port>..." >&2
  exit 2
fi
project=$1
shift

status=0
for port in "$@"; do
  # `publish=` matches the host side of a binding: a container bound
  # 18080->8080 matches publish=18080, not publish=8080.
  while IFS='|' read -r owner name; do
    [ -n "$name" ] || continue
    if [ "$owner" != "$project" ]; then
      echo "error: host port $port is published by container '$name'" \
        "(compose project '${owner:-<none>}'), not by '$project'." >&2
      echo "       Stop that stack, or pick other ports with IM_PORT_OFFSET=<n> (see CONTRIBUTING.md)." >&2
      status=1
    fi
  done < <(docker ps --filter "publish=$port" \
    --format '{{.Label "com.docker.compose.project"}}|{{.Names}}')
done
exit "$status"
