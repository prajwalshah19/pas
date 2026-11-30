#!/usr/bin/env bash
# Smoke-tests a built PAS image: it serves /healthz as its own user, and when started as root
# (as Railway and Render start it, with a root-owned volume) it takes over /data and drops
# to uid 65532 before serving.
set -euo pipefail
IMAGE=${1:?usage: smoke-image.sh IMAGE}
ENVS=(-e PAS_BACKEND=memory -e PAS_BASE_URL=http://localhost)
cleanup() { docker rm -f pas-smoke-user pas-smoke-root >/dev/null 2>&1 || true; docker volume rm -f pas-smoke-root >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

wait_healthy() {
  for _ in $(seq 1 30); do
    if curl -fsS "http://127.0.0.1:$1/healthz" 2>/dev/null | grep -q '"ok":true'; then return 0; fi
    sleep 1
  done
  docker logs "$2"; return 1
}

# Default user, port from $PORT (as Railway and Render set it).
docker run -d --name pas-smoke-user "${ENVS[@]}" -e PORT=9090 -p 18080:9090 "$IMAGE" >/dev/null
wait_healthy 18080 pas-smoke-user
echo "default user: healthy on \$PORT"

# Root with a root-owned volume.
docker volume create pas-smoke-root >/dev/null
docker run --rm -v pas-smoke-root:/data busybox sh -c 'chown -R 0:0 /data && chmod 755 /data'
docker run -d --name pas-smoke-root --user 0 "${ENVS[@]}" -v pas-smoke-root:/data -p 18081:8080 "$IMAGE" >/dev/null
wait_healthy 18081 pas-smoke-root
user=$(docker top pas-smoke-root -o pid,user,args | awk '/\/usr\/local\/bin\/pas/ {print $2; exit}')
echo "root start: serving as $user"
case "$user" in 65532|nonroot) ;; *) echo "expected uid 65532"; exit 1 ;; esac
# It generated its secret key on the volume, owned by its own user and private.
key=$(docker run --rm -v pas-smoke-root:/data busybox stat -c '%u %a' /data/secret.key)
echo "secret.key: $key"
[ "$key" = "65532 600" ] || { echo "expected 65532 600"; exit 1; }
echo "smoke test passed"
