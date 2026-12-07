#!/usr/bin/env bash
# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT
#
# Runs the EST enrollment load test against a running Docker Compose deployment.
#
# The deployment rate-limits enrollment to 20 requests/s per source IP, which would cap
# the measurement at Nginx instead of Trustpoint. This script temporarily raises that
# limit, restores the original Nginx config on exit, and reports server CPU and memory
# from the container cgroups.

set -euo pipefail

DEVICES=100
ROUNDS=5
CONCURRENCY=10
ALGORITHM=ec
CONTAINER=trustpoint
DB_CONTAINER=postgres
OUTPUT_DIR=reports/perf
RAISE_LIMIT=true

usage() {
    cat <<'EOF'
Usage: tests/perf/run_est_loadtest.sh [options]

  --devices N        Number of enrolled devices (default: 100)
  --rounds N         Enrollments per device (default: 5)
  --concurrency N    Concurrent requests (default: 10)
  --algorithm alg    ec or rsa, matching the issuing CA (default: ec)
  --container NAME   Trustpoint container name (default: trustpoint)
  --db-container NAME PostgreSQL container name (default: postgres)
  --output-dir DIR   Report directory (default: reports/perf)
  --no-raise-limit   Keep the Nginx enrollment rate limit in place
  -h, --help         Show this help

Prerequisites: the Docker Compose stack must be running and the EST endpoint reachable.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --devices) DEVICES="$2"; shift 2 ;;
        --rounds) ROUNDS="$2"; shift 2 ;;
        --concurrency) CONCURRENCY="$2"; shift 2 ;;
        --algorithm) ALGORITHM="$2"; shift 2 ;;
        --container) CONTAINER="$2"; shift 2 ;;
        --db-container) DB_CONTAINER="$2"; shift 2 ;;
        --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
        --no-raise-limit) RAISE_LIMIT=false; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

command -v docker >/dev/null || { echo 'docker is required.' >&2; exit 2; }
docker inspect "${CONTAINER}" >/dev/null 2>&1 || { echo "Container ${CONTAINER} is not running." >&2; exit 2; }

if [[ -x .venv/bin/python ]]; then
    PYTHON=.venv/bin/python
elif command -v uv >/dev/null; then
    PYTHON='uv run python'
else
    echo 'Need .venv/bin/python or uv to run the load generator.' >&2
    exit 2
fi

DEVICE_PASSWORD="${DEVICE_PASSWORD:-$(${PYTHON} -c 'import secrets; print(secrets.token_urlsafe(24))')}"

mkdir -p "${OUTPUT_DIR}"
ENV_FILE="${OUTPUT_DIR}/est-devices.json"
NGINX_CONFIG=/etc/nginx/sites-available/trustpoint
NGINX_BACKUP=/tmp/trustpoint-nginx-perf.bak

restore_nginx() {
    if [[ "${RAISE_LIMIT}" == true ]] && docker exec "${CONTAINER}" test -f "${NGINX_BACKUP}" 2>/dev/null; then
        docker exec "${CONTAINER}" cp "${NGINX_BACKUP}" "${NGINX_CONFIG}" >/dev/null
        docker exec "${CONTAINER}" nginx -s reload >/dev/null
        echo 'Restored the original Nginx enrollment rate limit.'
    fi
}
trap restore_nginx EXIT

if ! curl -fsk --max-time 5 https://127.0.0.1/ >/dev/null; then
    echo 'Trustpoint is not answering on https://127.0.0.1/. Start the stack first.' >&2
    exit 2
fi

echo "Creating ${DEVICES} EST devices (${ALGORITHM})..."
# The running image contains its own copy of the code, so ship the command in first.
docker cp trustpoint/pki/management/commands/perf_seed_est.py \
    "${CONTAINER}:/var/www/html/trustpoint/trustpoint/pki/management/commands/perf_seed_est.py"
docker exec -u www-data -e DEVICE_PASSWORD="${DEVICE_PASSWORD}" "${CONTAINER}" sh -lc \
    "cd /var/www/html/trustpoint && .venv/bin/python trustpoint/manage.py perf_seed_est \
    --devices ${DEVICES} --algorithm ${ALGORITHM} --password \"\$DEVICE_PASSWORD\"" > "${ENV_FILE}"

if [[ "${RAISE_LIMIT}" == true ]]; then
    echo 'Temporarily raising the Nginx enrollment rate limit...'
    docker exec "${CONTAINER}" cp "${NGINX_CONFIG}" "${NGINX_BACKUP}"
    docker exec "${CONTAINER}" sed -i 's|rate=20r/s|rate=200000r/s|' "${NGINX_CONFIG}"
    docker exec "${CONTAINER}" nginx -t >/dev/null
    docker exec "${CONTAINER}" nginx -s reload >/dev/null
    sleep 1
fi

echo "Running ${ROUNDS} round(s) of ${DEVICES} enrollments at concurrency ${CONCURRENCY}..."
# shellcheck disable=SC2086
${PYTHON} tests/perf/est_enroll_loadtest.py \
    --env "${ENV_FILE}" \
    --host 127.0.0.1 \
    --port 443 \
    --rounds "${ROUNDS}" \
    --concurrency "${CONCURRENCY}" \
    --containers "${CONTAINER},${DB_CONTAINER}" \
    --json-out "${OUTPUT_DIR}/est-loadtest.json" \
    --md-out "${OUTPUT_DIR}/est-loadtest.md" | tee "${OUTPUT_DIR}/est-loadtest.log"

echo "Reports: ${OUTPUT_DIR}/est-loadtest.md and ${OUTPUT_DIR}/est-loadtest.json"
