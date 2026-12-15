#!/usr/bin/env bash
# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
archive=$(realpath "${1:?Pass the generated Compose archive}")
version=${2:?Pass the Trustpoint package version}
previous_image=${3:-}
work=$(mktemp -d "$(realpath "${TMPDIR:-/tmp}")/trustpoint-margo.XXXXXX")
project=trustpoint-margo-$(openssl rand -hex 6)
export TP_MARGO_SECRET_DIR="$work/secrets"
export TP_MARGO_STORAGE_NAME="$project-state"
export TP_HTTPS_PORT="${TP_MARGO_TEST_HTTPS_PORT:-19443}"
export TP_TLS_DNS_NAMES=localhost
export TP_ADMIN_USERNAME=margo-test
umask 077
tar -xzf "$archive" -C "$work"
compose=(docker compose --env-file /dev/null -p "$project" -f "$work/trustpoint/compose.yaml")
volumes=()

cleanup() {
    result=$?
    if (( result != 0 )); then
        "${compose[@]}" logs --tail=100 || true
    fi
    "${compose[@]}" down -v || true
    for volume in "${volumes[@]}"; do
        docker volume rm "$volume" || true
    done
    rm -rf "$work"
}
trap cleanup EXIT

for name in postgres_data trustpoint_bootstrap trustpoint_media trustpoint_hsm; do
    volume="${TP_MARGO_STORAGE_NAME}_$name"
    docker volume create "$volume" >/dev/null
    volumes+=("$volume")
done

sudo python3 "$root/docker/init_secret.py" --type django --path "$TP_MARGO_SECRET_DIR/django_secret_key"
sudo python3 "$root/docker/init_secret.py" --type kek --path "$TP_MARGO_SECRET_DIR/trustpoint_software_kek"
for name in database_password admin_password; do
    openssl rand -hex 32 > "$TP_MARGO_SECRET_DIR/$name"
    sudo chown 0:33 "$TP_MARGO_SECRET_DIR/$name"
    sudo chmod 0440 "$TP_MARGO_SECRET_DIR/$name"
done

manage() {
    "${compose[@]}" exec -T --user www-data -e TRUSTPOINT_PHASE=operational trustpoint \
        .venv/bin/python trustpoint/manage.py "$@"
}

snapshot() {
    manage shell --no-imports -c '
import json
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from django.contrib.auth import authenticate
from devices.models import DeviceModel
from pki.models import CertificateModel, DomainModel

assert authenticate(username="margo-test", password=Path("/run/secrets/admin_password").read_text().strip())
devices = list(DeviceModel.objects.filter(domain__unique_name="arburg").order_by("pk")
               .values_list("pk", "common_name", "serial_number"))
assert devices
certs = list(CertificateModel.objects.order_by("pk").values_list("pk", "sha256_fingerprint"))
assert certs
credential = DomainModel.objects.get(unique_name="arburg").issuing_ca.credential
message = b"Margo lifecycle probe"
signature = credential.get_private_key().sign(message, padding.PKCS1v15(), hashes.SHA256())
certificate = credential.get_certificate()
certificate.public_key().verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
print(json.dumps([devices, certs, certificate.fingerprint(hashes.SHA256()).hex()]))
'
}

start() {
    "${compose[@]}" "$@" up -d --no-build --wait --wait-timeout 300
    curl -kfsS --max-time 10 "https://localhost:$TP_HTTPS_PORT/" >/dev/null
}

if [[ -n "$previous_image" ]]; then
    # The v1.0.3 bootstrap command accepts only an environment password.
    cat > "$work/previous.yaml" <<'YAML'
services:
  trustpoint:
    image: ${TP_MARGO_PREVIOUS_IMAGE:?Set the previous Trustpoint image}
    entrypoint:
      - /bin/bash
      - -ec
      - |
        export TP_ADMIN_PASSWORD="$$(cat /run/secrets/admin_password)"
        exec /bin/bash /etc/trustpoint/entrypoint.sh
YAML
    export TP_MARGO_PREVIOUS_IMAGE="$previous_image"
    start -f "$work/previous.yaml"
else
    start
fi
manage add_domains_and_devices > /dev/null
snapshot > "$work/before.json"

if [[ -n "$previous_image" ]]; then
    # The Margo sandbox tears down the old containers and managed volumes before applying the update.
    "${compose[@]}" -f "$work/previous.yaml" down --volumes --remove-orphans
    start
fi
manage migrate --check
manage shell --no-imports -c "from management.models import AppVersion; assert AppVersion.objects.get(pk=1).version == '$version'"
snapshot > "$work/after.json"
diff -u "$work/before.json" "$work/after.json"

# Restart both services and verify the same encrypted state is usable.
"${compose[@]}" stop
start
snapshot > "$work/after.json"
diff -u "$work/before.json" "$work/after.json"

# External state must survive the sandbox's volume-removing teardown.
"${compose[@]}" down --volumes --remove-orphans
test -z "$("${compose[@]}" ps -aq)"
for volume in "${volumes[@]}"; do
    docker volume inspect "$volume" >/dev/null
done
start
snapshot > "$work/after.json"
diff -u "$work/before.json" "$work/after.json"
