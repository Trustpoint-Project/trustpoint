#!/usr/bin/env bash
set -euo pipefail

log() {
  printf '[open62541] %s\n' "$*"
}

die() {
  log "$*" >&2
  exit 1
}

PKI_DIR="${OPEN62541_PKI_DIR:-/pki}"
TRUST_DIR="${OPEN62541_TRUST_DIR:-/trust}"
PORT="${OPEN62541_PORT:-4840}"
CERT_DAYS="${OPEN62541_CERT_DAYS:-365}"
SUBJECT_ALT_NAME="${OPEN62541_SUBJECT_ALT_NAME:-URI:urn:open62541.unconfigured.application,DNS:open62541,DNS:localhost,IP:127.0.0.1}"

CERT="${PKI_DIR}/server.der"
KEY="${PKI_DIR}/server-key.der"

mkdir -p "${PKI_DIR}"

if [[ ! -s "${CERT}" || ! -s "${KEY}" ]]; then
  log "Generating demo server certificate in ${PKI_DIR}"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' EXIT

  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days "${CERT_DAYS}" \
    -subj "/CN=open62541 GDS Push Demo Server" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment" \
    -addext "extendedKeyUsage=serverAuth,clientAuth" \
    -addext "subjectAltName=${SUBJECT_ALT_NAME}" \
    -keyout "${tmp_dir}/server-key.pem" \
    -out "${tmp_dir}/server-cert.pem" >/dev/null 2>&1 \
    || die "openssl could not generate the demo server certificate"

  openssl x509 -in "${tmp_dir}/server-cert.pem" -outform DER -out "${CERT}"
  openssl pkcs8 -topk8 -nocrypt -in "${tmp_dir}/server-key.pem" -outform DER -out "${KEY}"
  chmod 0600 "${KEY}"

  trap - EXIT
  rm -rf "${tmp_dir}"
fi

trust_args=()
if [[ -d "${TRUST_DIR}" ]]; then
  while IFS= read -r -d '' trust_file; do
    trust_args+=("${trust_file}")
  done < <(find "${TRUST_DIR}" -maxdepth 1 -type f -name '*.der' -print0 | sort -z)
fi

if (( ${#trust_args[@]} == 0 )); then
  log "No DER trust anchors in ${TRUST_DIR}; only the server certificate is trusted."
  log "Add the Trustpoint domain root CA as DER and restart the container."
  exec ci_server "${PORT}" "${CERT}" "${KEY}"
fi

log "Loading ${#trust_args[@]} trust anchor(s) from ${TRUST_DIR}"
exec ci_server "${PORT}" "${CERT}" "${KEY}" "${trust_args[@]}"
