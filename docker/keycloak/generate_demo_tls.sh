#!/usr/bin/env bash
# Generate a throw-away CA and server certificate for the Keycloak SSO demo.
#
# usage: ./docker/keycloak/generate_demo_tls.sh <host-or-ip>
#
# The host must be an address both the browser and the Trustpoint container can
# reach, for example the host's LAN address. The generated files are ignored by
# git; never use this certificate outside a local demo.

set -euo pipefail

host="${1:-${KEYCLOAK_HOST:-}}"
if [ -z "$host" ]; then
    echo "usage: $0 <host-or-ip reachable by the browser and the Trustpoint container>" >&2
    exit 64
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${OUTDIR:-$script_dir/tls}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' <<< "$host"; then
    alt="IP.1 = $host
IP.2 = 127.0.0.1"
else
    alt="DNS.1 = $host
DNS.2 = localhost
IP.1 = 127.0.0.1"
fi

mkdir -p "$out"
(
    umask 077
    mkdir -p "$out/private"
)
chmod 700 "$out/private"

cat > "$work/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_ca

[dn]
CN = Trustpoint Keycloak Demo CA
O = Trustpoint Demo

[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF

cat > "$work/server.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no

[dn]
CN = $host
O = Trustpoint Demo

[v3_req]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = @alt

[alt]
$alt
EOF

openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
    -keyout "$work/ca.key" -out "$out/ca.crt" \
    -config "$work/ca.cnf"
openssl req -newkey rsa:2048 -nodes \
    -keyout "$out/private/tls.key" -out "$work/server.csr" \
    -config "$work/server.cnf"
openssl x509 -req -days 825 \
    -in "$work/server.csr" -CA "$out/ca.crt" -CAkey "$work/ca.key" -CAcreateserial \
    -out "$out/tls.crt" -extfile "$work/server.cnf" -extensions v3_req

# Compose mounts only the key file, so Keycloak can read it without access to its host directory.
chmod 644 "$out/private/tls.key"

echo "Wrote $out/tls.crt, $out/private/tls.key, and $out/ca.crt"
echo "Trust $out/ca.crt in the browser. The compose overlay trusts it inside Trustpoint."
