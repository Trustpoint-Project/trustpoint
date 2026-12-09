#!/usr/bin/env bash
# Generate a throw-away CA and server certificate for the Rauthy SSO demo.
#
# usage: ./docker/rauthy/generate_demo_tls.sh <hostname>
#
# Use a DNS hostname that the browser and the Trustpoint container can reach.
# The generated files are ignored by git and are for the local demo only.

set -euo pipefail

host="${1:-${RAUTHY_HOST:-}}"
if [[ ! "$host" =~ ^[a-z0-9.-]+$ || "$host" =~ ^[0-9.]+$ ]]; then
    echo "usage: $0 <lowercase DNS hostname reachable by the browser and Trustpoint container>" >&2
    exit 64
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${OUTDIR:-$script_dir/tls}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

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
CN = Trustpoint Rauthy Demo CA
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
DNS.1 = $host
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

# Compose mounts only the key file, so Rauthy can read it without access to its host directory.
chmod 644 "$out/private/tls.key"

# Keep the encryption key when renewing the demo TLS certificate.
if [ ! -e "$out/demo.env" ]; then
    (
        umask 077
        enc_key="$(openssl rand -base64 32)"
        raft_secret="$(openssl rand -hex 32)"
        api_secret="$(openssl rand -hex 32)"
        printf 'ENC_KEY_ACTIVE=demo\nENC_KEYS=demo/%s\nHQL_SECRET_RAFT=%s\nHQL_SECRET_API=%s\n' \
            "$enc_key" "$raft_secret" "$api_secret" > "$out/demo.env"
    )
fi

echo "Wrote $out/tls.crt, $out/private/tls.key, and $out/ca.crt"
echo "Trust $out/ca.crt in the browser. The compose overlay trusts it inside Trustpoint."
