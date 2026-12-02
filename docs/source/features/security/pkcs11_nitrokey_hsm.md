# Nitrokey HSM 2 (SmartCard-HSM 4.1)

> [!NOTE]
> Part of {doc}`pkcs11_tested_setups`.

A CCID USB stick containing a SmartCard-HSM applet. The token works on Linux;
**macOS is not usable with it** because the Apple CCID driver fails the T=1/PPS
stage with `SCARD_W_UNRESPONSIVE_CARD`.

The recommended production layout is to attach the Nitrokey to the Docker host
and expose it to the Trustpoint container through a **local `pkcs11-daemon`**.
An external host (for example a Raspberry Pi) is supported as a fallback when
the Docker host cannot take the token, such as a macOS workstation.

## Deployment options

1. **Host-attached (recommended):** the Nitrokey is plugged into the Docker
   host; `pkcs11-daemon` runs locally on that host.
2. **External host (e.g. Raspberry Pi):** the token is attached to a separate
   Linux host and exposed over the network. This is the workaround for a macOS
   Docker host or a remote token location.

Both layouts use the same container-side `libpkcs11-proxy.so` client.

## Verified workflows

> [!NOTE]
> The workflows below were verified with the external-host (Raspberry Pi)
> layout. The host-attached layout uses the same `pkcs11-daemon` and client, so
> the same operations apply.

- EC P-256 issuing CA: manual issuance, **CMP**, and **EST**.
- RSA-2048 Management CA: issued a TLS server credential.
- RSA-3072 and EC P-384 key generation and signing through Trustpoint.

## Prerequisites

The host that has the Nitrokey attached needs PC/SC and the proxy daemon:

```bash
sudo apt install -y pcscd pcsc-tools libccid opensc pkcs11-daemon libpkcs11-proxy0
sudo systemctl enable --now pcscd
```

Non-root users over SSH may hit `SCardEstablishContext: Access denied`; run the
reader tools through `sudo`, or run the proxy as a system service. `pcscd` may
auto-exit when idle; that is normal.

If the token is blank, initialize it on the host that has the token. This wipes
existing objects:

```bash
# SO PIN is a 16-character hexadecimal value; the user PIN is 6-15 characters.
sudo sc-hsm-tool --initialize --label Trustpoint-Nitrokey \
    --so-pin <16-hex-chars> --pin <user-pin>
```

## Host-attached deployment (recommended)

The Nitrokey is plugged into the Docker host. The token never leaves that host;
the container reaches it through a local proxy.

### Run the local proxy

```bash
# Use the module path for the host architecture:
#   x86_64: /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
#   arm64:  /usr/lib/aarch64-linux-gnu/opensc-pkcs11.so
sudo pkcs11-daemon /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so tcp://0.0.0.0:5658
```

A systemd unit is preferable:

```bash
sudo tee /etc/systemd/system/pkcs11-daemon-nitrokey.service >/dev/null <<'EOF'
[Unit]
Description=PKCS#11 proxy for Nitrokey HSM
After=pcscd.socket
Requires=pcscd.socket

[Service]
# Use /usr/lib/aarch64-linux-gnu/opensc-pkcs11.so on arm64 hosts.
ExecStart=/usr/bin/pkcs11-daemon /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so tcp://0.0.0.0:5658
Restart=always

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now pkcs11-daemon-nitrokey
```

The proxy is unauthenticated. Restrict port 5658 to the Docker bridge (or the
loopback interface plus a local forwarder) with the host firewall; do not expose
it to an untrusted network.

### Start Trustpoint

The compose override maps `host.docker.internal` to the Docker host gateway, so
the same command works on Docker Desktop and Linux:

```bash
export PKCS11_PROXY_SOCKET=tcp://host.docker.internal:5658
docker compose -f docker-compose.yml -f docker-compose.nitrokey-hsm.yml up -d
```

### Wizard values (both layouts)

- Crypto backend: **PKCS#11 Backend**
- Library upload: the Linux `libpkcs11-proxy.so` client (arm64/x86_64)
- User PIN: the SmartCard-HSM user PIN
- Token label: `Trustpoint-Nitrokey`
- Slot ID: empty
- **Require HSM protection for application secrets: unchecked**
- Demo data: **No**

The token serial is unique and is discovered by the probe, so the profile is
pinned to the correct device.

## External-host deployment (e.g. Raspberry Pi)

Use this when the Docker host cannot take the token (macOS, remote rack, or a
fixed installation). The Nitrokey sits on a separate Linux host; the same
`pkcs11-daemon` exposes it over the network.

On the external host:

```bash
sudo apt install -y pcscd pcsc-tools libccid opensc pkcs11-daemon libpkcs11-proxy0
sudo systemctl enable --now pcscd
# Initialize the token once, if blank:
sudo sc-hsm-tool --initialize --label Trustpoint-Nitrokey \
    --so-pin <16-hex-chars> --pin <user-pin>
```

Install the same systemd unit, using the module path for that host:

```bash
sudo tee /etc/systemd/system/pkcs11-daemon-nitrokey.service >/dev/null <<'EOF'
[Unit]
Description=PKCS#11 proxy for Nitrokey HSM
After=pcscd.socket
Requires=pcscd.socket

[Service]
# Use /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so on x86_64 hosts.
ExecStart=/usr/bin/pkcs11-daemon /usr/lib/aarch64-linux-gnu/opensc-pkcs11.so tcp://0.0.0.0:5658
Restart=always

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now pkcs11-daemon-nitrokey
```

Test locally:

```bash
sudo env PKCS11_PROXY_SOCKET=tcp://127.0.0.1:5658 \
    pkcs11-tool --module /usr/lib/libpkcs11-proxy.so --list-slots
```

On the Docker host, point the container at the external host:

```bash
export PKCS11_PROXY_SOCKET=tcp://<pi-host>:5658
docker compose -f docker-compose.yml -f docker-compose.nitrokey-hsm.yml up -d
```

Keep port 5658 on the trusted LAN; the proxy has no authentication.

## Capabilities and limits

- RSA generation 1024-4096; EC generation 192-521 (P-256/P-384/P-521).
- On-card `ECDSA-SHA*` mechanisms exist, but the `pkcs11-proxy` client exposes
  only `CKM_ECDSA` and `CKM_ECDSA_SHA1`. Trustpoint uses
  `ALLOW_APPLICATION_HASH` for EC; signing still works.
- No AES/wrap: application secrets remain software-backed. DKEK-based key
  backup is available through `sc-hsm-tool` only when the token was
  initialized with `--dkek-shares`; Trustpoint does not use it.
- Host-attached: backend availability tracks the Docker host and the local
  proxy. External host: it also depends on the network and the external host.
  Neither layout provides HA.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `SCardEstablishContext: Access denied` | Run the reader tools as root, or run the proxy as a system service. |
| `Unresponsive card` on macOS | Known Apple CCID/T=1 issue for this card. Use a Linux Docker host or the external-host layout; do not diagnose it as a Trustpoint fault. |
| No readers after boot | `sudo systemctl restart pcscd`, then restart `pkcs11-daemon-nitrokey`. |
| Token replaced or replugged | `sudo systemctl restart pkcs11-daemon-nitrokey`. |
| Proxy reachable but no token | Check `pkcs11-tool --module /usr/lib/libpkcs11-proxy.so --list-slots` on the token host; verify the service is `enabled`, not just `active`. |
| `PKCS11_PROXY_SOCKET` is missing | Export it before `docker compose`; the override fails closed instead of guessing an endpoint. |

:::{seealso}
{doc}`pkcs11_tested_setups` for the tested-device matrix and
{doc}`pkcs11_ishield_hsm` for the simpler macOS-capable option.
:::
