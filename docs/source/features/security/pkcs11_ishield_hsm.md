# Swissbit PU-50n iShield HSM

> [!NOTE]
> Part of {doc}`pkcs11_tested_setups`.

A CCID USB stick with a SmartCard-HSM-style `IsoApplet`. It works as a
signing-only Trustpoint crypto backend when the host exposes it through a
PKCS#11 proxy. It is the simpler of the two tested devices and is usable on
macOS.

## Verified workflows

- RSA-2048 key generated on the token, used as a **Management CA**, and issued
  a TLS server certificate.
- EC P-256 key generated on the token, used as an **issuing CA**, and issued
  certificates via **CMP** and **EST**.
- Key generation and signing for RSA-2048 and EC P-256/P-384.
- Private keys report `sensitive=True`, `always_sensitive=True`,
  `extractable=False`.

## Token initialisation

The device ships blank. The `IsoApplet` profile has a single PIN and a
16-character SO PUK:

```bash
# SO PUK must be exactly 16 characters.
pkcs15-init --create-pkcs15 \
    --so-pin '<8-digit-pin>' \
    --so-puk '<16-character-puk>'

# The value passed as --so-pin is the user PIN used by PKCS#11.
pkcs11-tool --module /opt/homebrew/lib/opensc-pkcs11.so -L
```

Notes:

- The applet exposes one user PIN; there is no separate PKCS#11 user PIN.
- Unblock with the SO PUK: `pkcs15-tool --unblock-pin --puk '<puk>' --new-pin '<pin>'`.
- The PKCS#11 token serial is `0000` on all units, so a profile pinned by
  serial cannot distinguish two identical tokens on one host.

## Host proxy (macOS / any host without USB passthrough)

Docker Desktop cannot pass a USB CCID device into a Linux container. Run a
PKCS#11 proxy on the host and let the container use its existing
`libpkcs11-proxy.so` client.

Build [SUNET/pkcs11-proxy](https://github.com/SUNET/pkcs11-proxy) for macOS.
Two source adjustments are needed:

- remove `syscall-reporter.c` from `PKCS11_DAEMON_SRCS` and `seccomp` from
  the daemon link libraries (Linux-only),
- point CMake at the Homebrew OpenSSL include/lib directories and add an rpath.

Then run the daemon, bound to loopback only:

```bash
pkcs11-daemon /opt/homebrew/lib/opensc-pkcs11.so tcp://127.0.0.1:5658
```

To keep it running across logins, install a LaunchAgent that starts the same
command. Example (replace `<user>`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.trustpoint.pkcs11-daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/<user>/Library/Application Support/Trustpoint/pkcs11-daemon</string>
    <string>/opt/homebrew/lib/opensc-pkcs11.so</string>
    <string>tcp://127.0.0.1:5658</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
```

The proxy is not authenticated. Keep it on `127.0.0.1` and do not expose the
port.

## Container configuration

The Trustpoint image already contains `libpkcs11-proxy.so`. A minimal compose
override:

```yaml
services:
  trustpoint:
    environment:
      PKCS11_PROXY_SOCKET: tcp://host.docker.internal:5658
      TRUSTPOINT_PKCS11_MODULE_PATH: /usr/lib/libpkcs11-proxy.so
      TRUSTPOINT_PKCS11_TOKEN_LABEL: Trustpoint-iShield-HSM
```

Start with:

```bash
docker compose -f docker-compose.yml -f docker-compose.ishield-hsm.yml up -d
```

## Wizard values

- Crypto backend: **PKCS#11 Backend**
- PKCS#11 library upload: the Linux client library
  (`libpkcs11-proxy.so`, aarch64/x86_64 as appropriate)
- User PIN: the token PIN created above
- Token label: `Trustpoint-iShield-HSM` (or your label)
- Slot ID: leave empty
- **Require HSM protection for application secrets: leave unchecked**
- Demo data: **No** (the key store is too small, see below)

## Trustpoint 1.0.2 compatibility

Trustpoint 1.0.2 required two local patches. Both are included in 1.0.3:

1. **App-secret mismatch.** The wizard allows a signing-only token with
   software app-secrets, but the completed-runtime check rejected
   `crypto=pkcs11` with `app-secret=software`. The runtime check must accept
   the wizard's explicit choice.
2. **Token serial.** The wizard collects a token label/slot but the provider
   profile requires a serial before probing. Allow the probe profile to resolve
   by label/slot and persist the discovered serial afterwards.

Both are included in 1.0.3. On 1.0.2, apply the patches or stage the token
serial manually.

## Limitations

| Limitation | Consequence |
| --- | --- |
| RSA 2048 only | No RSA-3072/4096 key generation. |
| EC P-256/P-384 only | No P-521. |
| Raw ECDSA only | The token advertises `CKM_ECDSA` but not `ECDSA-SHA256/384/512`. Trustpoint must use `ALLOW_APPLICATION_HASH` (host-side hash, raw signature). Managed signing keys do this by default; a path using `COMPLETE_BACKEND` with an EC key will fail. |
| No key wrap/import/backup | `can_wrap=false`. Imported CA keys go to Trustpoint's protected-import (software) storage, not the token. There is no HSM backup; losing the stick loses the CA key. |
| No AES | HSM-backed application-secret protection cannot be enabled. Use the software app-secret backend. |
| Small key store | Roughly seven key pairs fit. Demo-data generation fills it and the next `C_GenerateKeyPair` fails with `CKR_GENERAL_ERROR`. Keep the key count low and delete unused keys. |
| ~1.2 s per signature | Operations serialize on the card. Set `max_sessions` to 1–2 for this token; the default of 8 with a 5 s borrow timeout can produce timeouts under concurrent issuance. |
| Single token, single host proxy | No HA or clustering. If the proxy stops or the stick is unplugged, the backend becomes unavailable. |
| Serial `0000` | Not unique; multiple identical tokens on one host are ambiguous. |

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `PKCS#11 provider profiles require token_serial` | Fixed in 1.0.3. On 1.0.2, set `fresh_install_pkcs11_token_serial` or apply the probe patch. |
| `Device or resource busy` while installing `user-pin.txt` | Do not bind-mount the PIN file into `/var/lib/trustpoint/hsm/config/user-pin.txt`; let the wizard create it. |
| `PKCS#11 provider failed during key generation` | Usually the key store is full. List and delete unused keys with `pkcs11-tool --delete-object`, and avoid demo data. |
| `backend (pkcs11) and application-secret backend (software) disagree` | Fixed in 1.0.3. On 1.0.2, apply the app-secret compatibility patch (see above). |
| Token disappears after unplug/replug | Restart the proxy: `launchctl kickstart -k gui/$(id -u)/com.trustpoint.pkcs11-daemon`. |
| Signing timeouts under load | Set `max_sessions` to 1–2 and raise `borrow_timeout_seconds` if needed. |

:::{seealso}
{doc}`pkcs11_tested_setups` for the tested-device matrix and
{doc}`pkcs11_nitrokey_hsm` for the higher-capability Nitrokey option.
:::
