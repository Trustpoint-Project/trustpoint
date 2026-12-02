# Tested PKCS#11 Setups

This page records PKCS#11 providers that have actually been exercised against
Trustpoint, including the exact configuration and the limitations that were
observed. It is a compatibility record, not a vendor endorsement.

The generic integration behaviour is described in {doc}`pkcs11`. Device-specific
setup, verified workflows and troubleshooting live on the device pages below.

## Scope

A setup is listed here only when the following were tested end to end:

- token initialisation and PIN login,
- key generation on the token,
- signing through the Trustpoint crypto backend,
- certificate issuance through Trustpoint (directly or via CMP/EST).

Unless stated otherwise, results were obtained with:

- Trustpoint `1.0.3` (the PKCS#11 test runs used `1.0.2`; the fixes are included in `1.0.3`)
- OpenSC `0.26.1`
- macOS `26.5.2` (arm64) with Docker Desktop
- a host-side `pkcs11-proxy` daemon forwarding the token to the container

Device-specific host notes (for example Linux/Raspberry Pi for the Nitrokey)
are documented on each device page.

## Device matrix

| Device | Transport | PKCS#11 module | Keygen | Sign | Wrap / import | Status |
| --- | --- | --- | --- | --- | --- | --- |
| SoftHSM 2 | local | `libsofthsm2.so` | RSA, EC | yes | AES wrap/GCM | reference / development |
| Swissbit PU-50n iShield HSM | USB CCID → host proxy → TCP | `libpkcs11-proxy.so` | RSA-2048, EC P-256/P-384 | raw RSA/ECDSA | no | **tested working** |
| Nitrokey HSM 2 (SmartCard-HSM 4.1) | USB CCID → host / external proxy → TCP | `libpkcs11-proxy.so` | RSA 1024–4096, EC 192–521 | RSA/ECDSA | no | **tested working (Linux)** |

## Device pages

```{toctree}
:maxdepth: 1

pkcs11_ishield_hsm
pkcs11_nitrokey_hsm
```

- {doc}`pkcs11_ishield_hsm` — Swissbit PU-50n, signing-only, macOS host proxy,
  RSA-2048 / EC P-256/P-384, small key store.
- {doc}`pkcs11_nitrokey_hsm` — Nitrokey HSM 2, host-attached (recommended) or
  external host (e.g. Raspberry Pi), RSA 1024-4096 / EC 192-521, unique serial,
  on-card ECDSA-SHA* (hidden by the proxy).

## Adding a tested setup

Please include:

- device model, firmware/card generation, ATR,
- host OS and transport (direct, proxy, Linux USB passthrough),
- PKCS#11 module and version,
- token label/serial, PIN policy, key generation and signing results,
- algorithms actually exercised (key sizes, curves, hashes),
- Trustpoint version and the workflows tested (CA types, CMP/EST, TLS),
- limitations and any patches required.

Keep secrets out of the document; use placeholders for PINs and serials.
