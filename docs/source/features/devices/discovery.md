# Network Discovery

Trustpoint can scan IPv4 network ranges for reachable hosts, open ports, and
X.509 certificates. Results are stored as a discovery inventory and can be
exported as CSV.

Access: **Discovery**

The feature requires the `manage_certificate_discovery` permission and a running
background task worker.

## Run a scan

1. Open **Discovery**.
2. Enter the start and end IPv4 address.
3. Select **Start Scan**.

One scan runs at a time, and a scan may cover at most 4096 addresses. The scan
runs as a Django-Q2 background task. Use **Stop Scan** to request cancellation.

**Clear Inventory** deletes all discovered device records. It does not stop a
running scan.

## Configure scan ports

Open **Port Configuration** to add or remove TCP ports. The scanner probes every
configured port on each address in the range. Changes apply to the next scan.

## Inventory

For each discovered host the inventory shows:

- IP address and resolved hostname
- open ports
- SSL/TLS certificate details, including whether the certificate is self-signed
- certificate linkage when the certificate was saved to the PKI inventory

The dashboard can filter by IP address, hostname, SSL status, and open port. A
device detail page shows the stored information for one host.

**Export CSV** downloads the current inventory with the columns `IP`, `Hostname`,
and `Ports`. The export reflects stored inventory; it does not start a new scan.

The scanner does not authenticate to discovered services. Treat the inventory as
unverified reconnaissance data, not as a trust decision.
