# Web UI Automation Test Setup

This setup uses **Nginx Proxy Manager** as a local test target for Trustpoint Web UI automation. It provides a browser-based login, custom certificate upload, certificate assignment, and an HTTPS endpoint for fingerprint verification.

## Prepare Trustpoint

Allow **Web UI** in Trustpoint's no-onboarding PKI protocols and allow the
`tls_server` certificate profile on the device's domain. The profile follows
the domain and certificate policy, including validity and CRL URL settings.

For a native development install, run the following from the repository root
after the usual Trustpoint setup:

```bash
uv run trustpoint/manage.py migrate
uv run trustpoint/manage.py create_default_web_ui_profile_definitions
uv run playwright install chromium
uv run trustpoint/manage.py qcluster
```

Keep Django-Q2 running while testing browser jobs. The Trustpoint container
installs Chromium and starts the queue worker during normal startup.

## 1. Start Nginx Proxy Manager

Start the container:

```bash
docker compose up -d
```

Open the management interface:

```text
http://127.0.0.1:8181
```

Complete the initial account setup in the Web UI.

## 2. Start a Test Backend

Run a simple local HTTP server:

```bash
python3 -m http.server 9000
```

## 3. Configure the Test Hostname

Add the following entry to `/etc/hosts`:

```text
127.0.0.1 webui-test.local
```

## 4. Create a Proxy Host

In Nginx Proxy Manager, create a proxy host with:

```text
Domain: webui-test.local
Scheme: http
Forward hostname: host.docker.internal
Forward port: 9000
```

The HTTPS test endpoint will be:

```text
https://webui-test.local:8443
```

## 5. Upload a Trustpoint Certificate

In Nginx Proxy Manager:

1. Open **SSL Certificates**.
2. Select **Add SSL Certificate**.
3. Select **Custom**.
4. Upload the Trustpoint-issued PEM certificate.
5. Upload the matching PEM private key.
6. Save the certificate.
7. Assign it to the `webui-test.local` proxy host.

## 6. Configure Trustpoint

Expose the Nginx Proxy Manager admin UI through HTTPS before creating the
automation device. The Chromium process launched by the Trustpoint worker must
trust the management endpoint's certificate. For a private CA or self-signed
management certificate, configure trust in the worker's Chromium trust store.

Create a Web UI automation device with separate management and verification URLs:

```text
Base URL: https://<trusted-management-endpoint>
Certificate Verification URL: https://webui-test.local:8443
Authentication: Form-based login
```

Automatic renewal verifies the issued certificate against the live verification
endpoint before updating the certificate in Trustpoint. Leave Certificate
Verification URL blank when the management endpoint also serves that certificate.

Assign a JSON automation profile that:

1. Logs in.
2. Opens the SSL certificate section.
3. Uploads the PEM certificate and private key.
4. Saves the certificate.
5. Assigns it to the proxy host.
6. Verifies the certificate fingerprint on the same HTTPS endpoint (`https://webui-test.local:8443`).
