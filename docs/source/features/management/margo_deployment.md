# Margo Compose deployment

Trustpoint publishes a Compose profile for Margo Preview Release 3
(`v1.0.0-rc.3`). It uses the two release container images and the existing
unattended Trustpoint setup. The preview target is the tagged specification,
whose Application Description uses `type: compose`. Later pre-draft examples
can differ. This is preview support. Compatibility with a specific Workload
Fleet Manager (WFM) and device client requires a deployment test with that pair.
[Margo PR3 specification](https://github.com/margo/specification/tree/v1.0.0-rc.3)

| Artifact | Registry reference |
| --- | --- |
| Application Package | `oci://ghcr.io/trustpoint-project/trustpoint-margo:<version>` |
| Compose Component | `oci://ghcr.io/trustpoint-project/trustpoint-margo-compose:<version>` |

Both tags match the Trustpoint package version without the leading `v`.
The component uses immutable digests for `trustpoint` and
`trustpoint-postgres` from the same release. The current release pipeline
builds Linux AMD64 images and checks that all four packages allow anonymous
pulls for the Margo sandbox.

## Deploy

Use a Compose-capable Linux device. Give each deployment a unique storage
name and provision four external volumes and four secret files on the device.
Trustpoint's software KEK protects material such as CA private keys.
The Django key is the application's
signing key. The database password initializes PostgreSQL and authenticates
Trustpoint, and the administrator password is consumed on first setup. Use
single-line credentials with no surrounding whitespace.

For a fresh deployment on a rootful Linux Docker host, run the following from
the Trustpoint release checkout. Choose a new directory for each instance.

```bash
TP_MARGO_SECRET_DIR=/var/lib/trustpoint-margo/edge-one
TP_MARGO_STORAGE_NAME=edge-one
export TP_MARGO_SECRET_DIR TP_MARGO_STORAGE_NAME
for volume in postgres_data trustpoint_bootstrap trustpoint_media trustpoint_hsm; do
  docker volume create "${TP_MARGO_STORAGE_NAME}_$volume"
done
sudo install -d -m 0700 -o "$(id -u)" -g "$(id -g)" "$TP_MARGO_SECRET_DIR"
sudo python3 docker/init_secret.py --type django --path "$TP_MARGO_SECRET_DIR/django_secret_key"
sudo python3 docker/init_secret.py --type kek --path "$TP_MARGO_SECRET_DIR/trustpoint_software_kek"
(
  umask 077
  set -o noclobber
  for name in database_password admin_password; do
    openssl rand -hex 32 > "$TP_MARGO_SECRET_DIR/$name" || exit
    sudo chown 0:33 "$TP_MARGO_SECRET_DIR/$name" || exit
    sudo chmod 0440 "$TP_MARGO_SECRET_DIR/$name" || exit
  done
)
```

For rootless Podman, use `podman volume create` and set file ownership inside
its user namespace. Use the Docker Compose provider from the deployment guide.
[Docker and Podman guide](docker_deployment.md)

Import the Application Package in the WFM, select the Trustpoint Compose
profile and configure its parameters. The device client must pass the parameter
targets as Compose interpolation variables. Use a distinct Compose project per
deployment and a free HTTPS port on that device. The client must be able to
mount the provisioned files into containers. In the table, an unset TLS
address list adds no addresses to the first-boot certificate.

| Parameter | Compose variable | Default | Purpose |
| --- | --- | --- | --- |
| `httpsPort` | `TP_HTTPS_PORT` | `8443` | Published HTTPS port. HTTP and PostgreSQL use the internal network. |
| `tlsDnsNames` | `TP_TLS_DNS_NAMES` | `localhost` | Comma-separated DNS names for the initial TLS certificate and allowed hosts. |
| `tlsIpv4Addresses` | `TP_TLS_IPV4_ADDRESSES` | Unset | Comma-separated IPv4 addresses for first setup. |
| `tlsIpv6Addresses` | `TP_TLS_IPV6_ADDRESSES` | Unset | Comma-separated IPv6 addresses for first setup. |
| `adminUsername` | `TP_ADMIN_USERNAME` | `admin` | Name of the administrator created on first setup. |
| `secretDirectory` | `TP_MARGO_SECRET_DIR` | Required | Absolute device path to the four secret files. |
| `storageName` | `TP_MARGO_STORAGE_NAME` | Required | Stable prefix for the four pre-created device volumes. Use lowercase letters, digits and hyphens, starting with a letter or digit. |

Log in over HTTPS using the configured initial username and password file.
Verify the initially generated certificate before trusting it. Manage later
changes to the administrator and TLS certificate in Trustpoint.

To validate directly with Docker Compose, pull the component with
`oras pull ghcr.io/trustpoint-project/trustpoint-margo-compose:<version>`,
extract the downloaded archive, and use the same environment variables from
the table. For example, with the secrets already provisioned:

```bash
tar -xzf "trustpoint-${version}-compose.tar.gz"
docker compose -p edge-one -f trustpoint/compose.yaml up -d --no-build --wait --wait-timeout 300
```

## Update and remove

Back up the operational database, Trustpoint volumes and original secrets
before upgrading. Keep the same storage name, secret directory and Compose
project when switching component versions. Trustpoint reattaches the existing
volumes and applies its startup migrations. Follow the documented procedure for
database major-version changes and recovery. [Trustpoint upgrade guide](upgrading.md)

The PostgreSQL, bootstrap, media and HSM volumes survive
`docker compose down --volumes`, the teardown the Margo sandbox runs during an update.
The host secret files stay in their provisioned location. Redeployment with the
same storage name and secret files reuses that state. To retire the deployment
permanently, back up any required state before explicitly deleting its external
volumes and secret files.

If you provisioned a deployment using an earlier preview archive with
project-scoped volumes, back it up and migrate or restore its state into the
four external volumes before updating through the WFM.

The profile covers the default software-backed deployment. Hardware HSM
overlays, built-in demo data and separate workers are outside this profile.
Trustpoint retains its existing Compose health checks, bounded container logs
and optional application metrics. Margo OTLP export and package signing are
outside this preview profile.

## Build and validate a release

The existing container image release workflow publishes the component first,
then the Application Package. Release tags are reused only when their digests
match. GHCR creates the Margo packages as private on first publication. A
package owner must approve and set public visibility for both Margo packages
and check that both referenced image packages are public. After that, rerun
the failed Margo job to verify anonymous access with the same release inputs.
[GHCR package visibility](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)

To reproduce the packages, set
`TRUSTPOINT_DIGEST` and `POSTGRES_DIGEST` to the corresponding published
`sha256:…` image manifest digests, and `version` to the release version in
`pyproject.toml`.

```bash
namespace=ghcr.io/trustpoint-project
version=$(uv run python -c "import tomllib; print(tomllib.load(open('pyproject.toml', 'rb'))['project']['version'])")
output=/tmp/trustpoint-margo-release

uv run python docker/margo/package.py --namespace "$namespace" \
  --trustpoint-digest "$TRUSTPOINT_DIGEST" --postgres-digest "$POSTGRES_DIGEST" --output "$output"
MARGO_OUTPUT="$output" MARGO_NAMESPACE="$namespace" \
  TRUSTPOINT_DIGEST="$TRUSTPOINT_DIGEST" POSTGRES_DIGEST="$POSTGRES_DIGEST" \
  uv run pytest tests/test_margo_package.py -q
bash docker/margo/check-lifecycle.sh "$output/trustpoint-$version-compose.tar.gz" "$version"

# Authenticate with the release registry credentials before publishing.
bash docker/margo/publish.sh "$output" "$namespace" "$version"
```

Release CI validates the descriptor with the pinned Margo Application Supplier
toolkit against a temporary OCI registry. Repository checks cover the Compose
archive contents, parameter substitution and OCI manifest metadata of the
release files. The Compose lifecycle check covers health, unattended
administration, migrations, restart and volume-removing teardown followed by
redeployment. It compares test certificates and device identities and proves
that a persisted CA key can still sign. WFM-specific
parameter forwarding, secret provisioning, reconciliation and removal behavior
require a real WFM and device.
[Official conformance toolkit](https://github.com/margo/conformance_test_toolkit/tree/fff313e59b364b37d62764a65636369522c73481)
