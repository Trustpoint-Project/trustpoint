#!/usr/bin/env bash
# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

set -euo pipefail

output=${1:?Pass the Margo package output directory}
namespace=${2:?Pass the OCI registry namespace}
version=${3:?Pass the Trustpoint package version}

layouts=(component application)
repositories=(trustpoint-margo-compose trustpoint-margo)
pending=()

# Check both release tags before writing either one.
for i in "${!layouts[@]}"; do
    source="$output/${layouts[i]}:$version"
    target="$namespace/${repositories[i]}:$version"
    expected=$(oras resolve --oci-layout "$source")
    if existing=$(oras resolve "$target" 2>&1); then
        if [[ "$existing" != "$expected" ]]; then
            printf 'Release tag %s already points to %s (expected %s). Publish a new version.\n' \
                "$target" "$existing" "$expected" >&2
            exit 1
        fi
        printf 'Release tag %s already matches %s\n' "$target" "$expected"
    elif [[ "$existing" == "Error response from registry: failed to resolve digest: $target: not found" ]]; then
        pending+=("$i")
    else
        printf '%s\n' "$existing" >&2
        exit 1
    fi
done

for i in "${!pending[@]}"; do
    artifact=${pending[i]}
    oras cp --from-oci-layout "$output/${layouts[artifact]}:$version" "$namespace/${repositories[artifact]}:$version"
done
