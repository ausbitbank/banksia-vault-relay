#!/usr/bin/env bash
# Pull the configured relay image, verify its Cosign signature, and recreate
# only the relay container when the image digest changed.
#
# Intended for a host-level systemd timer. The Watchtower compose profile is a
# simpler alternative but does not verify signatures.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v docker >/dev/null 2>&1; then
  echo 'error: docker is not installed' >&2
  exit 1
fi

IMAGE_REF="$(docker compose config --images relay)"
if [[ -z "${IMAGE_REF}" ]]; then
  echo 'error: could not resolve the relay image from docker compose' >&2
  exit 1
fi

if [[ "${RELAY_UPDATE_SKIP_VERIFY:-0}" != "1" ]] && ! command -v cosign >/dev/null 2>&1; then
  echo 'error: cosign is required to verify updates; install it or set RELAY_UPDATE_SKIP_VERIFY=1' >&2
  exit 1
fi

OLD_CONTAINER="$(docker compose ps -q relay || true)"
OLD_IMAGE_ID=''
if [[ -n "${OLD_CONTAINER}" ]]; then
  OLD_IMAGE_ID="$(docker inspect --format '{{.Image}}' "${OLD_CONTAINER}")"
fi

echo "updating ${IMAGE_REF}"
docker compose pull relay

if [[ "${IMAGE_REF}" == *'@'* ]]; then
  REPO="${IMAGE_REF%@*}"
else
  REPO="${IMAGE_REF%:*}"
fi
DIGEST_REF="$(docker image inspect "${IMAGE_REF}" --format '{{range .RepoDigests}}{{println .}}{{end}}' \
  | grep -F "${REPO}@" | head -n1 || true)"
if [[ -z "${DIGEST_REF}" ]]; then
  echo "error: ${IMAGE_REF} has no repository digest (locally built image?)" >&2
  exit 1
fi
echo "pulled ${DIGEST_REF}"

if [[ "${RELAY_UPDATE_SKIP_VERIFY:-0}" == "1" ]]; then
  echo 'warning: signature verification is disabled' >&2
else
  IDENTITY="${RELAY_COSIGN_IDENTITY:-^https://github\.com/ausbitbank/banksia-vault-relay/\.github/workflows/release\.yml@refs/tags/}"
  ISSUER="${RELAY_COSIGN_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"
  if ! cosign verify \
    --certificate-identity-regexp "${IDENTITY}" \
    --certificate-oidc-issuer "${ISSUER}" \
    "${DIGEST_REF}" >/dev/null; then
    echo "error: Cosign verification failed for ${DIGEST_REF}" >&2
    docker image rm "${IMAGE_REF}" >/dev/null 2>&1 || true
    exit 1
  fi
  echo 'cosign signature verified'
fi

docker compose up -d --no-deps relay

NEW_CONTAINER="$(docker compose ps -q relay)"
if [[ -z "${NEW_CONTAINER}" ]]; then
  echo 'error: the relay container is not running after update' >&2
  exit 1
fi
NEW_IMAGE_ID="$(docker inspect --format '{{.Image}}' "${NEW_CONTAINER}")"
if [[ -n "${OLD_IMAGE_ID}" && "${OLD_IMAGE_ID}" == "${NEW_IMAGE_ID}" ]]; then
  echo 'relay is already on the current image'
  exit 0
fi

echo 'waiting for the updated relay to become healthy'
for _ in $(seq 1 45); do
  STATUS="$(docker inspect \
    --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
    "${NEW_CONTAINER}" 2>/dev/null || true)"
  if [[ "${STATUS}" == 'healthy' || "${STATUS}" == 'running' ]]; then
    echo "relay is ${STATUS}"
    exit 0
  fi
  sleep 2
done

echo 'error: the updated relay did not become healthy; roll back by pinning the previous image tag/digest' >&2
exit 1
