#!/bin/bash

# Bootstrap metadata is public for ordinary GA tasks; private tasks require a JWT.
# Never trace the optional credential, even if the caller enabled shell tracing.
set +x
set -e

if [ -z "${BRAINLIFE_API_URL:-}" ] || [ -z "${TASK_ID:-}" ]; then
    echo "bootstrap requires BRAINLIFE_API_URL and TASK_ID" >&2
    exit 1
fi

api_url=$BRAINLIFE_API_URL
while [[ "$api_url" == */ ]]; do
    api_url=${api_url%/}
done

headers=()
if [ -n "${BRAINLIFE_API_JWT:-}" ] && [ "$BRAINLIFE_API_JWT" != "TOKEN" ]; then
    headers=(-H "Authorization: Bearer $BRAINLIFE_API_JWT")
fi

# A configured credential failure must not retry anonymously.
if ! metadata=$(curl -fsS --connect-timeout 5 --max-time 15 "${headers[@]}" \
    "$api_url/task/$TASK_ID/bootstrap" 2>/dev/null); then
    echo "failed to fetch bootstrap metadata" >&2
    exit 1
fi

if ! printf '%s\n' "$metadata" | jq -e \
    'type == "object" and (.mounts | type == "array")' >/dev/null 2>&1; then
    echo "invalid bootstrap metadata: expected a mounts array" >&2
    exit 1
fi

printf '%s\n' "$metadata"
