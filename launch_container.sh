#!/bin/bash

# Detached from Amaretti's 45-second start hook. Credentials may need one relay
# cycle before the privileged mount helper can prepare the three task mounts.
set +x
set -e
generation=$1

current_startup() {
    [ "$(cat startup.generation 2>/dev/null)" = "$generation" ]
}

cancelled() {
    ! current_startup || [ -e startup.cancelled ]
}

finish() {
    result=$?
    if current_startup; then
        if [ "$result" -ne 0 ] && [ ! -e startup.cancelled ]; then
            printf '%s\n' 'notebook startup failed; see startup.log and pull.log' > startup.failed
        fi
        rm -f startup.pending
    fi
}
trap finish EXIT

cancelled && exit 0
group_id=$(jq -r .group config.json)
container=$(jq -r .container config.json)
project_id=$(jq -r .project._id config.json)
port=$(jq -r .port container.json)
TASK_ID=${TASK_ID:-debug}
name=$group_id.$TASK_ID

input_mount=()
if [ -d "/mnt/secondary/$group_id" ]; then
    input_mount=(-v "/mnt/secondary/$group_id:/input:ro,shared" -v "/mnt/secondary/$group_id:/notebook/input:ro,shared")
fi

notebook_env=()
if [ "${BRAINLIFE_DATA_ACCESS:-}" = '1' ]; then
    notebook_env=(-e 'PYTHONPATH=/opt/brainlife')
fi
s3_mount=()
if [ "${BRAINLIFE_SCOPED_S3:-}" = "1" ]; then
    printf '%s\n' 'preparing authenticated S3 storage' > startup.pending
    python3 ./mount_storage.py > storage.args
    while IFS= read -r argument; do s3_mount+=("$argument"); done < storage.args
fi
if [ -n "$BRAINLIFE_API_URL" ] && [ "$TASK_ID" != "debug" ]; then
    # Preserve best-effort bootstrap mounting on resources without the scoped
    # credential helper and external DANDI roots on every resource. Scoped S3
    # resources must never take the anonymous S3 fallback.
    set +e
    export AWS_REGION="${AWS_REGION:-us-east-2}"
    if ! mounts=$(./fetch_bootstrap.sh); then
        echo "failed to fetch optional bootstrap mounts"
        mounts='{"mounts":[]}'
    fi
    while read -r m; do
        type=$(echo "$m" | jq -r '.type // "s3"')
        if [ "${BRAINLIFE_SCOPED_S3:-}" = "1" ] && [ "$type" != "dandi" ]; then
            continue
        fi
        mountpoint=$(echo "$m" | jq -r .mountpoint)
        readonly=$(echo "$m" | jq -r .readonly)
        mkdir -p "$mountpoint"
        if [ "$type" = "dandi" ]; then
            dandiset=$(echo "$m" | jq -r .dandiset)
            version=$(echo "$m" | jq -r '.version // "draft"')
            if ! mountpoint -q "$mountpoint"; then
                DANDIFS_ALLOW_OTHER=1 nohup python3 "$(pwd)/dandifs.py" "$mountpoint" "$dandiset" "$version" > "dandi.$dandiset.log" 2>&1 &
                for i in $(seq 1 10); do mountpoint -q "$mountpoint" && break; sleep 0.5; done
            fi
        else
            bucket=$(echo "$m" | jq -r .bucket)
            prefix=$(echo "$m" | jq -r .prefix)
            opts=(-o allow_other -o use_path_request_style -o "url=https://s3.$AWS_REGION.amazonaws.com" -o "endpoint=$AWS_REGION" -o public_bucket=1)
            [ "$readonly" = "true" ] && opts+=(-o ro)
            mountpoint -q "$mountpoint" || s3fs "$bucket:/$prefix" "$mountpoint" "${opts[@]}"
        fi
        if ! mountpoint -q "$mountpoint"; then
            echo "failed to mount $mountpoint ($type) - skipping"
            continue
        fi
        bind="rw"; [ "$readonly" = "true" ] && bind="ro"
        s3_mount+=(-v "$mountpoint:$mountpoint:$bind,shared")
    done < <(echo "$mounts" | jq -c '.mounts[]')
    set -e
fi

cancelled && exit 0
dandi_mount=()
dandiset=$(jq -r '.dandiset // empty' config.json)
if [ -n "$dandiset" ]; then
    set +e
    dandi_mp="/mnt/dandi/$TASK_ID"
    mkdir -p "$dandi_mp"
    dandi_args=("$dandi_mp")
    [ "$dandiset" != "all" ] && dandi_args+=("$dandiset")
    if ! mountpoint -q "$dandi_mp"; then
        DANDIFS_ALLOW_OTHER=1 nohup python3 "$(pwd)/dandifs.py" "${dandi_args[@]}" > dandi.log 2>&1 &
        for i in $(seq 1 10); do mountpoint -q "$dandi_mp" && break; sleep 0.5; done
    fi
    if mountpoint -q "$dandi_mp"; then
        dandi_mount=(-v "$dandi_mp:/notebook/dandi:ro,shared")
    else
        echo "failed to mount DANDI - skipping"
    fi
    set -e
fi

cancelled && exit 0
printf '%s\n' 'starting notebook container' > startup.pending
# Remove only an already observed container ID. A newer generation can reuse the
# task's name while this worker is yielding, so never remove by the shared name.
previous_id=$(docker inspect --format '{{.Id}}' "$name" 2>/dev/null) || previous_id=""
cancelled && exit 0
if [ -n "$previous_id" ]; then
    docker rm -f "$previous_id" >/dev/null 2>&1 || true
fi
cancelled && exit 0
docker run \
    --name "$name" \
    --restart=always \
    -v "$(pwd)/notebook:/notebook" \
    -v "$(pwd)/jupyter_notebook_config.py:/etc/jupyter/jupyter_notebook_config.py" \
    -e "PROJECT_ID=$project_id" \
    "${notebook_env[@]}" \
    "${input_mount[@]}" \
    "${s3_mount[@]}" \
    "${dandi_mount[@]}" \
    -p "$port:8080" \
    --memory=16g \
    --cpus=4 \
    -d "$container" > "container.id.$generation" 2> pull.log

id=$(cat "container.id.$generation")
if current_startup; then
    # Publish the ID before checking cancellation, so stop.sh can always find a
    # container created just as it was asked to stop.
    mv "container.id.$generation" container.id
fi
if cancelled; then
    # stop.sh may run while Docker is pulling an image or creating the container.
    docker stop "$id" >/dev/null 2>&1 || true
    docker rm "$id" >/dev/null 2>&1 || true
    rm -f "container.id.$generation"
    if current_startup && [ "$(cat container.id 2>/dev/null)" = "$id" ]; then
        rm -f container.id
    fi
    exit 0
fi
