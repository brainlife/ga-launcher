#!/bin/bash

# A detached startup worker may still be waiting for scoped credentials. It
# checks this marker before launch and also cleans up an in-flight Docker create.
touch startup.cancelled

if [ -s container.id ]; then
    id=$(cat container.id)
    docker stop "$id"
    docker rm "$id"
fi

#unmount the DANDI FUSE mount so dandifs.py exits (best-effort)
[ -z "$TASK_ID" ] && TASK_ID="debug"
fusermount -u "/mnt/dandi/$TASK_ID" 2>/dev/null || umount "/mnt/dandi/$TASK_ID" 2>/dev/null || true
