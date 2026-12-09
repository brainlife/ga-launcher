#!/bin/bash

#return code 0 = running
#return code 1 = finished successfully
#return code 2 = failed
#return code 3 = unknown (retry later)

if [ -f startup.failed ]; then
    echo "notebook startup failed; see startup.log and pull.log"
    exit 2
fi

if [ -f startup.pending ]; then
    if [ -f startup.cancelled ]; then
        echo "notebook startup cancelled"
        exit 1
    fi
    if [ -s startup.pid ]; then
        read -r worker_generation worker_pid < startup.pid
        if [ "$worker_generation" = "$(cat startup.generation 2>/dev/null)" ]; then
            if ! [[ "$worker_pid" =~ ^[1-9][0-9]*$ ]] || ! kill -0 "$worker_pid" 2>/dev/null; then
                echo "notebook startup worker exited; see startup.log"
                exit 2
            fi
        fi
    fi
    case "$(cat startup.pending)" in
        'preparing authenticated S3 storage') echo "preparing authenticated S3 storage" ;;
        'starting notebook container') echo "starting notebook container" ;;
        *) echo "preparing notebook startup" ;;
    esac
    exit 0
fi

if [ ! -s container.id ]; then
    if [ -f pull.log ]; then
	    tail -1 pull.log
	    exit 0
    else
	    echo "container fail to start?"
	    exit 3
    fi
fi

id=$(cat container.id)
if ! docker inspect "$id" > inspect.json; then
    echo "not running (container unavailable)"
    exit 2 #disappeared?
fi

case "$(jq -r '.[0].State.Running' inspect.json 2>/dev/null)" in
true) ;;
false)
    echo "not running (container stopped)"
    exit 2
    ;;
*)
    echo "unable to determine container state"
    exit 3
    ;;
esac

# URL_PREFIX is normally a path, such as "ipython", rather than a hostname.
# Use the same public origin as the API so the check also covers the proxy.
url=$(python3 - <<'PY'
import json
import os
import sys
from urllib.parse import urlsplit, urlunsplit

try:
    with open("container.json") as stream:
        metadata = json.load(stream)
    port = metadata["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid port")
    prefix = metadata.get("prefix") or os.environ.get("URL_PREFIX") or "ipython"
    if not isinstance(prefix, str):
        raise ValueError("invalid prefix")
    if prefix.startswith(("http://", "https://")):
        target = urlsplit(prefix)
    else:
        origin = urlsplit(os.environ.get("BRAINLIFE_API_URL") or "https://brainlife.io")
        target = origin._replace(path=prefix, query="", fragment="")
    if (target.scheme not in ("http", "https") or not target.hostname
            or target.username or target.password or target.query or target.fragment
            or any(character.isspace() for character in target.netloc + target.path)
            or "?" in target.path or "#" in target.path):
        raise ValueError("invalid proxy URL")
    parts = [part for part in (target.path.strip("/"), str(port)) if part]
    path = "/" + "/".join(parts) + "/"
    print(urlunsplit(target._replace(path=path)))
except (OSError, ValueError, TypeError, KeyError):
    sys.exit(1)
PY
)
if [ $? -ne 0 ]; then
    echo "invalid notebook connection metadata"
    exit 3
fi

# The scheduler gives the whole status hook ten seconds. Never stream notebook
# HTML into status_msg, and leave time for Docker and metadata checks.
if curl --fail --silent --output /dev/null --connect-timeout 2 --max-time 5 "$url"; then
    echo "running"
else
    echo "waiting for notebook proxy to respond"
fi
exit 0
