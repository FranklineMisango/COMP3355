#!/bin/bash
# Start or re-enter the COMP3355 Docker environment
# Usage: ./run_in_env.sh [command]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONTAINER_NAME="comp3355"

# Check if container exists
if docker ps -a --format '{{.Names}}' | grep -q "^${CONTAINER_NAME}$"; then
    # Container exists — start if stopped, then exec
    docker start "${CONTAINER_NAME}" 2>/dev/null
    if [ $# -eq 0 ]; then
        exec docker exec -it -w /workspace/assignment "${CONTAINER_NAME}" /bin/bash
    else
        exec docker exec -it -w /workspace/assignment "${CONTAINER_NAME}" "$@"
    fi
else
    # Create new container
    docker run -d --name "${CONTAINER_NAME}" \
        --mount type=bind,source="${SCRIPT_DIR}/assignment",target=/workspace/assignment \
        comp3355-env:latest tail -f /dev/null
    sleep 1
    if [ $# -eq 0 ]; then
        exec docker exec -it -w /workspace/assignment "${CONTAINER_NAME}" /bin/bash
    else
        exec docker exec -it -w /workspace/assignment "${CONTAINER_NAME}" "$@"
    fi
fi