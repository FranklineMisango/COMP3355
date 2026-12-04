#!/usr/bin/env bash
# Submit all remaining packed targets to the evaluator, one at a time,
# auto-retrying when the queue is busy.
#
#   ./scripts/submit_all_remaining.sh
#
# Reads EC2 connection info from .aws-lab-state.json (produced by aws-spot-launch.sh).
# Seeds are already packed on the EC2 instance in work/<target>/submission/.
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$LAB_ROOT"
STATE_FILE="${LAB_ROOT}/.aws-lab-state.json"

if [[ ! -f "$STATE_FILE" ]]; then
  echo "No $STATE_FILE. Is the Spot instance still running?" >&2
  exit 1
fi

REGION=$(jq -r .region "$STATE_FILE")
INSTANCE_ID=$(jq -r .instance_id "$STATE_FILE")
PUBLIC_IP=$(jq -r .public_ip "$STATE_FILE")
KEY_FILE=$(jq -r .key_file "$STATE_FILE")
export AWS_DEFAULT_REGION="$REGION"

SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=30 -o BatchMode=yes -i "$KEY_FILE")
REMOTE="ubuntu@$PUBLIC_IP"

# Credentials come from the environment or the gitignored .flab-creds file in
# the lab root; never hardcode them (they must not end up in git history).
if [[ -z "${FLAB_USER:-}" || -z "${FLAB_PASSWORD:-}" ]]; then
  if [[ -f "$LAB_ROOT/.flab-creds" ]]; then
    # shellcheck disable=SC1091
    . "$LAB_ROOT/.flab-creds"
  fi
fi
if [[ -z "${FLAB_USER:-}" || -z "${FLAB_PASSWORD:-}" ]]; then
  echo "Set FLAB_USER/FLAB_PASSWORD (env or $LAB_ROOT/.flab-creds) before running." >&2
  exit 2
fi
export FLAB_USER FLAB_PASSWORD

targets=(tinyxml2 giflib libjpeg-turbo libsndfile libvpx mpg123 muparser libwebp)

log() { echo "[$(date -u +"%H:%M:%S UTC")] $*"; }

log "Target instance: $INSTANCE_ID ($PUBLIC_IP) in $REGION"
log "Lab user: $FLAB_USER"

# Verify instance is running
state=$(aws ec2 describe-instances --region "$REGION" --instance-ids "$INSTANCE_ID" \
  --query 'Reservations[0].Instances[0].State.Name' --output text 2>/dev/null || echo "unknown")
if [[ "$state" != "running" ]]; then
  log "WARNING: instance state is $state (not running). Submissions may fail."
fi

for slug in "${targets[@]}"; do
  log "=== Checking $slug submission dir on EC2 ==="
  # Check if submission dir exists and has files
  file_count=$(ssh "${SSH_OPTS[@]}" "$REMOTE" \
    "cd ~/fuzzing-lab && if [[ -d work/$slug/submission ]]; then ls work/$slug/submission/ 2>/dev/null | wc -l; else echo 0; fi" 2>/dev/null || echo 0)
  if [[ "$file_count" -eq 0 || "$file_count" == "0" ]]; then
    log "SKIP $slug: no packed seeds on EC2"
    continue
  fi
  log "$slug has $file_count seed file(s) packed"

  log "=== Submitting $slug ==="
  attempt=0
  while true; do
    attempt=$((attempt + 1))
    output=$(ssh "${SSH_OPTS[@]}" "$REMOTE" \
      "cd ~/fuzzing-lab && FLAB_USER='$FLAB_USER' FLAB_PASSWORD='$FLAB_PASSWORD' ./scripts/submit-seeds.sh '$slug' work/$slug/submission/*" 2>&1) || true
    echo "$output"

    if echo "$output" | grep -q "Queued:"; then
      log "=== $slug QUEUED — waiting 10s before next target ==="
      sleep 10
      break
    elif echo "$output" | grep -q "still busy"; then
      log "=== $slug busy (409), retrying in 30s (attempt $attempt) ==="
      sleep 30
      if [[ $attempt -ge 15 ]]; then
        log "=== $slug giving up after 15 attempts ==="
        break
      fi
      continue
    elif echo "$output" | grep -q "Login failed\|401\|csrf\|must_change"; then
      log "=== $slug auth failed — check FLAB_USER/FLAB_PASSWORD ==="
      break
    else
      log "=== $slug submit failed or unexpected response, skipping ==="
      break
    fi
  done
done

log "=== ALL REMAINING SUBMISSIONS ATTEMPTED ==="
log "Check https://comp3355-fuzzing.lantern.cool/ (My recent submissions) for evaluation results."
log "When done, terminate the instance: ./aws/aws-teardown.sh"
