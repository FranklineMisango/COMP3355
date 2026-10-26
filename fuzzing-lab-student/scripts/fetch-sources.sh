#!/usr/bin/env bash
# Clone the pinned source repository of one or more targets.
#
#   ./scripts/fetch-sources.sh              # every target
#   ./scripts/fetch-sources.sh cjson giflib # selected targets
#
# The source is cloned into source-repos/<slug>/ and checked out at the commit
# recorded in targets/<slug>/manifest.json. Targets that upstream ships as
# snapshots instead of git revisions (mpg123) are reported and skipped: build
# them with ./scripts/build-target.sh, which downloads the pinned tarball.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
dest="$here/source-repos"
mkdir -p "$dest"

default_targets() {
  ls "$here/targets" | grep -v '^README' | sort
}

if [[ $# -eq 0 ]]; then
  set -- $(default_targets)
fi

for slug in "$@"; do
  manifest="$here/targets/$slug/manifest.json"
  if [[ ! -f "$manifest" ]]; then
    echo "unknown target: $slug" >&2
    exit 2
  fi
  url="$(python3 -c "import json;print(json.load(open('$manifest')).get('repository') or '')")"
  commit="$(python3 -c "import json;print(json.load(open('$manifest')).get('source_commit') or '')")"
  snapshot="$(python3 -c "import json;print(json.load(open('$manifest')).get('snapshot') or '')")"

  if [[ -z "$url" || -z "$commit" ]]; then
    echo "== $slug: upstream publishes snapshots, not git revisions"
    [[ -n "$snapshot" ]] && echo "   pinned snapshot: $snapshot"
    echo "   use ./scripts/build-target.sh $slug <engine> (container route)"
    continue
  fi

  echo "== $slug: $url @ ${commit:0:12}"
  if [[ ! -d "$dest/$slug/.git" ]]; then
    # Some networks/proxies break HTTP/2 git clones; retry over HTTP/1.1.
    git clone --no-checkout "$url" "$dest/$slug" \
      || git -c http.version=HTTP/1.1 clone --no-checkout "$url" "$dest/$slug"
  fi
  git -C "$dest/$slug" fetch --tags origin || true
  git -C "$dest/$slug" checkout --force "$commit"
  git -C "$dest/$slug" log -1 --format='   now at %H %ad %s' --date=short
done

echo
echo "Sources are in $dest/."
