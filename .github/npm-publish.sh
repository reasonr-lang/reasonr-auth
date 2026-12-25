#!/bin/sh
# npm-publish.sh [--dry-run] DIR: publishes the npm tarballs in DIR, each
# by its path (./DIR/x.tgz: npm takes DIR/x.tgz for a GitHub user/repo,
# as 0.8.1's npm.yml did). A version npm already has is left there. The
# release's npm.yml runs it on the GitHub release's tarballs; the commit
# stage runs it with --dry-run on the packages npm pack makes, so the
# command the release runs is the one the commit stage checked.
set -e
dry=""
if [ "$1" = "--dry-run" ]; then dry="--dry-run"; shift; fi
dir=${1:?the directory of the tarballs}
case "$dir" in /*|./*) ;; *) dir="./$dir" ;; esac
found=""
for t in "$dir"/*.tgz; do
  [ -f "$t" ] || continue
  found=1
  name=$(tar -xOzf "$t" package/package.json | node -p 'JSON.parse(require("fs").readFileSync(0)).name')
  version=$(tar -xOzf "$t" package/package.json | node -p 'JSON.parse(require("fs").readFileSync(0)).version')
  if [ -z "$dry" ] && [ "$(npm view "$name@$version" version 2>/dev/null)" = "$version" ]; then
    echo "$name@$version is published"
    continue
  fi
  if [ -n "$dry" ]; then
    # Dry: npm read the tarball at its path; a version it has already is
    # refused after that, which is as far as a dry run can go.
    out=$(npm publish "$t" --access public --dry-run 2>&1) || echo "$out" | grep -q "cannot publish over the previously published" || { echo "$out" >&2; exit 1; }
    echo "$name@$version: npm publish $t (dry)"
    continue
  fi
  npm publish "$t" --access public || [ "$(npm view "$name@$version" version 2>/dev/null)" = "$version" ]
done
[ -n "$found" ] || { echo "no tarballs in $dir" >&2; exit 1; }
