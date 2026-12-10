#!/usr/bin/env sh
# Sync a release version into the app manifests. Run by cocogitto's
# pre_bump_hooks as `scripts/sync-version.sh {{version}}`, so the bump commit
# carries the new version alongside CHANGELOG.md and the v{{version}} tag.
set -eu
version="${1:?usage: sync-version.sh VERSION}"

sed -i.bak "s/^version = .*/version = \"$version\"/" Cargo.toml && rm -f Cargo.toml.bak
if [ -f nsh.json ]; then
  sed -i.bak "s/\"version\": .*/\"version\": \"$version\",/" nsh.json && rm -f nsh.json.bak
fi

echo "synced version $version"
