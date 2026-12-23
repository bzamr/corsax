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
# The Arch package mirrors the workspace version; a new upstream version
# also resets pkgrel to 1.
if [ -f contrib/arch/PKGBUILD ]; then
  sed -i.bak -e "s/^pkgver=.*/pkgver=$version/" -e "s/^pkgrel=.*/pkgrel=1/" contrib/arch/PKGBUILD &&
    rm -f contrib/arch/PKGBUILD.bak
fi

echo "synced version $version"
