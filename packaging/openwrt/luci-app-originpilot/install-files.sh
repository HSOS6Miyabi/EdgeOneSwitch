#!/bin/sh
# Install just the four architecture-independent LuCI files, never the service or its config.
set -eu
case "${1-}" in
    /*) ;;
    *) echo "Usage: sh install-files.sh /absolute/staging/root" >&2; exit 2 ;;
esac
dest="${1%/}"
src="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/files"
umask 022
for file in \
    usr/share/rpcd/ucode/originpilot.uc \
    usr/share/rpcd/acl.d/luci-app-originpilot.json \
    usr/share/luci/menu.d/luci-app-originpilot.json \
    www/luci-static/resources/view/originpilot/service.js
do
    mkdir -p "$dest/${file%/*}"
    cp "$src/$file" "$dest/$file"
    chmod 0644 "$dest/$file"
done
