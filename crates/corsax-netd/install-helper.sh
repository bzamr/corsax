#!/bin/sh
# Corsax Linux helper setup script, run as root via pkexec.
# Usage: install-helper.sh <user> <netd-binary> <systemd-unit>
# Creates the corsax group, adds the desktop user to it, installs the helper
# daemon and systemd unit, and enables/restarts corsax-netd.service.
set -eu

GROUP_NAME=corsax

if [ "$#" -ne 3 ]; then
    echo "usage: $0 <user> <netd-binary> <systemd-unit>" >&2
    exit 2
fi

username=$1
binary_src=$2
unit_src=$3

if [ -z "$username" ] || [ -z "$binary_src" ] || [ -z "$unit_src" ]; then
    echo "install-helper: user, netd binary, and systemd unit arguments must be non-empty" >&2
    exit 2
fi

case "$username" in
    -*)
        echo "install-helper: invalid user name: $username" >&2
        exit 2
        ;;
esac

if ! id "$username" >/dev/null 2>&1; then
    echo "install-helper: user does not exist: $username" >&2
    exit 2
fi

if [ ! -f "$binary_src" ] || [ ! -r "$binary_src" ]; then
    echo "install-helper: netd binary is not a readable regular file: $binary_src" >&2
    exit 2
fi

if [ ! -f "$unit_src" ] || [ ! -r "$unit_src" ]; then
    echo "install-helper: systemd unit is not a readable regular file: $unit_src" >&2
    exit 2
fi

if ! getent group "$GROUP_NAME" >/dev/null 2>&1; then
    groupadd --system "$GROUP_NAME"
fi

relogin_required=0
groups=" $(id -nG "$username") "
case "$groups" in
    *" $GROUP_NAME "*)
        ;;
    *)
        usermod --append --groups "$GROUP_NAME" "$username"
        relogin_required=1
        ;;
esac

install -m 0755 "$binary_src" /usr/bin/corsax-netd
install -m 0644 "$unit_src" /etc/systemd/system/corsax-netd.service

systemctl daemon-reload
systemctl enable corsax-netd.service
systemctl restart corsax-netd.service

printf 'CORSAX_RELOGIN_REQUIRED=%s\n' "$relogin_required"
