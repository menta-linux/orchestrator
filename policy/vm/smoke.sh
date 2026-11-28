#!/bin/bash
# Central MATE desktop smoke test, run INSIDE the VM at boot (package-agnostic assertions; component names are discovered, not listed).
# Order: record the existing Menta installation -> upgrade it offline to the candidate -> consistency -> start the session -> assert.
# Results go to a file inside the image (read back with debugfs after power-off) AND to the serial console: a serial port drops queued
# output at power-off, so the console alone is not a reliable results channel.
mkdir -p /var/local/menta; : > /var/local/menta/result.log
exec > >(tee -a /var/local/menta/result.log > /dev/ttyS0) 2>&1
set -u
export DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
# a systemd service has no login environment: give the session what a login would (libICE dereferences a NULL HOME)
export HOME=/root USER=root LOGNAME=root XDG_RUNTIME_DIR=/run/user/0 XDG_SESSION_ID=1 XDG_SESSION_CLASS=user XDG_SESSION_TYPE=x11
mkdir -p "$XDG_RUNTIME_DIR" && chmod 700 "$XDG_RUNTIME_DIR"
echo "@@VM-BOOT kernel=$(uname -r) virt=$(systemd-detect-virt) mem=$(awk '/MemTotal/{print $2}' /proc/meminfo)kB"
step() { echo "@@RC $1 $2"; }
. /var/local/menta/session.conf      # the desktop-specific part comes from a versioned fixture, never from this script
mode=$(sed -n 's/.*menta\.smoke=\([a-z]*\).*/\1/p' /proc/cmdline); mode=${mode:-candidate}
echo "@@MODE $mode"
# 1. owners of every path the candidate ships, before the upgrade (this is the real, existing installation)
for d in /var/local/menta/new/*.deb; do dpkg-deb -c "$d" | awk '$1 ~ /^[-lh]/ {print $6}' | sed 's|^\./|/|' ; done | sort -u > /tmp/paths
own_all() { xargs -a /tmp/paths -d '\n' dpkg -S 2>/dev/null | awk -v t="$1" '{ i=index($0, ": "); o=substr($0, 1, i-1); p=substr($0, i+2); sub(/,.*/, "", o); sub(/:[a-z0-9]+$/, "", o); print "@@OWN-" t " " o " " p }'; }
own_all before
dpkg -l | awk '/^ii/ {print "@@PKG-before " $2 " " $3}' | grep -iE "menta|mate-desktop|libmate-desktop|wayland-protocols"
# 2. upgrade the existing installation to the candidate
case $mode in
  candidate)   # upgrade the existing installation to the candidate (offline: every dependency is already in the image)
    echo "@@BEGIN upgrade"
    apt-get -o Acquire::Languages=none -o Dpkg::Options::=--force-confold -y --no-install-recommends install /var/local/menta/new/*.deb 2>&1 | tail -30
    rc=${PIPESTATUS[0]}; echo "@@END upgrade"; step upgrade $rc ;;
  baseline)    # control: the existing Menta installation, untouched
    step upgrade 0 ;;
  debian)      # control: stock Debian MATE (downgrade the Menta packages to the archive versions)
    echo "@@BEGIN upgrade"
    apt-get update -qq 2>&1 | tail -3
    pk=$(dpkg -l | awk '/^ii/ && ($3 ~ /menta/) {print $2}' | sed 's/:.*//' | sort -u)
    apt-get -y --allow-downgrades --no-install-recommends install $(for p in $pk; do echo "$p/trixie"; done) 2>&1 | tail -15
    rc=${PIPESTATUS[0]}; echo "@@END upgrade"; step upgrade $rc ;;
esac
echo "@@AUDIT $(dpkg --audit | wc -l)"; apt-get check >/dev/null 2>&1; step aptcheck $?
own_all after
while read -r p; do [ -e "$p" ] || [ -L "$p" ] || echo "@@MISSING $p"; done < /tmp/paths
# 3. the desktop session (X11 on a virtual framebuffer: the only session type Menta supports today)
export DISPLAY=:99
Xvfb :99 -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 &
sleep 3
echo "@@XVFB $(pgrep -x Xvfb >/dev/null && echo up || echo DOWN)"
session() {  # $1 = round (bounded: a stalled session becomes a reported failure, not a hung VM)
  timeout 300 dbus-run-session -- bash -c '
    . /var/local/menta/session.conf
    for kv in $SESSION_ENV; do export "$kv"; done
    $SESSION_CMD >/tmp/session.$0.log 2>&1 &
    SP=$!
    first=${SESSION_PROCS%% *}
    for i in $(seq 1 60); do pgrep -x "$first" >/dev/null && break; sleep 1; done
    sleep 20
    for p in $SESSION_PROCS $SESSION_OPT_PROCS; do pgrep -x "$p" >/dev/null && echo "@@PROC-$0 $p up" || echo "@@PROC-$0 $p DOWN"; done
    gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.ListNames 2>&1 \
      | tr "," "\n" | tr -d "[]() " | tr -d "\x27" | grep -E "^($(echo $SESSION_DBUS | sed "s/ /|/g"))" | sort -u | sed "s/^/@@DBUS-$0 /"
    set -- $0 $SESSION_SETTINGS; r=$1; shift
    echo "@@GSET-$r $(gsettings get "$@" 2>&1)"
    echo "@@GSETDUMP-$r $(dconf dump / 2>/dev/null | md5sum | cut -c1-12)"
    echo "@@BEGIN sesslog-$r"; tail -n 12 /tmp/session.$r.log 2>/dev/null; echo "@@END sesslog-$r"
    kill -TERM $SP 2>/dev/null; sleep 4
    for p in $SESSION_PROCS $SESSION_OPT_PROCS; do pkill -TERM -x "$p" 2>/dev/null; done; sleep 2
  ' "$1"
  echo "@@SESSION-END $1 rc=$?"
}
session 1
echo "@@BEGIN kernel-segv"; dmesg | grep -iE "segfault|general protection|traps:" | tail -4; echo "@@END kernel-segv"
. /var/local/menta/session.conf
if ! pgrep -x "${SESSION_PROCS##* }" >/dev/null; then   # a crash backtrace for the report (debug symbols of the packages under test are installed in the image)
  echo "@@BEGIN backtrace"
  dbus-run-session -- bash -c '. /var/local/menta/session.conf; for kv in $SESSION_ENV; do export "$kv"; done; timeout 90 gdb -q -batch -ex run -ex "bt 14" --args $SESSION_CMD 2>&1 | tail -n 30'
  echo "@@END backtrace"
fi
session 2          # repeated startup must be idempotent: same processes, same settings
echo "@@VM-DONE"
sync; sleep 5            # let the console drain; the authoritative copy is the file
systemctl poweroff
