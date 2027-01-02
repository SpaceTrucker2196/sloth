#!/bin/sh
# sloth-monitor-up against a made-up /sys/class/net and recording ip and iw.
# The script has no test hooks on purpose (it runs as root from
# ExecStartPre=+), so the paths are rewritten in a copy.
# shellcheck disable=SC2016  # check() evals its condition
set -u
SRC=$(dirname "$0")/../../packaging/bin/sloth-monitor-up
W=$(mktemp -d) || exit 1
trap 'rm -rf "$W"' EXIT
pass=0; fail=0
check() { if eval "$1"; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL: $2"; fi; }

mkdir -p "$W/net/mon0" "$W/sbin"
sed -e "s#/sys/class/net#$W/net#g" -e "s#/usr/sbin/#$W/sbin/#g" "$SRC" > "$W/up"
check '! grep -qE "/sys/class/net|/usr/sbin/" "$W/up"' "the copy still names a real path"

cat > "$W/sbin/ip" <<EOS
#!/bin/sh
echo "ip \$*" >> "$W/calls"
[ -e "$W/ip_fails" ] && exit 2
[ -e "$W/ip_noop" ] && exit 0
case "\$4" in up) echo 0x1003 ;; down) echo 0x1002 ;; esac > "$W/net/\$3/flags"
EOS
cat > "$W/sbin/iw" <<EOS
#!/bin/sh
echo "iw \$*" >> "$W/calls"
echo 803 > "$W/net/\$2/type"
EOS
chmod +x "$W/sbin/ip" "$W/sbin/iw"

run() { # type flags
    echo "$1" > "$W/net/mon0/type"; echo "$2" > "$W/net/mon0/flags"; : > "$W/calls"
    sh "$W/up" mon0 > "$W/out" 2>&1; rc=$?
}

run 803 0x1003
check '[ $rc -eq 0 ]' "monitor and up: exit $rc"
check '[ ! -s "$W/calls" ]' "monitor and up: the link was touched"
check 'grep -q "leaving it alone" "$W/out"' "monitor and up: not said"

run 803 0x1002
check '[ $rc -eq 0 ]' "monitor but down: exit $rc"
check '[ "$(cat "$W/calls")" = "ip link set mon0 up" ]' "monitor but down: not exactly one 'up'"
check '[ "$(cat "$W/net/mon0/flags")" = 0x1003 ]' "monitor but down: still down"
check '! grep -q "leaving it alone" "$W/out"' "monitor but down: said it was left alone"

touch "$W/ip_noop"; run 803 0x1002; rm "$W/ip_noop"
check '[ $rc -eq 1 ]' "up had no effect: exit $rc"
check 'grep -q "did NOT come up" "$W/out"' "up had no effect: not said"

touch "$W/ip_fails"; run 803 0x1002; rm "$W/ip_fails"
check '[ $rc -ne 0 ]' "ip refused (rfkill): exit 0"

run 1 0x1003
check '[ $rc -eq 0 ]' "managed: exit $rc"
check '[ "$(tr "\n" ";" < "$W/calls")" = "ip link set mon0 down;iw dev mon0 set type monitor;ip link set mon0 up;" ]' "managed: wrong order"

sh "$W/up" none0 > "$W/out" 2>&1; rc=$?
check '[ $rc -eq 1 ]' "absent: exit $rc"

echo "test_monitor_up: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
