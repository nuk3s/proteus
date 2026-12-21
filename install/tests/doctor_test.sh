#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
source tests/_assert.sh
source install/lib/common.sh
source install/lib/doctor.sh
load_config install/tests/fixtures/good.conf; validate_config
export PATH="$PWD/install/tests/fixtures/mock:$PATH"

echo "check_ifaces: present interfaces pass"
check_ifaces >/dev/null 2>&1 && r=pass || r=fail
assert_eq "$r" pass "ens18/ens19 present -> pass"

echo "check_ifaces: missing interface fails"
( CLIENT_IFACE=missing0 check_ifaces >/dev/null 2>&1 ) && r=pass || r=fail
assert_eq "$r" fail "missing iface -> fail"

# check_ssh_source reads the sockets, the management address, and the session
# that runs the installer. Each scenario sets them: LISTEN and SESSIONS hold ss
# lines, and OWN holds the SSH_CONNECTION value.
sshd_on() { printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n' "$1"; }
in_from() { printf 'ESTAB 0 0 %s %s users:(("sshd-session",pid=2,fd=4))\n' "$2" "$1"; }  # <peer> <local>
ssh_check() { # sets OUT and RC
    OUT=$( ss() { case "$1" in *l*) printf '%s\n' "$LISTEN";; *) printf '%s\n' "$SESSIONS";; esac; }
           ip() { [[ "$*" == *"addr show"*ens18* ]] && echo "2: ens18    inet 10.0.0.5/24 brd x scope global ens18"; return 0; }
           _ssh_connection() { printf '%s' "$OWN"; }
           check_ssh_source 2>&1 ); RC=$?
}
said() { grep -qF -- "$1" <<<"$OUT" && echo y || echo n; }
LISTEN=$(sshd_on 22)
OWN="10.0.0.200 51000 10.0.0.5 22"

echo "check_ssh_source: sessions that the ruleset keeps"
SESSIONS=$(in_from 10.0.0.200:51000 10.0.0.5:22); ssh_check
assert_eq "$RC" 0 "a source inside MGMT_CIDR"
OWN="192.168.7.9 51000 10.0.0.5 22" SESSIONS=$(in_from 192.168.7.9:51000 10.0.0.5:22) ssh_check
assert_eq "$RC" 0 "a private source outside MGMT_CIDR that arrives on MGMT_IFACE"
OWN="" SESSIONS=$(in_from '[::ffff:192.168.7.9]:51000' '[::ffff:10.0.0.5]:22') ssh_check
assert_eq "$RC" 0 "an IPv4-mapped address is IPv4"
OWN="" SESSIONS=$'ESTAB 0 0 10.0.0.5:40000 203.0.113.9:22 users:(("ssh",pid=9,fd=3))\n'$(in_from 10.0.0.200:51000 10.0.0.5:22) ssh_check
assert_eq "$RC $(said 203.0.113.9)" "0 n" "an outbound SSH connection is not a session on this box"
SESSIONS=""; OWN="" ssh_check
assert_eq "$RC" 2 "no session at all -> warn"

echo "check_ssh_source: the installer's own session would be cut"
OWN="203.0.113.7 51000 10.0.0.5 22" SESSIONS=$(in_from 203.0.113.7:51000 10.0.0.5:22) ssh_check
assert_eq "$RC $(said 203.0.113.7)$(said 'RFC 1918')" "1 yy" "a public source"
OWN="fd00::9 51000 fd00::5 22" SESSIONS=$(in_from '[fd00::9]:51000' '[fd00::5]:22') ssh_check
assert_eq "$RC $(said fd00::9)$(said IPv6)$(said 10.0.0.5)" "1 yyy" "an IPv6 session, with the IPv4 address to use instead"
LISTEN=$(sshd_on 2222) OWN="10.0.0.200 51000 10.0.0.5 2222" SESSIONS=$(in_from 10.0.0.200:51000 10.0.0.5:2222) ssh_check
assert_eq "$RC $(said 2222)$(said 'Port 22')" "1 yy" "sshd on another port"
LISTEN="" OWN="10.0.0.200 51000 10.0.0.5 2222" SESSIONS=$(in_from 10.0.0.200:51000 10.0.0.5:2222) ssh_check
assert_eq "$RC" 1 "the port comes from SSH_CONNECTION when no listener is named sshd"
OWN="172.16.1.50 51000 172.16.1.5 22" SESSIONS=$(in_from 172.16.1.50:51000 172.16.1.5:22) ssh_check
assert_eq "$RC $(said ens18)" "1 y" "a private source that does not arrive on MGMT_IFACE"
OWN="203.0.113.7 51000 10.0.0.5 22" SESSIONS="" ssh_check
assert_eq "$RC" 1 "the own session counts even when ss lists nothing"

echo "check_ssh_source: other sessions, and an unknown own session"
both=$(in_from 10.0.0.200:51000 10.0.0.5:22; in_from 203.0.113.7:52000 10.0.0.5:22)
OWN="10.0.0.200 51000 10.0.0.5 22" SESSIONS=$both ssh_check
assert_eq "$RC $(said WARN)$(said 203.0.113.7)$(said FAIL)" "2 yyn" "another session that would be cut is a warning"
OWN="" SESSIONS=$both ssh_check
assert_eq "$RC $(said 203.0.113.7)" "1 y" "with the own session unknown, any cut session fails, not only the first"
OWN="10.0.0.99 40000 10.0.0.5 22" SESSIONS=$both ssh_check
assert_eq "$RC" 1 "a stale SSH_CONNECTION, as tmux keeps it, counts as unknown"

OWN="10.0.0.200 51000 172.16.1.5 22" SESSIONS=$(in_from 10.0.0.200:51000 172.16.1.5:22) ssh_check
assert_eq "$RC" 1 "a source in MGMT_CIDR that arrives on another interface is cut, so it fails"

echo "_ssh_connection: found in a parent process when sudo dropped it"
got=$(SSH_CONNECTION="192.0.2.1 1 192.0.2.2 22" bash -c '
    source install/lib/doctor.sh; unset SSH_CONNECTION; _ssh_connection')
assert_eq "$got" "192.0.2.1 1 192.0.2.2 22" "read from /proc"

echo "check_no_conflict: clean env passes"
check_no_conflict >/dev/null 2>&1 && r=pass || r=fail
assert_eq "$r" pass "no leftover netns/rules -> pass"

echo "check_line_speed: the measured rate against STREAMING_MIN_MBPS"
# The stub answers with "<http code> <bytes> <seconds>", as curl -w would.
curl() { echo "$*" > "$CURL_ARGS"; printf '%s' "$CURL_SAYS"; return "${CURL_RC:-0}"; }
CURL_ARGS=$(mktemp)
speed() { # speed <min> <curl answer>; sets OUT and RC
    OUT=$( STREAMING_MIN_MBPS=$1 CURL_SAYS=$2 check_line_speed 2>&1 ); RC=$?
}
says() { grep -q -- "$1" <<<"$OUT" && echo y || echo n; }
speed 25 "200 26214400 2.0"
assert_eq "$RC" 0 "105 Mbps against 25 -> pass"
assert_eq "$(says '104.9 Mbps')" y "the figure is printed"
assert_eq "$(grep -c -- '--max-time 15 ' "$CURL_ARGS")" 1 "the download has a hard time cap"
speed 25 "200 37500000 15.0"
assert_eq "$RC" 2 "20 Mbps against 25 -> warn"
assert_eq "$(says 'STREAMING_MIN_MBPS=10 ')" y "it names half the measured rate"
CURL_RC=28 speed 25 "200 37500000 15.0"
assert_eq "$RC $(says '20.0 Mbps')" "2 y" "a download that the cap cut short still gives a figure"
speed 25 "200 26214400 6.4"
assert_eq "$RC" 0 "32.8 Mbps, just above 1.3 times the minimum -> pass"
speed 25 "200 26214400 6.6"
assert_eq "$RC" 2 "31.8 Mbps, just below it -> warn"
speed 25 "200 1500000 15.0"
assert_eq "$(says 'STREAMING_MIN_MBPS=1 ')" y "the named value is at least 1"
speed 1 "200 1500000 15.0"
assert_eq "$RC $(says 'STREAMING_MIN_MBPS=1 ')" "2 n" "at the lowest value it warns without suggesting that value"
for bad in "000 0 0.0" "" "403 1200 0.1"; do
    speed 25 "$bad"
    assert_eq "$RC $(says skipped)" "2 y" "unmeasurable ('$bad') -> a warning that the check was skipped"
done
unset -f curl
OUT=$( PATH=/nonexistent; check_line_speed 2>&1 ); RC=$?
assert_eq "$RC $(says curl)" "2 y" "no curl -> a warning that names curl"
rm -f "$CURL_ARGS"

echo "doctor_pre: a slow line never fails the preflight"
OUT=$( for c in check_os check_ifaces check_two_nics check_forwarding check_no_conflict check_ssh_source \
             check_client_traffic check_upstream; do eval "$c() { return 0; }"; done
       check_line_speed() { echo ran; return 2; }
       doctor_pre ); RC=$?
assert_eq "$RC $OUT" "0 ran" "doctor_pre runs the check and passes"

summary
