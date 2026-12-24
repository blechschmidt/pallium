#!/bin/sh
# Runs a test shard in the guest. The harness copies this script into the guest together with the binaries, see shard.go.
#
# The tests run as a service of systemd, so they continue if the harness loses its connection, which is expected when
# they reconfigure the network. The harness follows the output file, and continues where it stopped when it is connected
# again.
set -eu

results=/var/log/pallium-test
unit=pallium-shard.service

# start <user> <time limit in seconds> <command file>: start the tests and return.
start() {
  user=$1 limit=$2 command=$3
  uid=$(id -u "$user")
  # A previous run in the same virtual machine may not have ended completely.
  systemctl stop "$unit" 2> /dev/null || true
  rm -rf "$results"
  install -d "$results"
  install -d -o "$user" "$results/artifacts"
  : > "$results/output.log"
  set -- --setenv=LANG=C.UTF-8 --setenv=PALLIUM_TEST_ARTIFACTS="$results/artifacts"
  # The services of the unprivileged user provide its runtime directory and D-Bus, as after a login. Tests that run as
  # root need them for the programs that they start as this user.
  systemctl start "user@$(id -u tester).service"
  if [ "$uid" -ne 0 ]; then
    set -- "$@" --setenv=XDG_RUNTIME_DIR="/run/user/$uid" \
      --setenv=DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
  fi
  systemd-run --quiet --collect --unit="$unit" --uid="$user" "$@" \
    --property=WorkingDirectory="$(dirname "$command")/src/test/integration" \
    --property=StandardOutput=append:"$results/output.log" --property=StandardError=inherit \
    --property=RuntimeMaxSec="$limit" --property=TimeoutStopSec=20 --property=OOMPolicy=continue \
    --property=ExecStopPost="+/bin/sh $(realpath "$0") record" \
    /bin/sh "$command"
}

# record: write how the tests ended. systemd calls this in every case, and sets the variables.
record() {
  echo "$SERVICE_RESULT $EXIT_CODE $EXIT_STATUS" > "$results/result.tmp"
  mv "$results/result.tmp" "$results/result"
}

# follow <offset>: print the output from the given byte on, until the tests have ended. Then print the result to
# standard error.
follow() {
  first=$(($1 + 1))
  pid=$(systemctl show --property=MainPID --value "$unit")
  if [ "${pid:-0}" -gt 0 ]; then
    tail --bytes="+$first" --follow --pid="$pid" --sleep-interval=0.5 "$results/output.log"
  else
    tail --bytes="+$first" "$results/output.log"
  fi
  # The result appears shortly after the process has ended.
  for _ in $(seq 60); do
    if [ -e "$results/result" ]; then
      cat "$results/result" >&2
      return
    fi
    sleep 0.5
  done
  echo "missing" >&2
}

# collect: write a tar archive with everything that can explain the result.
collect() {
  journalctl --no-pager --output=short-iso-precise > "$results/journal.log" 2> /dev/null || true
  tar --create --directory="$results" .
}

command=$1
shift
"$command" "$@"
