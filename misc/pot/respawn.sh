#!/bin/sh
# respawn.sh <times> <command> [args...]: run a dataplane, and start it again when it exits, up
# to <times> more times (ADR-0009 phase 1). A C engine exits when its controller closes the
# connection (p4emu_msg.h doSockLoop: "command thread exited"); in the self-tests nothing starts
# it again, so a test of the controller's reconnection (clear p4lang) needs this, as TC-HET has
# P4VETH_RESTART in misc/pot/p4veth.sh. With RESPAWN_LOG set, the dataplane's output (every
# command it receives, "rx: ...") is appended to that file.
# A signal ends the dataplane and this shell, so the tester's stop leaves nothing behind.
n=$1
shift
pid=
trap '[ -n "$pid" ] && kill $pid 2>/dev/null; exit 0' TERM INT HUP
i=0
while :; do
  if [ -n "$RESPAWN_LOG" ]; then
    echo "respawn: start $i $(date +%s.%N)" >> "$RESPAWN_LOG"
    stdbuf -oL -eL "$@" <&0 >> "$RESPAWN_LOG" 2>&1 &
  else
    "$@" <&0 &
  fi
  pid=$!
  wait $pid
  pid=
  i=$((i + 1))
  [ "$i" -le "$n" ] || break
  sleep 1
done
