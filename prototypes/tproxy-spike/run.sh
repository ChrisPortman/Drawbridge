#!/bin/sh
# PROTOTYPE, throwaway: does a TPROXY proxy keep the client IP? Needs Docker; no host changes.
cd "$(dirname "$0")"
for rpf in 0 1 2; do
  docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
    -e RPF=$rpf -v "$PWD:/spike:ro" debian:trixie sh /spike/inner.sh
done
