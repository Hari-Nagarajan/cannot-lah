#!/bin/sh
set -eu
transfer_dir=$1
cd "$transfer_dir"
sha256sum -c manifest >/dev/null
worker_user=$(cat mode)
hold=$(cat hold)
live_lang=0
if [ -f live_lang ]; then live_lang=$(cat live_lang); fi
live_dns=0
if [ -f live_dns ]; then live_dns=$(cat live_dns); fi
trace_online=0
if [ -f trace_online ]; then trace_online=$(cat trace_online); fi
live_route=0
if [ -f live_route ]; then live_route=$(cat live_route); fi
fail_probe=0
if [ -f fail_probe ]; then fail_probe=$(cat fail_probe); fi
stall_probe=0
if [ -f stall_probe ]; then stall_probe=$(cat stall_probe); fi
fail_install=0
if [ -f fail_install ]; then fail_install=$(cat fail_install); fi
[ "$worker_user" = root ] || [ "$worker_user" = nobody ] || [ "$worker_user" = confined ] || [ "$worker_user" = confined-fail ] || [ "$worker_user" = confined-stall ] || [ "$worker_user" = confined-install-fail ]
case "$worker_user" in confined|confined-fail|confined-stall|confined-install-fail) confined=1; worker_user=nobody;; esac
[ "$hold" = 0 ] || [ "$hold" = 1 ]
[ "$live_lang" = 0 ] || [ "$live_lang" = 1 ]
[ "$live_dns" = 0 ] || [ "$live_dns" = 1 ]
[ "$trace_online" = 0 ] || [ "$trace_online" = 1 ]
[ "$live_route" = 0 ] || [ "$live_route" = 1 ]
[ "$live_lang" = 0 ] || [ "$live_dns" = 0 ]
[ "$live_route" = 0 ] || { [ "$live_lang" = 0 ] && [ "$live_dns" = 0 ] && [ "$trace_online" = 0 ]; }
[ "$fail_probe" = 0 ] || [ "$fail_probe" = 1 ]
[ "$stall_probe" = 0 ] || [ "$stall_probe" = 1 ]
[ "$fail_install" = 0 ] || [ "$fail_install" = 1 ]
export transfer_dir worker_user confined hold live_lang live_dns trace_online live_route fail_probe stall_probe fail_install
if [ "${confined:-0}" = 1 ] && [ "$hold" = 0 ]; then
  timeout -s TERM 180 sh remote.sh
else
  sh remote.sh
fi
