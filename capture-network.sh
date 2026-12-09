#!/bin/sh
# Run from a dedicated lab VM, as an ordinary user. Only tcpdump uses sudo.
set -eu
cd "$(dirname "$0")"
umask 077
if [ "$(id -u)" -eq 0 ]; then echo 'Run as an ordinary user.' >&2; exit 1; fi
if [ "$#" -ne 1 ] || [ "$1" = lo ] || [ ! -d "/sys/class/net/$1" ]; then
  echo 'Usage: ./capture-network.sh INTERFACE (see ip -br link)' >&2; exit 1
fi
sudo -v
# Incoming IPv4 initial SYN only, on the selected interface; no raw PCAP or payload files.
sudo tcpdump -i "$1" -Q in -p -nn -tt -l -q -s 96 'ip and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' | python3 network_evidence.py ingest "$1"
