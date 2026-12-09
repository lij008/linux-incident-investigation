#!/bin/sh
cd "$(dirname "$0")" || exit 1
umask 077
exec python3 app.py "$@"
