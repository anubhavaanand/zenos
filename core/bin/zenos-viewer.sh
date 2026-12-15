#!/bin/sh
# ZENOS Viewer: one window for every kind of file. A file from outside is shown only as a copy rebuilt in the
# sandbox (system/lib/zdisarm.py, docs/DISARM.md), or not at all.
unset WAYLAND_DISPLAY; export GDK_BACKEND=x11
R="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"   # program files
exec python3 "$R/bin/zenos_app.py" "$R/apps/viewer/index.html" "ZENOS Viewer" "$R/icons/zenos-documents.svg" 1120x780 "$@"
