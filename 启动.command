#!/bin/sh
cd "$(dirname "$0")" || exit 1
if [ ! -x ./ot ]; then
    make || exit 1
fi
(sleep 1; open http://127.0.0.1:8711/) &
exec ./ot
