#!/bin/sh
cd "$(dirname "$0")" || exit 1
if [ ! -x ./ot ]; then make || exit 1; fi
exec ./ot lan
