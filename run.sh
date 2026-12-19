#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[ -d out ] || ./build.sh
java -cp out soc.Main "$@"
