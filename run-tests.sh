#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
./build.sh
mkdir -p out-test
find src/test/java -name '*.java' > /tmp/soc-test-sources.txt
javac -cp out -d out-test @/tmp/soc-test-sources.txt
java -cp out:out-test soc.TestMain
