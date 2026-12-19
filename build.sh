#!/usr/bin/env bash
# Build with plain javac — no Maven/Gradle, no dependencies. Requires JDK 17+.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf out
mkdir -p out
find src/main/java -name '*.java' > /tmp/soc-sources.txt
javac -d out @/tmp/soc-sources.txt
echo "Built -> out/  (run: ./run.sh samples/sample-auth.log)"
