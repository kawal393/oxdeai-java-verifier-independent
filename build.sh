#!/bin/sh
# Build the OxDeAI #426 independent Java verifier (JDK built-ins only).
# Usage: ./build.sh
set -e
cd "$(dirname "$0")"
JDK="${JDK_HOME:-}"
mkdir -p classes
"${JDK:+$JDK/bin/}javac" -encoding UTF-8 -d classes src/*.java
echo "built: classes/"
