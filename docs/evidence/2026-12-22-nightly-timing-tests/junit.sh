#!/usr/bin/env bash
# junit.sh <java> <kind:name> [jvm options...]
# Runs one JUnit selector (method:Class#name or class:Class, the class
# fully qualified) in a fresh JVM against $TC (default: $REPO's compiled
# test classes), with the console launcher. $SCRATCH/deps.txt is the test
# classpath from `mvn dependency:build-classpath`; $CONSOLE is
# junit-platform-console-standalone 1.14.5.
set -euo pipefail
JAVA=$1; SEL=$2; shift 2
TC=${TC:-$REPO/java/target/test-classes}
DEPS=$(tr ':' '\n' < "$SCRATCH/deps.txt" | grep -v -E 'junit|opentest4j|apiguardian' | paste -sd:)
exec env -u _JAVA_OPTIONS -u JAVA_TOOL_OPTIONS "$JAVA" "$@" -Daprv.fixtures.dir="$REPO/fixtures" \
  -jar "$CONSOLE" execute --disable-banner --details=none --disable-ansi-colors \
  -cp "$TC:$REPO/java/target/classes:$DEPS" "--select-${SEL%%:*}=${SEL#*:}"
