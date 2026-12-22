#!/usr/bin/env bash
# suite-in-order.sh <java> <order-file> [jvm options...]
# Runs every test class named in <order-file> (one simple class name per
# line, the order a CI log's "Running ..." lines show) in one JVM, in that
# order, so the JIT sees the history it saw in that CI leg. Run it from
# $REPO/java: a few tests read files relative to it. Three tests start a
# child JVM from java.class.path and fail under the console launcher; they
# are not timing tests.
set -euo pipefail
JAVA=$1; ORDER=$2; shift 2
P=io.github.emindeniz99.applepurchasereceiptverifier
TC=${TC:-$REPO/java/target/test-classes}
DEPS=$(tr ':' '\n' < "$SCRATCH/deps.txt" | grep -v -E 'junit|opentest4j|apiguardian' | paste -sd:)
SEL=()
while read -r c; do [ -n "$c" ] && SEL+=("--select-class=$P.$c"); done < "$ORDER"
exec env -u _JAVA_OPTIONS -u JAVA_TOOL_OPTIONS "$JAVA" "$@" -Daprv.fixtures.dir="$REPO/fixtures" \
  -jar "$CONSOLE" execute --disable-banner --details=none --disable-ansi-colors \
  -cp "$TC:$REPO/java/target/classes:$DEPS" "${SEL[@]}"
