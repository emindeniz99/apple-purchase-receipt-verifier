# Nightly timing tests: sources

The note is [`../2026-12-22-nightly-timing-tests.md`](../2026-12-22-nightly-timing-tests.md).

| File | Question it answered |
|---|---|
| `fetch-logs.sh` | Saves every `java-vendors` leg log of the given nightly runs, through the REST API. |
| `ci-timings.py` | One row per leg: the result, the timing lines `WorstCaseDepthCostTest` and `WorstCaseDosCostTest` print, surefire's class times, the 100,000-deep chain's construction time, the depth test's growth figures and a hash of the test class order. Its docstring defines each column. |
| `results/ci-legs.tsv` | `ci-timings.py` over the 150 legs of the six nightlies from 2026-12-16 to 2026-12-21. |
| `results/ci-digest-tables.txt` | `DigestDenylistCostTest`'s two failure tables from the Red Hat 8 leg on 2026-12-10 and 2026-12-18, copied from the job logs. |
| `DigestRoundsProbe.java` | The digest test's first measurement, round by round: SHA-256's and RIPEMD-160's time, RIPEMD-160's best ratio, the worst allowed and lowest refused ratio so far, the JIT's compile time, and what the old 20-round rule decides. |
| `jit-inlining.py` | Reads a `-XX:+LogCompilation` file: how many of `RIPEMD160Digest.processBlock`'s calls each compilation inlined, and why the rest were not. |
| `DepthPollutionProbe.java` | Whether reading through `FilterInputStream` over several stream types, between two runs of the depth test, raises the cost per nesting level. It did not, repeatably. |
| `junit.sh` | One JUnit selector in a fresh JVM, against a chosen directory of compiled test classes. |
| `loop.sh` | `junit.sh` N times, with the JVM optionally pinned to one CPU that busy loops also use. One summary line per run. |
| `suite-in-order.sh` | The whole suite in one JVM, in the class order a CI log shows. |
| `results/loops.txt` | Every `loop.sh` run behind the before and after table in the note. |
| `results/probes.txt` | The probe and JIT runs the note quotes, each headed by its JVM and flags. |

## Reproduce

`$REPO` is a checkout that has this folder, `$SCRATCH` any directory
outside it, `$CONSOLE` the path of
`junit-platform-console-standalone-1.14.5.jar`, `$RH8` the `java` of Red
Hat's portable OpenJDK 8u462
(`java-1.8.0-openjdk-portable-1.8.0.462.b08-1.portable.jdk.el.x86_64.tar.xz`,
the archive setup-java downloads for the `redhat` 8 leg), `$J21` a JDK 21
`java`. Every output goes to `$SCRATCH`. `gh` must be authenticated.

```sh
E="$REPO/docs/evidence/2026-12-22-nightly-timing-tests"
export REPO SCRATCH CONSOLE

# The CI side
sh "$E/fetch-logs.sh" "$SCRATCH/legs" 49821587348 50027742305 50270083492 \
  50470618340 50608157142 50784621534
python3 -I "$E/ci-timings.py" "$SCRATCH/legs" > "$SCRATCH/ci-legs.tsv"

# Build: the test classes after the change, and the two test classes as
# they were at aaff4251 compiled over a copy of them
mvn -B -q -o -f "$REPO/java/pom.xml" test-compile
mvn -B -q -o -f "$REPO/java/pom.xml" dependency:build-classpath \
  -Dmdep.includeScope=test -Dmdep.outputFile="$SCRATCH/deps.txt"
cp -r "$REPO/java/target/test-classes" "$SCRATCH/cls-new"
cp -r "$REPO/java/target/test-classes" "$SCRATCH/cls-old"
P=io/github/emindeniz99/applepurchasereceiptverifier
rm "$SCRATCH/cls-old/$P"/DigestDenylistCostTest*.class "$SCRATCH/cls-old/$P"/WorstCaseDepthCostTest*.class
mkdir -p "$SCRATCH/old"
for f in DigestDenylistCostTest WorstCaseDepthCostTest; do
  git -C "$REPO" show "aaff4251:java/src/test/java/$P/$f.java" > "$SCRATCH/old/$f.java"
done
LIB="$REPO/java/target/classes:$(cat "$SCRATCH/deps.txt")"
javac --release 8 -nowarn -d "$SCRATCH/cls-old" -cp "$SCRATCH/cls-old:$LIB" "$SCRATCH"/old/*.java
javac --release 8 -nowarn -d "$SCRATCH/probes" -cp "$SCRATCH/cls-new:$LIB" "$E"/*.java
PROBE="$SCRATCH/probes:$SCRATCH/cls-new:$LIB"

# Probes (results/probes.txt)
"$RH8" -cp "$PROBE" io.github.emindeniz99.applepurchasereceiptverifier.DigestRoundsProbe 20
taskset -c 0 "$RH8" -XX:CICompilerCount=2 -cp "$PROBE" io.github.emindeniz99.applepurchasereceiptverifier.DigestRoundsProbe 20
"$RH8" -XX:TieredStopAtLevel=1 -cp "$PROBE" io.github.emindeniz99.applepurchasereceiptverifier.DigestRoundsProbe 20
"$RH8" -XX:CompileCommand=dontinline,org/bouncycastle/crypto/digests/RIPEMD160Digest.* -cp "$PROBE" \
  io.github.emindeniz99.applepurchasereceiptverifier.DigestRoundsProbe 20
"$RH8" -XX:CompileCommand=exclude,org/bouncycastle/crypto/digests/RIPEMD160Digest.f1 -cp "$PROBE" \
  io.github.emindeniz99.applepurchasereceiptverifier.DigestRoundsProbe 20
"$RH8" -XX:+UnlockDiagnosticVMOptions -XX:+LogCompilation -XX:LogFile="$SCRATCH/jit.log" -cp "$PROBE" \
  io.github.emindeniz99.applepurchasereceiptverifier.DigestRoundsProbe 12 > /dev/null
python3 -I "$E/jit-inlining.py" "$SCRATCH/jit.log"
"$RH8" -cp "$PROBE" io.github.emindeniz99.applepurchasereceiptverifier.DepthPollutionProbe pollute 2

# The suite in the Red Hat 8 leg's class order of 2026-12-18
grep -o 'Running io.github.emindeniz99.applepurchasereceiptverifier.[A-Za-z0-9]*' "$SCRATCH/legs/1218-redhat-8.log" \
  | sed 's/.*\.//' > "$SCRATCH/order-1218.txt"
(cd "$REPO/java" && TC="$SCRATCH/cls-new" sh "$E/suite-in-order.sh" "$RH8" "$SCRATCH/order-1218.txt")

# Before and after (results/loops.txt)
D=io.github.emindeniz99.applepurchasereceiptverifier
DM="method:$D.WorstCaseDepthCostTest#theFloorGrowsLinearlyWithNestingDepth"
DC="class:$D.DigestDenylistCostTest"
for v in old new; do
  bash "$E/loop.sh" "depth-rh8-normal-$v" 10 "$SCRATCH/cls-$v" "$RH8" "$DM"
  bash "$E/loop.sh" "depth-j21-normal-$v" 10 "$SCRATCH/cls-$v" "$J21" "$DM"
  PIN=1 HOGS=2 bash "$E/loop.sh" "depth-rh8-starved-$v" 10 "$SCRATCH/cls-$v" "$RH8" "$DM" -XX:TieredStopAtLevel=1
  bash "$E/loop.sh" "digest-rh8-normal-$v" 10 "$SCRATCH/cls-$v" "$RH8" "$DC"
  bash "$E/loop.sh" "digest-j21-normal-$v" 10 "$SCRATCH/cls-$v" "$J21" "$DC"
  PIN=1 bash "$E/loop.sh" "digest-rh8-pinned-$v" 10 "$SCRATCH/cls-$v" "$RH8" "$DC" -XX:CICompilerCount=2
  bash "$E/loop.sh" "digest-j21-delayed-$v" 10 "$SCRATCH/cls-$v" "$J21" "$DC" -XX:CompileCommand=quiet \
    -XX:CompileCommand=CompileThresholdScaling,org.bouncycastle.crypto.digests.RIPEMD160Digest::processBlock,2000.0
done
```

The test classes and the probes compile with `--release 8` and run on JDK
8. `CompileThresholdScaling` as a per-method `CompileCommand` exists from
JDK 9 on, so the delayed-compilation loop runs on JDK 21 only. CI builds
none of this.
