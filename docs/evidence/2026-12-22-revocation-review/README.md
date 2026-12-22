# The review's probes

| File | Question |
|---|---|
| `revocation_probe.rs` | What does the core answer for each crafted list and bag (`probe`), for 6,000 re-signed mutations (`fuzz_differential`) and for unsigned ones (`fuzz_unsigned`)? It writes its inputs for Java to read. `time_dir` times a build around each list in a folder. |
| `ListsProbe.java` | What does Java answer for the same lists and bags, and how long does each take? |
| `ListsFuzz.java` | What does Java answer for the 6,000 mutations? |
| `lists-probe-after.txt` | `ListsProbe` after the quadratic count was fixed. |

Reproduce, from `$REPO`, with `$SCRATCH` any folder outside it and
`$CP` the Java test classpath
(`mvn -f java/pom.xml dependency:build-classpath`):

```sh
E="$REPO/docs/evidence/2026-12-22-revocation-review"
cp "$E/revocation_probe.rs" "$REPO/rust/tests/zz_probe.rs"
mkdir -p "$SCRATCH/probe"
(cd "$REPO/rust" && PROBE_DIR="$SCRATCH/probe" cargo test --test zz_probe -- --nocapture)
rm "$REPO/rust/tests/zz_probe.rs"

mvn -f "$REPO/java/pom.xml" -q test-compile
javac -cp "$REPO/java/target/classes:$CP" -d "$SCRATCH" "$E"/*.java
java -cp "$SCRATCH:$REPO/java/target/classes:$CP" ListsProbe "$SCRATCH/probe"
java -cp "$SCRATCH:$REPO/java/target/classes:$CP" ListsFuzz "$SCRATCH/probe" fz-java.txt
```
