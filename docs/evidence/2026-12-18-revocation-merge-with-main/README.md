# Merging main into the revocation branch: probes

| File | Question |
|---|---|
| `merge-cases.mjs` | What is `fixtures/cases.json` with every case and fixture of both sides, each in its own side's text? It wrote the file the merge commit holds. |
| `coremem.mjs` | How far does a fresh core module's linear memory grow for an input of the cap plus one and for one of 4 MiB? |
| `TimeProbe.java` | Which UTCTime and GeneralizedTime values does BouncyCastle refuse as it reads them, in 1.86 and in 1.87? |
| `feb-30-lists.java.txt` | The four lists the next two probes read: lines added to a scratch copy of `RevocationFixtures`. |
| `ListProbe.java` | Does the Java implementation build a `Verifier` around each list, and what does the test JWS answer? |
| `corelists.mjs` | The same question for the core module. |
| `AppleListsProbe.java`, `coreapple.mjs` | Do both implementations build around Apple's four lists as downloaded, with the default roots, and state the same `revocationValidUntil`? |
| `probe-output.txt` | The output of all of them. |
| `list-shapes/` | Which of 30 signed lists, each with one time, reason code or length out of the ordinary, do the core and Java answer alike? Its own README lists the files and the commands. |

Reproduce, from `$REPO` at the merge commit. `$SCRATCH` holds every
output.

The merge of the cases, from the three versions of the file:

```sh
git show eefc3469:fixtures/cases.json > "$SCRATCH/cases.base.json"
git show 8c1de982:fixtures/cases.json > "$SCRATCH/cases.ours.json"
git show 9d8a779f:fixtures/cases.json > "$SCRATCH/cases.theirs.json"
E="$REPO/docs/evidence/2026-12-18-revocation-merge-with-main"
node "$E/merge-cases.mjs" "$SCRATCH" "$SCRATCH/cases.merged.json"
cmp "$SCRATCH/cases.merged.json" <(git show 5e3b8227:fixtures/cases.json)
```

Memory growth, for a module built from each tree. Each tree builds with
its own pins: check it out, install its toolchain
(`tools/wasm-toolchain.sh "$SCRATCH/toolchain"`, then the `export` lines
it prints), set `RUSTUP_TOOLCHAIN` to the channel in its
`rust/rust-toolchain.toml`, and run
`rust/bindings/abi/build.sh "$SCRATCH/aprv"`. Then:

```sh
node "$E/coremem.mjs" "$SCRATCH/aprv/aprv.wasm"
```

The times BouncyCastle reads (`$BC` is a bcprov jar, 1.86 and then 1.87):

```sh
javac -cp "$BC" -d "$SCRATCH/time" "$E/TimeProbe.java"
java -cp "$BC:$SCRATCH/time" TimeProbe
```

The lists. Copy `RevocationFixtures.java` to
`$SCRATCH/gen/io/github/emindeniz99/applepurchasereceiptverifier/`, add
the lines of `feb-30-lists.java.txt` where its comment says, and run the
copy ahead of the suite's class, on BouncyCastle 1.86:

```sh
mvn -B -q -f "$REPO/java/pom.xml" test-compile
mvn -B -q -f "$REPO/java/pom.xml" dependency:build-classpath \
  -Dbouncycastle.version=1.86 -Dmdep.outputFile="$SCRATCH/cp-186.txt"
mvn -B -q -f "$REPO/java/pom.xml" dependency:build-classpath \
  -Dmdep.outputFile="$SCRATCH/cp-187.txt"
CP186="$REPO/java/target/test-classes:$REPO/java/target/classes:$(cat "$SCRATCH/cp-186.txt")"
javac -nowarn -cp "$CP186" -d "$SCRATCH/gen-out" \
  "$SCRATCH/gen/io/github/emindeniz99/applepurchasereceiptverifier/RevocationFixtures.java"
java -cp "$SCRATCH/gen-out:$CP186" \
  io.github.emindeniz99.applepurchasereceiptverifier.RevocationFixtures "$SCRATCH/lists"
```

Then both implementations, Java once per BouncyCastle release:

```sh
LISTS="probe-control-revokes.der probe-this-update-feb-30.der probe-next-update-feb-30.der probe-revocation-date-feb-30.der"
for v in 186 187; do
  CP="$REPO/java/target/classes:$(cat "$SCRATCH/cp-$v.txt")"
  javac -nowarn -cp "$CP" -d "$SCRATCH/lp-$v" "$E/ListProbe.java"
  java -cp "$SCRATCH/lp-$v:$CP" ListProbe "$SCRATCH/lists" $LISTS
done
node "$E/corelists.mjs" "$SCRATCH/aprv/aprv.wasm" "$SCRATCH/lists" $LISTS
```

Apple's lists, downloaded into `$SCRATCH/apple` (`root.crl`,
`applerootcag3.crl`, `wwdrg5.crl`, `wwdrg6.crl` from
`http://crl.apple.com/`):

```sh
A="$SCRATCH/apple"
for v in 186 187; do
  CP="$REPO/java/target/classes:$(cat "$SCRATCH/cp-$v.txt")"
  javac -nowarn -cp "$CP" -d "$SCRATCH/lp-$v" "$E/AppleListsProbe.java"
  java -cp "$SCRATCH/lp-$v:$CP" AppleListsProbe \
    "$A/root.crl" "$A/applerootcag3.crl" "$A/wwdrg5.crl" "$A/wwdrg6.crl"
done
node "$E/coreapple.mjs" "$SCRATCH/aprv/aprv.wasm" \
  "$A/root.crl" "$A/applerootcag3.crl" "$A/wwdrg5.crl" "$A/wwdrg6.crl"
```

`RevocationFixtures` seeds its key generator with a constant, so the copy
writes the 76 committed files again, byte for byte, beside the four new
lists (`cmp` each against `fixtures/generated-0.7/revocation/`). The four
are not kept: no case reads them.
