# Java's path builder with no maximum length: probes

| File | Question |
|---|---|
| `PathBuilderCostProbeTest.java` | `probe`: does the library verify a signer seven to ten certificates below the root, and what does BouncyCastle's builder answer and cost over the same certificates with `maxPathLength` 5 and -1? The same for a mesh of same-named CAs under the root that has no valid path. `unvouchedMesh`: what does a cross-signed mesh no root vouches for cost, with the certificate cap and without it? |
| `probe-output.txt` | The output of the probes on BouncyCastle 1.87 and 1.86. |

Reproduce (the probe is copied into the suite's package and removed
afterwards):

```sh
E="$REPO/docs/evidence/2026-12-01-java-unbounded-path-builder"
P="$REPO/java/src/test/java/io/github/emindeniz99/applepurchasereceiptverifier/PathBuilderCostProbeTest.java"
cp "$E/PathBuilderCostProbeTest.java" "$P"
mvn -o -q -f "$REPO/java/pom.xml" test -Dtest=PathBuilderCostProbeTest \
  -Dspotless.check.skip=true | grep '^PROBE'
mvn -o -q -f "$REPO/java/pom.xml" test -Dtest=PathBuilderCostProbeTest \
  -Dspotless.check.skip=true -Dbouncycastle.version=1.86 | grep '^PROBE'
rm "$P"
```

The last block of `probe-output.txt` needs one more scratch edit, undone
afterwards: `MAX_EMBEDDED_CERTIFICATES = 100` in
`ReceiptCertificates.java`, then
`-Dtest='PathBuilderCostProbeTest#unvouchedMesh'`.

Keys are fresh on every run and the timings are single calls in a cold
JVM (best of 20 for `unvouchedMesh`), so they move between runs. The
verdict of a mesh row is `UNTRUSTED_CHAIN` or `INVALID_CERTIFICATE` by
the builder's `HashSet` order; it is never ok.
