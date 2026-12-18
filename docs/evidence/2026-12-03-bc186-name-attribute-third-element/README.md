# A name attribute's third element under BouncyCastle 1.86: probe

| File | Question |
|---|---|
| `ThirdElementProbeTest.java` | What does a receipt cost, and what is the verdict, when a bag certificate's subject or issuer, or a SignerInfo's issuer, holds an attribute of three elements whose third is a tree of nested SETs? |
| `probe-output.txt` | The probe's output with `PreTrustScreen.stringsOnly`'s element count and without it, on BouncyCastle 1.87 and 1.86. |

Reproduce (the probe is copied into the suite's package and removed
afterwards):

```sh
E="$REPO/docs/evidence/2026-12-03-bc186-name-attribute-third-element"
P="$REPO/java/src/test/java/io/github/emindeniz99/applepurchasereceiptverifier/ThirdElementProbeTest.java"
cp "$E/ThirdElementProbeTest.java" "$P"
mvn -o -q -f "$REPO/java/pom.xml" test -Dtest=ThirdElementProbeTest \
  -Dspotless.check.skip=true | grep 'PROBE'
mvn -o -q -f "$REPO/java/pom.xml" test -Dtest=ThirdElementProbeTest \
  -Dspotless.check.skip=true -Dbouncycastle.version=1.86 | grep 'PROBE'
rm "$P"
```

The two "without the count" blocks of `probe-output.txt` need one
scratch edit, undone afterwards: the `for` loop over
`ASN1Set.getInstance(rdn.toASN1Primitive())` removed from
`PreTrustScreen.stringsOnly`.

Keys are fresh on every run and each line is a single call, so the
timings move between runs.
