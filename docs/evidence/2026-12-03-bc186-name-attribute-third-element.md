# BouncyCastle 1.86: a name attribute's third element gets past the pre-trust screen

Measured 2026-12-03 on OpenJDK 21, bcprov 1.86 and 1.87, `main` at
718ca84, in one shared 4-core container.

## Question

`PreTrustScreen.stringsOnly` counts the elements of each name attribute
and refuses one that is not a type and one value. It was added on
2026-12-01 so that BouncyCastle 1.86 and 1.87 give one verdict for a
stranger SignerInfo whose issuer holds an attribute of three elements.
Is that all it does? If so it could go, and the shared case could allow
both answers, as the cases for a repeated field do. Pull request 628
proposed that, a review of it said the count also bounds a cost, and
this is the measurement. The pull request was closed.

## Method

`ThirdElementProbeTest.java`, in the folder of this name, builds a
genuine receipt of the test PKI and adds one of:

- a bag entry shaped as a certificate whose subject is one CN whose
  value is a SEQUENCE of SETs nested 30 deep, about 2.3 MB. The screen
  has always passed this one over; it is the baseline;
- the same entry with the subject `SEQUENCE { CN, UTF8String "x",
  nested SETs }`: a string value, and the nested SETs as a third
  element;
- the same name as the entry's issuer;
- a SignerInfo whose issuer is that name, beside ten bag certificates
  issued by `CN=x` with its serial, alone and then ahead of the genuine
  SignerInfo.

Each receipt is verified three times in one JVM. The probe ran with the
count in place and with its five lines removed in a scratch edit, under
both releases.

## Results

From `probe-output.txt`, the range of the three calls in seconds.

| Input | 1.87, count | 1.86, count | 1.87, no count | 1.86, no count |
|---|---|---|---|---|
| Bag certificate, subject of two elements (baseline) | ok, 0.37 to 0.64 | ok, 0.41 to 0.63 | ok, 0.36 to 0.59 | ok, 0.41 to 0.68 |
| Bag certificate, subject of three elements | `MALFORMED`, 0.36 | `MALFORMED`, 0.35 to 0.42 | `MALFORMED`, 0.33 to 0.38 | `MALFORMED`, **2.46 to 2.64** |
| Bag certificate, issuer of three elements | `MALFORMED`, 0.33 to 0.37 | `MALFORMED`, 0.37 to 0.40 | `MALFORMED`, 0.32 to 0.36 | `MALFORMED`, **2.27 to 2.72** |
| SignerInfo issuer of three elements, alone | `MALFORMED`, 0.32 to 0.37 | `MALFORMED`, 0.38 to 0.47 | `MALFORMED`, 0.33 to 0.38 | `UNTRUSTED_CHAIN`, 0.32 to 0.36 |
| The same, ahead of the genuine SignerInfo | `MALFORMED`, 0.31 to 0.32 | `MALFORMED`, 0.33 to 0.39 | `MALFORMED`, 0.32 to 0.35 | ok, 0.32 to 0.34 |

About 0.35 s is what reading a receipt of this size costs.

## What happens

BouncyCastle 1.86 reads a name attribute's first two elements and keeps
the whole SET in the name. `stringsOnly` asks each attribute for its
value and gets the string, so `convertible` lets the entry through, and
the conversion to a JCA certificate DER-encodes its names. DER sorts
every SET, the ones in the third element included, before the entry is
refused. BouncyCastle 1.87 refuses the attribute as it reads the name.

The SignerInfo rows cost nothing extra: comparing and hashing a name
read two elements as well. They show the other effect. Without the
count, 1.86 takes the three-element issuer for `CN=x`, so the SignerInfo
names the stranger's certificate (`UNTRUSTED_CHAIN`, "signer
certificate is not issued under a pinned Apple root") where one that
names nobody is `MALFORMED`. Nothing unsigned is accepted: the
certificate still has to chain to a pinned root.

## Verdict

The count stays while 1.86 is the floor. Under 1.86 it is a cost bound:
2.3 to 2.7 s against 0.4 s for one receipt near the cap, over the 2 s
the cost tests allow, before anything is trusted.
`UnauthenticatedKeyCostTest.aBagCertificateWhoseNameHidesNestedSetsBehindAStringIsRefusedBeforeItIsConverted`
pins it and fails under 1.86 without the count, so the
`java-bouncycastle-floor` job guards it.

Releases through 0.13.0 pin 1.86 and none carries the count, so they
pay the 2.3 to 2.7 s for such a receipt. The count and the move of the
pin to 1.87 are on `main` and unreleased.

## Where this stops

- One container, fresh keys every run, single calls: the figures move
  between runs. The gap is sevenfold and does not.
- Only names were probed. 1.86 also ignores an element after the last
  in other structures (java/README.md, "What to re-check on a
  BouncyCastle upgrade"); whether another one hides a value from the
  screen in the same way was not audited.
- With 1.87 as the floor the count would be dead code: 1.87 refuses the
  attribute itself.
