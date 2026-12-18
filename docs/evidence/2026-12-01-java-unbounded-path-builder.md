# Java's path builder with no maximum path length

**Question.** `ReceiptCore.validateChain` ran BouncyCastle's PKIX builder
under the JDK's default `maxPathLength` of 5. BouncyCastle 1.86 and 1.87
count that limit differently, so holding Java's old bound across both
took code keyed on the release. Can the limit be removed (-1), and what
does that change in verdicts and in cost? The owner asked for the
simplest correct answer (2026-12-01); this feeds DECISIONS.md R20.

**Versions.** BouncyCastle 1.87 (the pin) and 1.86 (the floor), OpenJDK
21.0.13.1, four cores, 2026-12-01, on `claude/bc-187-investigation` at
53f4bd4 plus the change. Certificates are RSA-2048 with SHA-256, minted
by the probe with `TestPki.cert`. Every number below is from
`2026-12-01-java-unbounded-path-builder/probe-output.txt`.

## What the limit was

Nobody chose it. Q120 a (2026-10-12) removed the library's own
`setMaxPathLength(5)` call and left the JDK's default, which is also 5.
The recorded policy since then is that neither implementation bounds a
path's length (R20, Q126 b): a path a pinned root vouches for link by
link is accepted whatever its length.

The two releases apply the number differently:

| | 1.86 | 1.87 |
|---|---|---|
| What counts | every certificate | CAs that are not self-issued (RFC 5280) |
| Longest path under 5, distinct names | seven below the anchor | six |
| A self-issued CA on the path | counts | does not count |

So the default refused `receipt/accept-a-path-of-seven` on 1.87, and a
limit of 6 on 1.87 alone restored seven but left the releases apart on
paths with self-issued CAs.

## Verdicts with no maximum

`chain-N` is a signer N certificates below the root, every CA with its
own name and key, the root left out of the bag.

| Shape | Library, 1.87 | Library, 1.86 | Builder under 5, 1.87 | Builder under 5, 1.86 |
|---|---|---|---|---|
| chain-7 | ok, 124 ms | ok, 73 ms | no path | path of 7 |
| chain-8 | ok, 36 ms | ok, 55 ms | no path | no path |
| chain-9 | ok, 61 ms | ok, 43 ms | no path | no path |
| chain-10 | ok, 53 ms | ok, 48 ms | no path | no path |

Ten is the most the cap of ten embedded certificates admits. The builder
alone returns each of these paths in 1 to 9 ms; the rest of a library
call is signature checks and a cold JVM.

The full suite agrees. With -1 in place of the limit, the only tests
that failed were the ones asserting the old refusals: two on 1.87 and
the same two plus `aSelfIssuedCaCountsAgainstTheBoundOnlyUnder186` on
1.86, out of 807. The acceptance set can only grow: the builder's search
with a limit is a subset of its search without one, and it backtracks
until a path validates.

What does not change: PKIX still enforces each CA's own
`pathLenConstraint`, the marker OIDs are still required on the signer
and on its issuer, and the top-down walk still decides which
certificates reach the builder. The WWDR G5 intermediate in
`fixtures/public-receipts/receipt-sandbox-g5.b64` carries
`pathLenConstraint` 0; the older WWDR intermediate in
`receipt-sandbox-legacy.b64` carries none. Either way a longer path
under Apple's roots needs CA certificates only Apple can issue.

## Cost

BouncyCastle's builder matches issuers by subject name alone and tries
every candidate, backtracking when a path fails
(`PKIXCertPathBuilderSpi.build`, `CertPathValidatorUtilities.findIssuerCerts`).
A maximum path length is the one thing that prunes that search, so the
question is what can reach it.

**Nothing a pinned root does not vouch for.** `authenticatedTopDown`
hands the builder only certificates a pinned root signed, or a CA it
already accepted signed. The cross-signed mesh of
`rejectsCrossSignedCertificateMeshWithoutWalkingIt` (pairs of same-named
CAs in 14, 18 and 22 layers, under a key that is not embedded) is
refused on the count in 0.4 to 0.6 ms. With the cap raised to 100 in a
scratch edit it is refused in 1.2 to 1.7 ms as "signer certificate is
not issued under a pinned Apple root", before any path is built. The
test's comment said the builder's depth bound was Java's real protection
against that shape. With the walk in front of the builder it is not.

**A CA under a pinned root can make the search long, with or without
the limit.** `mesh-N` is N CAs with one subject name: the first issued
by the root, the others by the first, the last one expired and the only
one whose key signs the signer. The walk accepts all of them (it checks
names and signatures, not dates), no path validates, and the builder
tries every ordering.

| Shape | Builder under 5, 1.86 | Builder under -1, 1.86 | Builder under 5, 1.87 | Builder under -1, 1.87 | Library call, 1.86 / 1.87 |
|---|---|---|---|---|---|
| mesh-7 | 184 ms | 253 ms | 244 ms | 238 ms | 577 / 641 ms |
| mesh-8 | 310 ms | 1,235 ms | 1,630 ms | 1,599 ms | 2,978 / 3,308 ms |
| mesh-9 | 1,016 ms | 3,147 ms | 3,324 ms | 3,341 ms | 6,448 / 7,019 ms |

On 1.87 the limit changes nothing here: every CA in the mesh but the
first is self-issued, and 1.87 does not count those. On 1.86 the default
cut the nine-CA mesh from 3.1 s to 1.0 s. By the arithmetic of the
search, not instrumented, nine same-named CAs give 109,601 orderings
that end at the CA under the root, and 8,801 when a path may hold seven
certificates.

Building that mesh takes the private key of a CA a pinned root vouches
for. Whoever holds one can sign a receipt that verifies, so a slow
refusal is not what that key is worth. No chain in `fixtures/` has the
shape, and this project knows of no CA under Apple's roots that a third
party holds.

## Verdict

Set no maximum. The JDK's default was never the library's policy, it is
two different bounds on the two supported releases, and removing it
makes Java answer as its own rule says and as the core does: a path a
pinned root vouches for is accepted up to the certificate cap.
`receipt/accept-a-path-of-eight` expects ok from both implementations.

## Where this stops holding

- Timings are single cold calls on one machine with RSA-2048
  certificates; treat them as orders of magnitude.
- The mesh figures say what a holder of a CA key under a pinned root can
  cost a verifier. A caller who pins a root that issues CAs to third
  parties is outside what this library is for, and would see those
  figures from any of them.
- A BouncyCastle release that stopped reading -1 as "no maximum" would
  refuse the two path cases; the suite runs them on the pin and on the
  floor.
