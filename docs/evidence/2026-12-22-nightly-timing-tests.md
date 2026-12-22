# Nightly: the two Java timing tests that failed on the Red Hat 8 leg

Date: 2026-12-22. Issue #666. Feeds the changes to
`DigestDenylistCostTest` and `WorstCaseDepthCostTest` made with this note.
Sources, scripts and results:
[`2026-12-22-nightly-timing-tests/`](2026-12-22-nightly-timing-tests/).

## Question

The nightly's `java-vendors / java on redhat 8` leg failed on 2026-12-18
in `DigestDenylistCostTest` (RIPEMD-160 at 5.82 times SHA-256 against the
"allowed below 4.0" edge) and on 2026-12-19 in `WorstCaseDepthCostTest`
("depth 59 took 2011 ms" against 2,000 ms), and passed on 12-16, 12-17,
12-20 and 12-21. What made each one fail, and how can each test state its
claim so that it does not fail that way and still fails on the regression
it guards?

## Setup

- CI: `nightly.yml` calls `java-vendors.yml`. Each leg is a GitHub-hosted
  `ubuntu-latest` runner, no container; Maven runs on Temurin 25 and
  surefire forks the vendor's JVM. The Red Hat 8 leg runs OpenJDK
  1.8.0_462-b08, the July 2025 portable build setup-java downloads from
  developers.redhat.com. The logs name the runner image (ubuntu-26.04
  20261214.36.1 on most legs from 12-18, 20261129.15.1 on some before) and
  the Azure region. They do not show the CPU model or the number of CPUs.
- Logs: all 150 `java-vendors` legs of the nightlies 49821587348 (12-16),
  50027742305 (12-17), 50270083492 (12-18), 50470618340 (12-19),
  50608157142 (12-20) and 50784621534 (12-21), read through the REST API
  (`fetch-logs.sh`, `ci-timings.py`, `results/ci-legs.tsv`), and the Red
  Hat 8 leg of 48617671457 (12-10).
- Local: a 4-vCPU Intel Xeon @ 2.10GHz that another job's Maven build
  shared the whole time (load average 3 to 14). Red Hat 1.8.0_462 from the
  same archive the leg downloads, Temurin 1.8.0_514, OpenJDK 21.0.13
  (Ubuntu build). bcprov 1.87, JUnit 5.14.5 through the console launcher
  1.14.5. Absolute times here are noisy; every comparison below is old
  against new, or one digest against another, under the same conditions.

## Results

### Not the dependency round, and not a uniformly slow runner

The dependency round (#665, surefire 3.7.0 among others) merged at
07:57:06Z on 12-18, before the 12-18 nightly started at 09:50:38Z. All four
nightlies from 12-18 to 12-21 ran its merge commit `aaff4251`; two failed
and two passed. The digest failure also happened on 12-10, at `6fdbcf92`
with surefire 3.6.1, with the same row on the wrong side
(`results/ci-digest-tables.txt`). In the 21 nightly runs from 12-01 to
12-21 the Red Hat 8 leg failed `DigestDenylistCostTest` twice (12-10,
12-18), `WorstCaseDepthCostTest` once (12-19) and twice on HTTP 429 from
Maven Central before a test ran (12-09, 12-12). No other leg failed
either test.

The Red Hat 8 leg, from `results/ci-legs.tsv` (times in ms; "per level"
is (59 deep - 2 deep) / 57; "growth" is the cost per level from 32 to 59
deep over the cost per level from 2 to 32 deep; the last three columns
are seconds):

| Day | Result | Dos test, 59 deep | Depth test, 2/16/32/59 deep | Per level | Growth | 100,000-deep chain | Digest class | Depth class |
|---|---|---:|---|---:|---:|---:|---:|---:|
| 12-16 | pass | 372 | 102 / 183 / 281 / 436 | 5.9 | 0.96 | 9.1 | 5.2 | 11.4 |
| 12-17 | pass | 387 | 91 / 183 / 265 / 381 | 5.1 | 0.74 | 6.6 | 3.8 | 8.7 |
| 12-18 | digest fails | 430 | 132 / 536 / 884 / 1,520 | 24.4 | 0.94 | 11.8 | 9.4 | 18.3 |
| 12-19 | depth fails | 512 | 336 / 793 / 1,261 / 2,011 | 29.4 | 0.90 | 7.7 | 5.1 | 16.9 |
| 12-20 | pass | 377 | 114 / 252 / 320 / 537 | 7.4 | 1.17 | 6.6 | 3.9 | 9.3 |
| 12-21 | pass | 626 | 137 / 509 / 867 / 1,424 | 22.6 | 0.85 | 14.1 | 4.4 | 20.3 |

The depth class's time is mostly the 100,000-deep raw chain its second
test builds by copying arrays (6.6 to 14.1 s), which does not track the
failures: 12-19 built it in 7.7 s. The digest class took 9.4 s on 12-18
because both of its tests ran all twenty rounds.

### The depth test: the same parse cost up to 3.9 times more later in the JVM

`WorstCaseDosCostTest.theWorstShapedReceiptRefusesAtTheCostOfItsParse`
and the depth test's 59-deep step build the same shape: the cap in nested
SETs 59 deep beside a genuine chain. In the 12-19 JVM the first, run as
the 8th class, took 512 ms and the second, run as the 32nd, 2,011 ms. On
12-18 and 12-21 the pair was 430 and 1,520 ms, and 626 and 1,424 ms.

Surefire runs the classes in the order the filesystem lists them, and that
order follows the runner image. Over the 150 legs:

| Class order | Legs | Runner image | Depth 59 over Dos 59, median | Max | Depth 59, max |
|---|---:|---|---:|---:|---:|
| `a457100a` (depth test 32nd, after `UnauthenticatedKeyCostTest`, `DigestDenylistCostTest`, `VerifierApiTest`, `FailureMessageTest`) | 87 | 20261214.36.1 | 1.55 | 3.93 | 2,011 |
| `544335e4` (depth test 15th) | 37 | 20261129.15.1 | 0.99 | 1.05 | 921 |
| `c814f5cc` | 20 | 20261214.36.1 | 0.91 | 1.00 | 342 |
| `40ee0298` | 6 | 20261129.15.1 | 0.87 | 1.07 | 451 |

Order `a457100a` ran on 3 legs a day on 12-16 and 12-17 and on 19 to 21
from 12-18. The extra cost is mostly per nesting level: on the three slow
Red Hat days the cost per level was 22.6 to 29.4 ms against 5.1 to 7.4 on
the other three, the 2-deep parse 132 to 336 ms against 91 to 114, and the
growth stayed linear (0.85 to 0.94). Three other legs, all in that order,
came within 1.45 times of the bound with the same 22 ms per level:
JetBrains 25 on 12-18 (1,385 ms), Kona 21 and SapMachine 25 on 12-20 (1,375
and 1,438 ms). Over all 150 legs the growth ratio was 0.53 to 1.37, and
the 59-deep parse over the 2-deep one 3.1 to 11.8.

Not reproduced locally, so the mechanism is not known
(`results/probes.txt`). The whole suite in the 12-18 Red Hat order in one
JVM, three times on 1.8.0_462: Dos 59-deep 423, 1,101 and 735 ms, depth
59-deep 486, 805 and 561 ms. Twice on Temurin 8: Dos 431 and depth 439
ms on four CPUs, 585 and 493 ms on one. A smaller young generation raises the 2-deep parse and leaves the
cost per level almost where it was (`-Xmn12m`: 196 ms at 2 deep, 6.3 ms
per level, against 78 ms and 5.3 ms), so heap sizing does not produce the
CI shape. `DepthPollutionProbe`, which widens the type profile of the
stream reads BouncyCastle makes per byte and per level, did not change
the cost per level.

### The digest test: RIPEMD-160's code, not the runner

Both failing tables (`results/ci-digest-tables.txt`) have one row out of
place, RIPEMD-160, and the signature label that hashes with it reads the
same within 0.3%: 7.70 and 7.69 on 12-10, 5.82 and 5.84 on 12-18.
RIPEMD-128 and RIPEMD-256, separate classes, read 0.63 to 0.90. The two
tests build their own calculators and verifiers, and the class took 7.5 s
(12-10) and 9.4 s (12-18), so the slow state belonged to the JVM's code
for `RIPEMD160Digest` and held for the whole class. The other rows
of 12-10 sit where the October sweep put JDK 8 (DSTU 7564-256 3.47
against 4.0 to 4.3, GOST R 34.11-94 19.98 against 17.5 to 21.5). On 12-18
the refused rows read a fifth to a third lower than that (DSTU 7564-256
2.92, Whirlpool 6.26 against 7.7 to 9.2), which suggests SHA-256, the
baseline, read slow as well; that lowers every ratio, so it cannot account
for RIPEMD-160's.

What the JIT does with RIPEMD-160 (`DigestRoundsProbe`, `jit-inlining.py`,
`results/probes.txt`, ratio to SHA-256 after 20 rounds):

| JVM and flags | RIPEMD-160 |
|---|---:|
| Red Hat 1.8.0_462, 16 fresh JVMs, 8 of them pinned to one CPU | 2.24 to 2.82 |
| the same, one more run | 1.24 (RIPEMD-160 at its C1 speed, 3.1 ms per 512 KiB) |
| the same pinned to one CPU with `-XX:CICompilerCount=2`, 15 runs of 60 rounds | 2.29 to 2.49 at rounds 20, 40 and 60 |
| Temurin 1.8.0_514, 17 fresh JVMs, 8 of them pinned to one CPU | 1.74 to 2.48 |
| C1 only (`-XX:TieredStopAtLevel=1`) | 0.92 |
| C1 with full profiling only (`-XX:TieredStopAtLevel=3`) | 0.99 |
| foreground compilation (`-Xbatch`) | 2.36 |
| none of `RIPEMD160Digest`'s helpers inlined | 3.03 |
| its helper `f1` left in the interpreter | 9.29 |
| JDK 21, `processBlock`'s compilation delayed (per-method `CompileThresholdScaling` 2000) | 18.3 to 18.9 until about round 40, then 1.73 |

C2 compiles `processBlock` (6,790 bytes of bytecode) and inlines 122 of
its 480 calls; the other 358 stop at `DesiredMethodLimit` and stay real
calls. That is the likely reason C2's RIPEMD-160 is 2.4 times SHA-256
where C1's, which inlines all 480, is about 1. So the hypothesis that RIPEMD-160 was still
in a lower tier while SHA-256 was compiled does not explain 5.8 or 7.7: a
lower tier makes RIPEMD-160 faster relative to SHA-256, or at worst 2.2
(its best tier-3 time, 5.6 ms, over SHA-256's best C2 time, 2.5 ms). The
CI figures fit a state where part of RIPEMD-160's compiled code runs far
below compiled speed, such as a helper it calls out of line running in
the interpreter (9.29 above), but that state was forced here and never
seen unforced. On 1.8.0_462, 17 fresh probe JVMs, 15 pinned 60-round
runs and three whole-suite runs in the 12-18 order never put RIPEMD-160
above 2.82, and the 40 class runs of the new test, which print
their table, never above 3.34, an unsettled best at round 7.

A related failure did reproduce. In 30 runs of the old test on 1.8.0_462
pinned to one CPU with `-XX:CICompilerCount=2`, one failed with DSTU
7564-256, a refused digest, at 2.23 against the 2.4 edge, and every other
row at about 0.6 of its usual ratio: the baseline read slow for all twenty
rounds (`results/loops.txt`). The same class of fault as the CI tables,
one digest's compiled code held in a slow state for the whole test, on the
other side of the ratio. It did not recur in 30 runs of the new test under
the same condition, so these runs do not show whether the new rule would
have outlasted it.

## The changes

`DigestDenylistCostTest` keeps its band, 2.4 and 4.0, and its rounds. It
still passes on the first table, from round 7, that agrees. A table that
disagrees no longer fails at round 20: rounds continue until neither the
wrong-side rows nor the baseline have improved by more than 2% for 10
rounds and 30 s have passed since the first round, or until 60 s in any
state. The failure message says which of the two ended it and how much the
JIT compiled meanwhile. Every table now prints on a pass too, so each
leg's RIPEMD-160 ratio is in the build log from the next nightly on. A
slow allowed digest or a fast refused one still fails, 30 to 60 s later
than before.

`WorstCaseDepthCostTest.theFloorGrowsLinearlyWithNestingDepth` drops the
2,000 ms bound at each depth, which the Dos test already holds for the
59-deep shape. It times the four depths in three interleaved rounds, each
keeping its best, and asserts what its name says: the growth ratio above
is at most 2.0 (linear growth gives 1, quadratic 2.7), the 59-deep tree
costs at most 24 times the 2-deep tree of the same bytes, and the 59-deep
parse ends within 20 s, a backstop against a pathologically slow parse.
While the shape does not hold it takes up to seven more rounds before it
fails: that was added after the runs below, which all used three rounds,
because their growth reached 1.58 against the 2.0 bound. It prints the
same ledger lines as before and one more with the two figures.

## Before and after

`loop.sh`, ten fresh JVMs per row unless stated, `results/loops.txt`.
"Starved" is one CPU shared with two busy loops and C1 only
(`-XX:TieredStopAtLevel=1`); "pinned" is one CPU and
`-XX:CICompilerCount=2`; "delayed" is the JDK 21 row of the table above.

| Test | JVM | Condition | Old | New |
|---|---|---|---|---|
| depth | Red Hat 1.8.0_462 | normal | 10 pass (403 to 458 ms) | 10 pass (growth 0.61 to 1.49, 59 over 2 deep 3.7 to 5.4) |
| depth | JDK 21 | normal | 10 pass (427 to 597 ms) | 10 pass (growth 0.61 to 1.58, 3.2 to 5.7) |
| depth | Red Hat 1.8.0_462 | starved | 10 fail (2,039 to 2,726 ms) | 10 pass (2,027 to 2,242 ms; growth 0.68 to 0.97, 3.2 to 4.2) |
| digest | Red Hat 1.8.0_462 | normal | 10 pass | 10 pass (round 7, RIPEMD-160 2.25 to 3.34) |
| digest | JDK 21 | normal | 10 pass | 10 pass (round 7, RIPEMD-160 1.66 to 2.32) |
| digest | Red Hat 1.8.0_462 | pinned, 30 runs | 29 pass, 1 fail (DSTU 7564-256 at 2.23) | 30 pass (round 7 or 8, RIPEMD-160 1.37 to 2.76) |
| digest | JDK 21 | delayed | 10 fail (RIPEMD-160 16.2 to 19.8 at round 20) | 10 pass (rounds 33 to 34, 10.8 to 12.3 s) |

Each changed test still fails when what it guards breaks (temporary edits,
reverted; JDK 21):

| Change | Result |
|---|---|
| depth: sleep depth² ms inside the timed call (quadratic growth) | fails: growth 2.49 |
| depth: sleep 5 s at 59 deep only | fails: growth 32, 59 over 2 deep 56 |
| digest: GOST R 34.11-94 treated as allowed | fails after 95 rounds, 30.4 s: 18.38, settled |
| digest: SHA-512 treated as refused | fails after 97 rounds, 30.1 s: 0.64, settled |
| digest, no edit: `RIPEMD160Digest.processBlock` never compiled (`-XX:CompileCommand=exclude`) | fails after 80 rounds, 30.3 s: 18.98, settled |

## Other wall-clock budgets in `java/src/test`

The largest value each printed over the 150 legs, against its bound:

| Test | Bound | Largest | Margin |
|---|---:|---:|---:|
| `WorstCaseDosCostTest`, worst shape under Apple's pins (59 deep) | 2,000 ms | 921 ms | 2.2x |
| `WorstCaseDosCostTest`, parse floor (59 deep) | 2,000 ms | 877 ms | 2.3x |
| `WorstCaseDosCostTest`, four Apple signers at the cap | 500 ms | 110 ms | 4.5x |
| `WorstCaseDosCostTest`, genuine receipt at the cap | 2,500 ms | 122 ms | 20x |
| `WorstCaseDosCostTest`, endpoint body at the cap / eight 16,384-bit strangers | 700 / 500 ms | 18 / 18 ms | 28x or more |
| `WorstCaseDosCostTest`, burst of 200: worst item | 600 ms | 12 ms | 50x |
| `WorstCaseDosCostTest`, genuine receipt | 200 ms | 2 ms | 100x |
| `WorstCaseDepthCostTest`, 65-deep tree refused at the parse | 50 ms | 32 ms | 1.6x |
| `WorstCaseDepthCostTest`, raw chains up to 100,000 deep | 50 ms | 0 ms | |
| `WorstCaseLegacyDeepTest`, leaked CA key, two 16,384-bit keys | 30,000 ms | 2,847 ms | 10x |
| `WorstCaseAttackSurfaceTest`, `WorstCaseLegacyDeepTest`, `WorstCaseKnownCatalogTest`, `WorstCaseFiftyYearTest`, per case | 2,000 ms | 251 ms | 8x |
| `UnauthenticatedKeyCostTest`, per case | 2,000 ms | not printed | |

None of them failed in these runs, and none changes here. Two are worth
watching. The Dos test's two 59-deep lines measure the shape the depth
test measured, earlier in the run; the late-run cost multiplier above,
3.9 at most, would put the largest of them at about 3.6 s if it ever
applied to them. The 50 ms bound on the 65-deep tree has the least margin
in CI, and with the class run alone in a fresh JVM here it took 50 to 144
ms and failed four times out of four (`results/probes.txt`): it is the
first test of its class and pays the class's warm-up. After the digest
class, through Maven, it took 26 ms (JDK 21) and 38 ms (Red Hat 8).

## Where this stops holding

- The cause of the slow states in CI is not known; neither was reproduced
  without forcing it. The depth test now asserts the shape of the growth,
  which held in every slow run, and the digest test gets up to 60 s to
  leave the state. Whether the
  RIPEMD-160 state of 12-10 and 12-18 would have ended within 60 s is not
  known. If it did not, the digest test still fails, now with a table
  that says it was settled.
- If RIPEMD-160 really costs six to eight times SHA-256 in some JVMs, it
  sits inside the refused cluster's range there, which is a question for
  the denylist (a behavior change for the core, Java and `fixtures/`), not
  for this test. The printed tables will show how often it happens.
- One local machine, shared with other work, and the JVMs named above.
  JDK 8 has no per-method compile threshold, so the delayed-compilation
  row runs on JDK 21 only.
