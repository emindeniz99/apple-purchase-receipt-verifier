package io.github.emindeniz99.applepurchasereceiptverifier;

import java.io.OutputStream;
import java.lang.management.CompilationMXBean;
import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/**
 * Times every MessageDigest OID BouncyCastle's provider registers, the way
 * DigestDenylistCostTest's first test does (interleaved, 512 KiB, best time
 * over SHA-256's), and prints one line per round: SHA-256's and
 * RIPEMD-160's time that round, RIPEMD-160's best ratio so far, the worst
 * allowed and the lowest refused ratio so far, and the JIT's total
 * compilation time. At the end it says what the rule in the test before
 * 2026-12-22 (2 warm rounds, decide from round 7, fail at 20) would have
 * decided. Usage: DigestRoundsProbe [rounds]
 */
public final class DigestRoundsProbe {
    private static final String SHA256 = "2.16.840.1.101.3.4.2.1";
    private static final String RIPEMD160 = "1.3.36.3.2.1";
    private static final Pattern OID = Pattern.compile("[0-2](\\.[0-9]+)+");

    public static void main(String[] args) throws Exception {
        int rounds = args.length > 0 ? Integer.parseInt(args[0]) : 40;
        DigestCalculatorProvider calculators = new JcaDigestCalculatorProviderBuilder()
                .setProvider(BouncyCastle.PROVIDER)
                .build();
        Map<String, AlgorithmIdentifier> digests = new TreeMap<String, AlgorithmIdentifier>();
        for (Object key : new ArrayList<Object>(BouncyCastle.PROVIDER.keySet())) {
            String name = String.valueOf(key);
            if (!name.startsWith("MessageDigest.") && !name.startsWith("Alg.Alias.MessageDigest.")) {
                continue;
            }
            Matcher oid = OID.matcher(name);
            while (oid.find()) {
                AlgorithmIdentifier id = new AlgorithmIdentifier(new ASN1ObjectIdentifier(oid.group()));
                try {
                    calculators.get(id);
                    digests.put(oid.group(), id);
                } catch (Exception e) {
                    // not buildable
                }
            }
        }
        byte[] content = new byte[512 * 1024];
        new Random(1).nextBytes(content);
        CompilationMXBean jit = ManagementFactory.getCompilationMXBean();
        Map<String, Long> best = new TreeMap<String, Long>();
        String oldVerdict = null;
        long t0 = System.nanoTime();
        System.out.println(System.getProperty("java.version") + " " + System.getProperty("java.vm.version")
                + ", " + digests.size() + " digests, cpus " + Runtime.getRuntime().availableProcessors());
        System.out.println("round  t(s)  sha256(us) ripemd160(us) round-ratio best-ratio worst-allowed lowest-refused jit(ms)");
        for (int round = 0; round < rounds; round++) {
            Map<String, Long> now = new TreeMap<String, Long>();
            for (Map.Entry<String, AlgorithmIdentifier> d : digests.entrySet()) {
                DigestCalculator calculator = calculators.get(d.getValue());
                long start = System.nanoTime();
                OutputStream out = calculator.getOutputStream();
                out.write(content);
                out.close();
                calculator.getDigest();
                long nanos = System.nanoTime() - start;
                now.put(d.getKey(), nanos);
                if (round >= 2 && (!best.containsKey(d.getKey()) || nanos < best.get(d.getKey()))) {
                    best.put(d.getKey(), nanos);
                }
            }
            double worstAllowed = 0;
            double lowestRefused = Double.MAX_VALUE;
            String worstName = "";
            if (!best.isEmpty()) {
                for (Map.Entry<String, Long> b : best.entrySet()) {
                    double ratio = b.getValue() / (double) best.get(SHA256);
                    if (ReceiptCore.REFUSED_DIGESTS.contains(b.getKey())) {
                        lowestRefused = Math.min(lowestRefused, ratio);
                    } else if (ratio > worstAllowed) {
                        worstAllowed = ratio;
                        worstName = b.getKey();
                    }
                }
            }
            boolean agrees = !best.isEmpty() && worstAllowed < 4.0 && lowestRefused > 2.4;
            if (oldVerdict == null && round + 1 >= 7 && agrees) {
                oldVerdict = "old rule: passes after round " + (round + 1);
            }
            if (oldVerdict == null && round + 1 == 20) {
                oldVerdict = "old rule: FAILS at round 20";
            }
            System.out.println(String.format(
                    "%5d %5.1f %11d %13d %11.2f %10s %13s %14s %7d",
                    round + 1,
                    (System.nanoTime() - t0) / 1e9,
                    now.get(SHA256) / 1000,
                    now.get(RIPEMD160) / 1000,
                    now.get(RIPEMD160) / (double) now.get(SHA256),
                    best.isEmpty() ? "-" : String.format("%.2f", best.get(RIPEMD160) / (double) best.get(SHA256)),
                    best.isEmpty() ? "-" : String.format("%.2f %s", worstAllowed, worstName),
                    best.isEmpty() ? "-" : String.format("%.2f", lowestRefused),
                    jit.getTotalCompilationTime()));
        }
        System.out.println(oldVerdict == null ? "old rule: undecided" : oldVerdict);
    }
}
