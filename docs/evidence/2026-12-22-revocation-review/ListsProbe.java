import io.github.emindeniz99.applepurchasereceiptverifier.*;
import java.io.ByteArrayInputStream;
import java.nio.file.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.*;
import java.util.*;

public class ListsProbe {
    static X509Certificate cert(Path p) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(Files.readAllBytes(p)));
    }
    static void row(String name, X509Certificate root, List<X509Certificate> issuers, byte[] list, String receipt) {
        long now = 1_793_836_800_000L;
        long t0 = System.nanoTime();
        try {
            Config config = Config.builder().roots(Collections.singletonList(root))
                    .revocationIssuers(issuers)
                    .revocationLists(Collections.singletonList(list))
                    .clock(Clock.fixed(Instant.ofEpochMilli(now), ZoneOffset.UTC)).build();
            Verifier v = Verifier.create(config);
            long ms = (System.nanoTime() - t0) / 1_000_000;
            VerificationResult<ReceiptPayload> r = v.verifyReceipt(receipt);
            Instant until = v.revocationValidUntil();
            System.out.println(name + ": builds; validUntilMs " + (until == null ? "None" : "Some(" + until.toEpochMilli() + ")")
                    + "; receipt " + (r.verified() ? "ok" : r.failure().reason()) + " [" + ms + " ms]");
        } catch (Exception e) {
            long ms = (System.nanoTime() - t0) / 1_000_000;
            Throwable c = e.getCause();
            System.out.println(name + ": refused (" + e.getMessage() + (c == null ? "" : " <- " + c.getClass().getSimpleName() + ": " + c.getMessage()) + ") [" + ms + " ms]");
        }
    }
    public static void main(String[] a) throws Exception {
        Path dir = Paths.get(a[0]);
        X509Certificate root = cert(dir.resolve("root.der"));
        X509Certificate inter = cert(dir.resolve("intermediate.der"));
        String receipt = new String(Files.readAllBytes(dir.resolve("receipt.b64")), "US-ASCII");
        // warm up
        row("warmup", root, Collections.singletonList(inter), Files.readAllBytes(dir.resolve("a01-control.crl")), receipt);
        List<Path> lists = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir, "*.crl")) { for (Path p : ds) lists.add(p); }
        Collections.sort(lists);
        for (Path p : lists) {
            row(p.getFileName().toString().replace(".crl", ""), root, Collections.singletonList(inter), Files.readAllBytes(p), receipt);
        }
        byte[] rootList = Files.readAllBytes(dir.resolve("s2-rootlist.crl.bin"));
        List<Path> rs = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir, "*.receipt")) { for (Path p : ds) rs.add(p); }
        Collections.sort(rs);
        for (Path p : rs) {
            row(p.getFileName().toString(), root, Collections.<X509Certificate>emptyList(), rootList, new String(Files.readAllBytes(p), "US-ASCII"));
        }
    }
}
