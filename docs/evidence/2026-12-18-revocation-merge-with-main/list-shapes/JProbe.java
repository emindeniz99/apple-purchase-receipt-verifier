import io.github.emindeniz99.applepurchasereceiptverifier.*;
import java.io.ByteArrayInputStream;
import java.nio.file.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.*;
import java.util.*;

public class JProbe {
    public static void main(String[] a) throws Exception {
        Path dir = Paths.get(a[0]);
        System.out.println(new org.bouncycastle.jce.provider.BouncyCastleProvider().getInfo() + " tz=" + TimeZone.getDefault().getID());
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate root = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("root.der"))));
        X509Certificate inter = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("intermediate.der"))));
        String receipt = new String(Files.readAllBytes(dir.resolve("receipt.b64")), "US-ASCII");
        long now = 1_793_836_800_000L;
        List<Path> lists = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir, "*.crl")) { for (Path p : ds) lists.add(p); }
        Collections.sort(lists);
        for (Path p : lists) {
            String name = p.getFileName().toString().replace(".crl", "");
            try {
                Config config = Config.builder().roots(Collections.singletonList(root))
                        .revocationIssuers(Collections.singletonList(inter))
                        .revocationLists(Collections.singletonList(Files.readAllBytes(p)))
                        .clock(Clock.fixed(Instant.ofEpochMilli(now), ZoneOffset.UTC)).build();
                Verifier v = Verifier.create(config);
                VerificationResult<ReceiptPayload> r = v.verifyReceipt(receipt);
                Instant until = v.revocationValidUntil();
                System.out.println(name + ": builds; validUntilMs " + (until == null ? "None" : "Some(" + until.toEpochMilli() + ")")
                        + "; receipt " + (r.verified() ? "ok" : r.failure().reason()));
            } catch (Exception e) {
                Throwable c = e.getCause();
                System.out.println(name + ": refused (" + e.getMessage() + (c == null ? "" : " <- " + c.getClass().getSimpleName() + ": " + c.getMessage()) + ")");
            }
        }
    }
}
