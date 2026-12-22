import io.github.emindeniz99.applepurchasereceiptverifier.*;
import java.io.*;
import java.nio.file.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.*;
import java.util.*;

public class ListsFuzz {
    static X509Certificate cert(Path p) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(Files.readAllBytes(p)));
    }
    public static void main(String[] a) throws Exception {
        Path dir = Paths.get(a[0]);
        X509Certificate root = cert(dir.resolve("fz-root.der"));
        X509Certificate inter = cert(dir.resolve("fz-intermediate.der"));
        String receipt = new String(Files.readAllBytes(dir.resolve("fz-receipt.b64")), "US-ASCII");
        long now = 1_793_836_800_000L;
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(dir.resolve("fz-lists.bin"))));
             PrintWriter out = new PrintWriter(Files.newBufferedWriter(dir.resolve(a[1])))) {
            for (int i = 0; ; i++) {
                int len;
                try { len = in.readInt(); } catch (EOFException e) { break; }
                byte[] list = new byte[len];
                in.readFully(list);
                String result;
                try {
                    Config config = Config.builder().roots(Collections.singletonList(root))
                            .revocationIssuers(Collections.singletonList(inter))
                            .revocationLists(Collections.singletonList(list))
                            .clock(Clock.fixed(Instant.ofEpochMilli(now), ZoneOffset.UTC)).build();
                    Verifier v = Verifier.create(config);
                    VerificationResult<ReceiptPayload> r = v.verifyReceipt(receipt);
                    Instant until = v.revocationValidUntil();
                    result = "builds " + (until == null ? "None" : "Some(" + until.toEpochMilli() + ")") + " " + (r.verified() ? "ok" : r.failure().reason());
                } catch (IllegalArgumentException e) {
                    result = "refused";
                } catch (Throwable e) {
                    result = "THROWN " + e;
                }
                out.println(i + " " + result);
            }
        }
    }
}
