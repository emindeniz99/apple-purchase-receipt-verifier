import io.github.emindeniz99.applepurchasereceiptverifier.Config;
import io.github.emindeniz99.applepurchasereceiptverifier.VerificationResult;
import io.github.emindeniz99.applepurchasereceiptverifier.Verifier;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Collections;

/** Builds a Verifier around each list named on the command line and verifies the test JWS with it. */
public class ListProbe {
    public static void main(String[] args) throws Exception {
        Path dir = Paths.get(args[0]);
        System.out.println(new org.bouncycastle.jce.provider.BouncyCastleProvider().getInfo());
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        X509Certificate root = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("root.der"))));
        X509Certificate inter = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("intermediate.der"))));
        String jws = new String(Files.readAllBytes(dir.resolve("jws.jws")), StandardCharsets.US_ASCII).trim();
        Clock clock = Clock.fixed(Instant.parse("2026-11-05T00:00:00Z"), ZoneOffset.UTC);
        for (int i = 1; i < args.length; i++) {
            String line = args[i] + ": ";
            try {
                Config config = Config.builder()
                        .roots(Collections.singleton(root))
                        .clock(clock)
                        .revocationIssuers(Collections.singletonList(inter))
                        .revocationLists(Collections.singletonList(Files.readAllBytes(dir.resolve(args[i]))))
                        .build();
                Verifier verifier = Verifier.create(config);
                VerificationResult<?> result = verifier.verifySignedData(jws);
                line += "builds; revocationValidUntil " + verifier.revocationValidUntil() + "; the JWS: "
                        + (result.verified() ? "ok" : result.failure().reason());
            } catch (RuntimeException e) {
                line += "refused (" + e.getClass().getSimpleName() + ": " + e.getMessage() + ")";
            }
            System.out.println(line);
        }
    }
}
