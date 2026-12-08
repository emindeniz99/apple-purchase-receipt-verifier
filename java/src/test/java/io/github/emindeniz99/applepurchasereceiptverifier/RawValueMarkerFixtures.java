package io.github.emindeniz99.applepurchasereceiptverifier;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Date;
import java.util.List;

/**
 * Writes the inputs of the shared cases for serde_json's private RawValue
 * marker key, {@code "$serde_json::private::RawValue"}, into the directory
 * given as the first argument (default {@code fixtures/generated-0.7}).
 * Every file is prefixed {@code rawvalue-}.
 *
 * <p>serde_json 1.0.155 and later refuse a RawValue whose text holds an
 * object whose first key is that marker, written plainly or with \\u
 * escapes, and the core reads every JWS header, JWS payload and endpoint
 * body into RawValue members. Java's reader treats it as any other key.
 * docs/rust-core/DECISIONS.md R20 records the divergence.</p>
 *
 * <ul>
 *   <li>{@code rawvalue-jws-root.der}: the root of the two JWS below.</li>
 *   <li>{@code rawvalue-jws-header-member.jws}: a genuinely signed header
 *       with one more member, {@code "x":{"$serde_json::private::RawValue":"1"}}.</li>
 *   <li>{@code rawvalue-jws-payload-member.jws}: the same member in the
 *       signed payload, with the key's {@code $} written {@code \u0024}.</li>
 *   <li>{@code rawvalue-body-member.json}: the public G5 sandbox receipt
 *       ({@code ../public-receipts/receipt-sandbox-g5.b64}) as receipt-data,
 *       with the same member as the header's.</li>
 * </ul>
 *
 * <p>Run it the way {@link ReviewParityFixtures} documents. Each run mints
 * fresh keys, so regenerating changes the bytes of the root and the two
 * JWS and every {@code contentSha256} that records them; the body is
 * derived from a committed file and comes out the same every time.</p>
 */
public final class RawValueMarkerFixtures {

    private static final String BUNDLE = "com.example.app";
    private static final long NOT_BEFORE = 1704067200000L; // 2024-01-01
    private static final long NOT_AFTER = 2524608000000L; // 2050-01-01
    private static final long SIGNED_DATE = 1722945600000L; // 2024-08-06T12:00:00Z
    private static final String MEMBER = "\"x\":{\"$serde_json::private::RawValue\":\"1\"}";
    private static final String ESCAPED_MEMBER = "\"x\":{\"\\u0024serde_json::private::RawValue\":\"1\"}";

    private Path out;

    private RawValueMarkerFixtures() {}

    public static void main(String[] args) throws Exception {
        RawValueMarkerFixtures generator = new RawValueMarkerFixtures();
        generator.out =
                args.length > 0 ? Paths.get(args[0]) : TestFixtures.root().resolve("generated-0.7");
        Files.createDirectories(generator.out);
        generator.run();
    }

    private void run() throws Exception {
        TestPki jws = TestPki.jws(true, true, new Date(NOT_BEFORE), new Date(NOT_AFTER));
        write("rawvalue-jws-root.der", jws.root.getEncoded());
        write("rawvalue-jws-header-member.jws", jws.signJwsWithHeader(withMember(header(jws), MEMBER), claims()));
        write(
                "rawvalue-jws-payload-member.jws",
                jws.signJwsWithHeader(header(jws), withMember(claims(), ESCAPED_MEMBER)));

        String receipt = new String(
                        Files.readAllBytes(out.resolveSibling("public-receipts").resolve("receipt-sandbox-g5.b64")),
                        StandardCharsets.US_ASCII)
                .trim();
        write("rawvalue-body-member.json", "{\"receipt-data\":\"" + receipt + "\"," + MEMBER + "}");
    }

    private static String header(TestPki pki) throws Exception {
        List<String> x5c = pki.x5c();
        return "{\"alg\":\"ES256\",\"x5c\":[\"" + x5c.get(0) + "\",\"" + x5c.get(1) + "\",\"" + x5c.get(2) + "\"]}";
    }

    private static String claims() {
        return "{\"bundleId\":\"" + BUNDLE + "\",\"environment\":\"Sandbox\",\"signedDate\":" + SIGNED_DATE
                + ",\"productId\":\"" + BUNDLE + ".pro\",\"transactionId\":\"2000000000000001\"}";
    }

    private static String withMember(String object, String member) {
        return object.substring(0, object.length() - 1) + "," + member + "}";
    }

    private void write(String name, byte[] bytes) throws Exception {
        Files.write(out.resolve(name), bytes);
        System.out.println(name + "  " + bytes.length + " bytes");
    }

    private void write(String name, String text) throws Exception {
        write(name, text.getBytes(StandardCharsets.US_ASCII));
    }
}
