package io.github.emindeniz99.applepurchasereceiptverifier;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonGenerator;
import java.io.IOException;
import java.io.StringWriter;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.CollectionStore;
import org.bouncycastle.util.Store;

/**
 * Generates a fake "Apple" PKI (root -> intermediate -> leaf) and signs JWS
 * payloads / CMS receipts with it, the same fixture technique Apple's own
 * libraries use, so no real Apple key material is ever needed. Also proves
 * anchor pinning: chains from a second TestPki instance must be rejected.
 *
 * <p>Kept Java 8-compatible (like main sources) so the suite can run on a
 * real JDK 8 in a CI matrix, hence the DER-to-P1363 signature conversion
 * instead of the Java 9+ {@code SHA256withECDSAinP1363Format} algorithm.</p>
 *
 * <p><strong>Public API.</strong> This class also ships standalone, as the
 * {@code tests} test-jar classifier of the main artifact (see the "Testing
 * with synthetic receipts" section of java/README.md), so callers can build
 * synthetic receipts/JWS in their own tests. Only the members explicitly
 * marked {@code public} are that supported surface; everything else is
 * internal fixture machinery for this library's own suite and can change
 * without notice. It depends on BouncyCastle, at test scope, and on
 * jackson-core's streaming API only, never jackson-databind.</p>
 */
public final class TestPki {

    private static final AtomicLong SERIAL = new AtomicLong(1);
    private static final JsonFactory JSON_FACTORY = new JsonFactory();
    static final BouncyCastleProvider BC = new BouncyCastleProvider();

    /** The trust anchor a caller pins with {@code Config.builder().roots(...)}. */
    public final X509Certificate root;
    /** The WWDR-style intermediate this chain's leaf was issued under. */
    public final X509Certificate intermediate;
    /** The signing certificate embedded in receipts/JWS this instance produces. */
    public final X509Certificate leaf;
    /**
     * The issuing keys, kept only by {@link #jws(boolean, boolean, Date, Date)}
     * so a generator can mutate a certificate's TBS and re-sign it under the
     * same issuer — the only way a hostile certificate can carry exactly one
     * defect instead of also carrying a broken issuer signature. Null on the
     * receipt factories, which need it not.
     */
    PrivateKey rootKey;

    PrivateKey intermediateKey;

    private final PrivateKey leafKey;
    /** What {@link #signReceipt} embeds: leaf first, then every CA up to the root. */
    private final List<X509Certificate> chain;

    private TestPki(X509Certificate root, X509Certificate intermediate, X509Certificate leaf, PrivateKey leafKey) {
        this(root, intermediate, leaf, leafKey, Arrays.asList(leaf, intermediate, root));
    }

    private TestPki(
            X509Certificate root,
            X509Certificate intermediate,
            X509Certificate leaf,
            PrivateKey leafKey,
            List<X509Certificate> chain) {
        this.root = root;
        this.intermediate = intermediate;
        this.leaf = leaf;
        this.leafKey = leafKey;
        this.chain = chain;
    }

    /**
     * Builds a fresh EC P-256 chain (root, intermediate, leaf) with both
     * Apple marker OIDs, valid for one year from now, for JWS. Part of the
     * public test-jar API.
     */
    public static TestPki jws() throws Exception {
        Date notBefore = new Date(System.currentTimeMillis() - 86_400_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 86_400_000L);
        return jws(true, true, notBefore, notAfter);
    }

    /** EC chain with configurable marker OIDs and validity window. */
    static TestPki jws(boolean leafOid, boolean intermediateOid, Date notBefore, Date notAfter) throws Exception {
        KeyPair rootKp = ecKeyPair();
        KeyPair interKp = ecKeyPair();
        KeyPair leafKp = ecKeyPair();
        X509Certificate rootCert = cert(
                "CN=Fake Apple Root CA",
                rootKp,
                "CN=Fake Apple Root CA",
                rootKp.getPrivate(),
                true,
                null,
                notBefore,
                notAfter,
                "SHA256withECDSA");
        X509Certificate interCert = cert(
                "CN=Fake Apple WWDR CA",
                interKp,
                "CN=Fake Apple Root CA",
                rootKp.getPrivate(),
                true,
                intermediateOid ? "1.2.840.113635.100.6.2.1" : null,
                notBefore,
                notAfter,
                "SHA256withECDSA");
        X509Certificate leafCert = cert(
                "CN=Fake App Store Signing",
                leafKp,
                "CN=Fake Apple WWDR CA",
                interKp.getPrivate(),
                false,
                leafOid ? "1.2.840.113635.100.6.11.1" : null,
                notBefore,
                notAfter,
                "SHA256withECDSA");
        TestPki pki = new TestPki(rootCert, interCert, leafCert, leafKp.getPrivate());
        pki.rootKey = rootKp.getPrivate();
        pki.intermediateKey = interKp.getPrivate();
        return pki;
    }

    /**
     * Builds a fresh RSA chain (root, intermediate, leaf) with both Apple
     * marker OIDs, as genuine receipt chains carry them, valid for one year
     * from now, for CMS receipts. Part of the public test-jar API.
     */
    public static TestPki receipt() throws Exception {
        Date notBefore = new Date(System.currentTimeMillis() - 86_400_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 86_400_000L);
        return receipt(notBefore, notAfter);
    }

    static TestPki receipt(Date notBefore, Date notAfter) throws Exception {
        return receipt(notBefore, notAfter, true);
    }

    /** RSA receipt chain; {@code signerOid} stamps the Apple receipt-signing marker on the leaf. */
    static TestPki receipt(Date notBefore, Date notAfter, boolean signerOid) throws Exception {
        return receipt(notBefore, notAfter, signerOid, true);
    }

    /**
     * RSA receipt chain; {@code signerOid} stamps the Apple receipt-signing
     * marker on the leaf and {@code intermediateOid} the WWDR marker on the
     * intermediate.
     */
    static TestPki receipt(Date notBefore, Date notAfter, boolean signerOid, boolean intermediateOid) throws Exception {
        KeyPair rootKp = rsaKeyPair();
        KeyPair interKp = rsaKeyPair();
        KeyPair signerKp = rsaKeyPair();
        X509Certificate rootCert = cert(
                "CN=Fake Apple Inc Root",
                rootKp,
                "CN=Fake Apple Inc Root",
                rootKp.getPrivate(),
                true,
                null,
                notBefore,
                notAfter,
                "SHA256withRSA");
        X509Certificate interCert = cert(
                "CN=Fake WWDR CA",
                interKp,
                "CN=Fake Apple Inc Root",
                rootKp.getPrivate(),
                true,
                intermediateOid ? "1.2.840.113635.100.6.2.1" : null,
                notBefore,
                notAfter,
                "SHA256withRSA");
        X509Certificate signerCert = cert(
                "CN=Fake Receipt Signing",
                signerKp,
                "CN=Fake WWDR CA",
                interKp.getPrivate(),
                false,
                signerOid ? "1.2.840.113635.100.6.11.1" : null,
                notBefore,
                notAfter,
                "SHA256withRSA");
        TestPki pki = new TestPki(rootCert, interCert, signerCert, signerKp.getPrivate());
        pki.rootKey = rootKp.getPrivate();
        pki.intermediateKey = interKp.getPrivate();
        return pki;
    }

    /**
     * An RSA receipt chain of an arbitrary depth: {@code intermediates} CAs
     * between the receipt-signing leaf and the root, plus {@code selfIssuedTail}
     * further CAs that re-use the deepest CA's subject name (so they are
     * <em>self-issued</em> in the RFC 5280 sense, each signed by the one before
     * it under a fresh key).
     *
     * <p>The path below the anchor is {@code intermediates + selfIssuedTail + 1}
     * certificates long, and the bag holds that many plus the root. PKIX
     * exempts self-issued certificates from a builder's maximum path
     * length; BouncyCastle 1.87 does too and 1.86 counts every certificate.
     * The library sets no maximum, and the tests use both shapes to show
     * that neither release refuses a path for its length.</p>
     */
    static TestPki deepReceipt(int intermediates, int selfIssuedTail) throws Exception {
        Date notBefore = new Date(System.currentTimeMillis() - 86_400_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 86_400_000L);
        KeyPair rootKp = rsaKeyPair();
        X509Certificate rootCert = cert(
                "CN=Deep Root",
                rootKp,
                "CN=Deep Root",
                rootKp.getPrivate(),
                true,
                null,
                notBefore,
                notAfter,
                "SHA256withRSA");
        List<X509Certificate> cas = new ArrayList<X509Certificate>();
        String issuerName = "CN=Deep Root";
        PrivateKey issuerKey = rootKp.getPrivate();
        for (int i = 1; i <= intermediates; i++) {
            String subject = "CN=Deep CA " + i;
            KeyPair kp = rsaKeyPair();
            cas.add(cert(
                    subject,
                    kp,
                    issuerName,
                    issuerKey,
                    true,
                    "1.2.840.113635.100.6.2.1",
                    notBefore,
                    notAfter,
                    "SHA256withRSA"));
            issuerName = subject;
            issuerKey = kp.getPrivate();
        }
        for (int i = 0; i < selfIssuedTail; i++) {
            KeyPair kp = rsaKeyPair();
            cas.add(cert(
                    issuerName,
                    kp,
                    issuerName,
                    issuerKey,
                    true,
                    "1.2.840.113635.100.6.2.1",
                    notBefore,
                    notAfter,
                    "SHA256withRSA"));
            issuerKey = kp.getPrivate();
        }
        KeyPair signerKp = rsaKeyPair();
        X509Certificate signerCert = cert(
                "CN=Deep Receipt Signing",
                signerKp,
                issuerName,
                issuerKey,
                false,
                "1.2.840.113635.100.6.11.1",
                notBefore,
                notAfter,
                "SHA256withRSA");
        List<X509Certificate> embedded = new ArrayList<X509Certificate>();
        embedded.add(signerCert);
        embedded.addAll(cas);
        embedded.add(rootCert);
        X509Certificate deepest = cas.isEmpty() ? rootCert : cas.get(cas.size() - 1);
        return new TestPki(rootCert, deepest, signerCert, signerKp.getPrivate(), embedded);
    }

    /**
     * An RSA receipt chain whose signer's CA is certified twice under one
     * subject name and one key: once at the bottom of a chain of
     * {@code intermediates} further CAs, and once straight under the root,
     * in a copy that expired before now. The signer's path through the
     * current copy is {@code intermediates + 2} certificates below the
     * anchor.
     *
     * <p>A top-down walk that accepts a certificate one round below any
     * accepted certificate of its issuer's name and key reaches the signer
     * through the expired copy, in two rounds. A path builder judges dates,
     * so it backtracks off that copy and returns the long path through the
     * current one: a walk that reaches the signer early must still let the
     * builder find the longer valid path.</p>
     */
    static TestPki crossCertifiedReceipt(int intermediates) throws Exception {
        return crossCertifiedReceipt(intermediates, CrossDefect.NONE);
    }

    /** One defect in the long route of {@link #crossCertifiedReceipt(int, CrossDefect)}. */
    enum CrossDefect {
        NONE,
        /** The middle CA of the chain is signed by a fresh key under its issuer's name. */
        FORGED_LINK,
        /** The middle CA of the chain says it is not a CA. */
        NOT_A_CA_LINK,
        /** The copy of the signer's CA at the bottom of the chain has expired too. */
        DEEP_COPY_EXPIRED
    }

    /**
     * {@link #crossCertifiedReceipt(int)} with {@code defect} in the long
     * route; the middle CA is CA {@code (intermediates + 1) / 2}.
     */
    static TestPki crossCertifiedReceipt(int intermediates, CrossDefect defect) throws Exception {
        Date notBefore = new Date(System.currentTimeMillis() - 86_400_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 86_400_000L);
        KeyPair rootKp = rsaKeyPair();
        X509Certificate rootCert = cert(
                "CN=Cross Root",
                rootKp,
                "CN=Cross Root",
                rootKp.getPrivate(),
                true,
                null,
                notBefore,
                notAfter,
                "SHA256withRSA");
        List<X509Certificate> cas = new ArrayList<X509Certificate>();
        String issuerName = "CN=Cross Root";
        PrivateKey issuerKey = rootKp.getPrivate();
        Date expiredFrom = new Date(System.currentTimeMillis() - 3 * 86_400_000L);
        Date expiredTo = new Date(System.currentTimeMillis() - 2 * 86_400_000L);
        int middle = (intermediates + 1) / 2;
        for (int i = 1; i <= intermediates; i++) {
            String subject = "CN=Cross CA " + i;
            KeyPair kp = rsaKeyPair();
            boolean broken = i == middle;
            cas.add(cert(
                    subject,
                    kp,
                    issuerName,
                    broken && defect == CrossDefect.FORGED_LINK ? rsaKeyPair().getPrivate() : issuerKey,
                    !(broken && defect == CrossDefect.NOT_A_CA_LINK),
                    "1.2.840.113635.100.6.2.1",
                    notBefore,
                    notAfter,
                    "SHA256withRSA"));
            issuerName = subject;
            issuerKey = kp.getPrivate();
        }
        KeyPair wwdrKp = rsaKeyPair();
        boolean deepExpired = defect == CrossDefect.DEEP_COPY_EXPIRED;
        X509Certificate current = cert(
                "CN=Cross WWDR CA",
                wwdrKp,
                issuerName,
                issuerKey,
                true,
                "1.2.840.113635.100.6.2.1",
                deepExpired ? expiredFrom : notBefore,
                deepExpired ? expiredTo : notAfter,
                "SHA256withRSA");
        X509Certificate expired = cert(
                "CN=Cross WWDR CA",
                wwdrKp,
                "CN=Cross Root",
                rootKp.getPrivate(),
                true,
                "1.2.840.113635.100.6.2.1",
                expiredFrom,
                expiredTo,
                "SHA256withRSA");
        KeyPair signerKp = rsaKeyPair();
        X509Certificate signerCert = cert(
                "CN=Cross Receipt Signing",
                signerKp,
                "CN=Cross WWDR CA",
                wwdrKp.getPrivate(),
                false,
                "1.2.840.113635.100.6.11.1",
                notBefore,
                notAfter,
                "SHA256withRSA");
        List<X509Certificate> embedded = new ArrayList<X509Certificate>();
        embedded.add(signerCert);
        embedded.add(current);
        embedded.add(expired);
        embedded.addAll(cas);
        embedded.add(rootCert);
        return new TestPki(rootCert, current, signerCert, signerKp.getPrivate(), embedded);
    }

    /**
     * Varargs {@code key, value, key, value...} claims helper (insertion
     * ordered), for building a {@link #signJws} payload. Part of the public
     * test-jar API.
     */
    public static Map<String, Object> claims(Object... kv) {
        Map<String, Object> map = new LinkedHashMap<String, Object>();
        for (int i = 0; i < kv.length; i += 2) {
            map.put((String) kv[i], kv[i + 1]);
        }
        return map;
    }

    // --- JWS -------------------------------------------------------------

    /**
     * Signs {@code claims} as an ES256 compact JWS carrying this chain in
     * {@code x5c}. Part of the public test-jar API.
     */
    public String signJws(Map<String, ?> claims) throws Exception {
        Map<String, Object> header = new LinkedHashMap<String, Object>();
        header.put("alg", "ES256");
        header.put(
                "x5c", Arrays.asList(b64(leaf.getEncoded()), b64(intermediate.getEncoded()), b64(root.getEncoded())));
        return signJwsWithHeader(toJson(header), toJson(claims));
    }

    /** Same, but with a caller-controlled header (for malformed-header tests). */
    String signJwsWithHeader(String headerJson, String payloadJson) throws Exception {
        return signCompact(b64url(headerJson.getBytes(StandardCharsets.UTF_8)) + "."
                + b64url(payloadJson.getBytes(StandardCharsets.UTF_8)));
    }

    /** Signs an already encoded {@code header.payload} and appends the signature segment. */
    String signCompact(String input) throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(leafKey);
        sig.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + b64url(derToP1363(sig.sign()));
    }

    List<String> x5c() throws Exception {
        return Arrays.asList(b64(leaf.getEncoded()), b64(intermediate.getEncoded()), b64(root.getEncoded()));
    }

    /** JCA emits DER ECDSA signatures; JWS wants raw 64-byte r ‖ s. */
    private static byte[] derToP1363(byte[] der) throws Exception {
        ASN1Sequence seq = (ASN1Sequence) ASN1Primitive.fromByteArray(der);
        BigInteger r = ASN1Integer.getInstance(seq.getObjectAt(0)).getValue();
        BigInteger s = ASN1Integer.getInstance(seq.getObjectAt(1)).getValue();
        byte[] out = new byte[64];
        copyPadded(r, out, 0);
        copyPadded(s, out, 32);
        return out;
    }

    private static void copyPadded(BigInteger value, byte[] out, int offset) {
        byte[] bytes = value.toByteArray();
        int start = bytes.length > 32 ? bytes.length - 32 : 0;
        int length = bytes.length - start;
        System.arraycopy(bytes, start, out, offset + 32 - length, length);
    }

    // --- JSON (jackson-core streaming only, never jackson-databind) ------

    /** Serializes a JSON-shaped value (Map/List/String/Number/Boolean/null) compactly. */
    private static String toJson(Object value) throws IOException {
        StringWriter writer = new StringWriter();
        try (JsonGenerator generator = JSON_FACTORY.createGenerator(writer)) {
            writeJson(generator, value);
        }
        return writer.toString();
    }

    private static void writeJson(JsonGenerator generator, Object value) throws IOException {
        if (value == null) {
            generator.writeNull();
        } else if (value instanceof Map) {
            generator.writeStartObject();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                generator.writeFieldName(String.valueOf(entry.getKey()));
                writeJson(generator, entry.getValue());
            }
            generator.writeEndObject();
        } else if (value instanceof List) {
            generator.writeStartArray();
            for (Object element : (List<?>) value) {
                writeJson(generator, element);
            }
            generator.writeEndArray();
        } else if (value instanceof String) {
            generator.writeString((String) value);
        } else if (value instanceof Boolean) {
            generator.writeBoolean((Boolean) value);
        } else if (value instanceof BigDecimal) {
            generator.writeNumber((BigDecimal) value);
        } else if (value instanceof Double || value instanceof Float) {
            generator.writeNumber(((Number) value).doubleValue());
        } else if (value instanceof Long) {
            generator.writeNumber((Long) value);
        } else if (value instanceof Integer || value instanceof Short || value instanceof Byte) {
            generator.writeNumber(((Number) value).intValue());
        } else {
            throw new IllegalArgumentException("Unsupported claim value type: " + value.getClass());
        }
    }

    // --- Receipts --------------------------------------------------------

    /**
     * CMS-signs a receipt payload (encapsulated), embedding the full chain,
     * at the current time. Part of the public test-jar API.
     */
    public byte[] signReceipt(byte[] payload) throws Exception {
        return signReceipt(payload, new Date());
    }

    /**
     * Same, with an explicit CMS signingTime — needed for historical-receipt
     * fixtures, where signingTime must fall inside the (now expired) signer
     * cert's validity window like a genuine old receipt's would.
     */
    byte[] signReceipt(byte[] payload, Date signingTime) throws Exception {
        return sign(payload, signingTime, leafKey, leaf, chain);
    }

    /**
     * A receipt signed by an attacker key whose certificate clones the genuine
     * leaf's issuer, serial and subject and is embedded first, so it is the one
     * a verifier picks out of the CMS. Only pinning the PKIX target to that exact
     * certificate rejects it: pinning by subject instead lets the builder path to
     * the genuine leaf while the signature is checked against the twin's key.
     */
    byte[] signReceiptWithTwinCert(byte[] payload) throws Exception {
        KeyPair rogueKp = rsaKeyPair();
        X509Certificate twin = twinOfLeaf(rogueKp);
        return sign(payload, new Date(), rogueKp.getPrivate(), twin, Arrays.asList(twin, leaf, intermediate, root));
    }

    /**
     * A genuine receipt, signed by the genuine leaf, whose unsigned
     * certificate bag carries a twin of the leaf (same issuer, serial and
     * subject, another key, self-signed) ahead of it. Anyone relaying a
     * receipt can add one; a verifier that takes the first certificate
     * naming the signer fails a receipt Apple did sign.
     */
    byte[] signReceiptWithTwinAheadOfSigner(byte[] payload) throws Exception {
        X509Certificate twin = twinOfLeaf(rsaKeyPair());
        return sign(payload, new Date(), leafKey, leaf, Arrays.asList(twin, leaf, intermediate, root));
    }

    /** A genuine receipt whose bag carries the leaf {@code copies} times, byte for byte. */
    byte[] signReceiptWithLeafCopies(byte[] payload, int copies) throws Exception {
        List<X509Certificate> embedded = new ArrayList<X509Certificate>();
        for (int i = 0; i < copies; i++) {
            embedded.add(leaf);
        }
        embedded.add(intermediate);
        embedded.add(root);
        return sign(payload, new Date(), leafKey, leaf, embedded);
    }

    /** A certificate with the leaf's issuer, serial and subject on {@code keys}, signed by {@code keys}. */
    private X509Certificate twinOfLeaf(KeyPair keys) throws Exception {
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                leaf.getIssuerX500Principal(), leaf.getSerialNumber(),
                leaf.getNotBefore(), leaf.getNotAfter(),
                leaf.getSubjectX500Principal(), keys.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(new ASN1ObjectIdentifier("1.2.840.113635.100.6.11.1"), false, DERNull.INSTANCE);
        return new JcaX509CertificateConverter()
                .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(keys.getPrivate())));
    }

    /**
     * A receipt embedding unrelated certificates on top of the genuine chain,
     * as a receipt bloated to make chain assembly expensive carries. One key
     * serves every padding certificate: the verifier bounds the count before it
     * looks at any of them, so what the keys are does not matter.
     */
    byte[] signReceiptWithPadding(byte[] payload, int paddingCertificates) throws Exception {
        Date notBefore = new Date(System.currentTimeMillis() - 86_400_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 86_400_000L);
        KeyPair paddingKp = rsaKeyPair();
        List<X509Certificate> embedded = new ArrayList<X509Certificate>(Arrays.asList(leaf, intermediate, root));
        for (int i = 0; i < paddingCertificates; i++) {
            embedded.add(cert(
                    "CN=Padding " + i,
                    paddingKp,
                    "CN=Padding " + i,
                    paddingKp.getPrivate(),
                    false,
                    null,
                    notBefore,
                    notAfter,
                    "SHA256withRSA"));
        }
        return sign(payload, new Date(), leafKey, leaf, embedded);
    }

    /**
     * A receipt whose embedded certificates form a cross-signed mesh: each of
     * the {@code layers} layers carries {@code branching} certificates that
     * share a subject name and a key, so every one of them is an equally valid
     * issuer for the layer below it, and the topmost layer names an issuer that
     * is not embedded, so no path ever reaches a trust anchor. A path builder
     * that explores before it bounds anything walks branching^layers
     * combinations to reject this.
     */
    /**
     * Signed by the leaf, but embedding only {@code paddingCertificates}
     * strangers — the signer itself is not in the bag.
     */
    byte[] signReceiptOmittingSigner(byte[] payload, int paddingCertificates) throws Exception {
        Date notBefore = new Date(System.currentTimeMillis() - 86_400_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 86_400_000L);
        KeyPair paddingKp = rsaKeyPair();
        List<X509Certificate> embedded = new ArrayList<X509Certificate>();
        for (int i = 0; i < paddingCertificates; i++) {
            embedded.add(cert(
                    "CN=Padding " + i,
                    paddingKp,
                    "CN=Padding " + i,
                    paddingKp.getPrivate(),
                    false,
                    null,
                    notBefore,
                    notAfter,
                    "SHA256withRSA"));
        }
        return sign(payload, new Date(), leafKey, leaf, embedded);
    }

    byte[] signReceiptWithCrossSignedMesh(byte[] payload, int layers, int branching) throws Exception {
        Date notBefore = new Date(System.currentTimeMillis() - 86_400_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 86_400_000L);
        // keys[0] signs the top layer and is never embedded, so the mesh
        // dead-ends there rather than at a certificate the builder can inspect.
        KeyPair[] keys = new KeyPair[layers + 1];
        for (int i = 0; i <= layers; i++) {
            keys[i] = rsaKeyPair();
        }
        List<X509Certificate> embedded = new ArrayList<X509Certificate>();
        for (int layer = 1; layer <= layers; layer++) {
            String issuer = layer == 1 ? "CN=Mesh Trust" : "CN=Mesh Layer " + (layer - 1);
            for (int variant = 0; variant < branching; variant++) {
                embedded.add(cert(
                        "CN=Mesh Layer " + layer,
                        keys[layer],
                        issuer,
                        keys[layer - 1].getPrivate(),
                        true,
                        null,
                        notBefore,
                        notAfter,
                        "SHA256withRSA"));
            }
        }
        KeyPair meshLeafKp = rsaKeyPair();
        X509Certificate meshLeaf = cert(
                "CN=Mesh Receipt Signing",
                meshLeafKp,
                "CN=Mesh Layer " + layers,
                keys[layers].getPrivate(),
                false,
                "1.2.840.113635.100.6.11.1",
                notBefore,
                notAfter,
                "SHA256withRSA");
        embedded.add(0, meshLeaf);
        return sign(payload, new Date(), meshLeafKp.getPrivate(), meshLeaf, embedded);
    }

    /**
     * A receipt padded with certificates BouncyCastle holds as encoded but the
     * JCA cannot decode, so the two possible orderings of the count check fail
     * differently: counting first rejects on the count, decoding first dies in
     * the converter. Which rejection arrives is what says where the count
     * check sits.
     */
    byte[] signReceiptWithUndecodablePadding(byte[] payload, int paddingCertificates) throws Exception {
        Date notBefore = new Date(System.currentTimeMillis() - 86_400_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 86_400_000L);
        KeyPair paddingKp = rsaKeyPair();
        List<X509CertificateHolder> embedded = new ArrayList<X509CertificateHolder>();
        for (X509Certificate cert : Arrays.asList(leaf, intermediate, root)) {
            embedded.add(new X509CertificateHolder(cert.getEncoded()));
        }
        for (int i = 0; i < paddingCertificates; i++) {
            X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                    new X500Name("CN=Undecodable " + i),
                    BigInteger.valueOf(SERIAL.getAndIncrement()),
                    notBefore,
                    notAfter,
                    new X500Name("CN=Undecodable " + i),
                    paddingKp.getPublic());
            // basicConstraints carrying an INTEGER instead of the SEQUENCE the
            // extension is defined as: BouncyCastle keeps the extension as
            // encoded, while the JCA's CertificateFactory parses every
            // extension it recognises and rejects this one on sight.
            builder.addExtension(Extension.basicConstraints, true, new ASN1Integer(1));
            embedded.add(builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(paddingKp.getPrivate())));
        }
        return sign(payload, new Date(), leafKey, leaf, new CollectionStore<X509CertificateHolder>(embedded));
    }

    /**
     * CMS-signs a receipt under a caller-supplied signer certificate and
     * signature algorithm, embedding a caller-supplied certificate bag.
     *
     * <p>Both are {@link X509CertificateHolder}s rather than
     * {@link X509Certificate}s because what this exists for is a signer
     * certificate no X.509 decoder will accept, and the algorithm is
     * explicit because one of those mutations is the signer's key itself.
     * See {@link HostileReceiptFixtures}.</p>
     */
    static byte[] signReceiptAs(
            byte[] payload,
            Date signingTime,
            PrivateKey signingKey,
            String sigAlg,
            X509CertificateHolder signerCert,
            List<X509CertificateHolder> embedded)
            throws Exception {
        return signReceiptAs(payload, signingTime, signingKey, sigAlg, Collections.singletonList(signerCert), embedded);
    }

    /** One SignerInfo per certificate in {@code signerCerts}, all by {@code signingKey}. */
    static byte[] signReceiptAs(
            byte[] payload,
            Date signingTime,
            PrivateKey signingKey,
            String sigAlg,
            List<X509CertificateHolder> signerCerts,
            List<X509CertificateHolder> embedded)
            throws Exception {
        ASN1EncodableVector baseAttrs = new ASN1EncodableVector();
        baseAttrs.add(
                new org.bouncycastle.asn1.cms.Attribute(CMSAttributes.signingTime, new DERSet(new Time(signingTime))));
        CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
        // The BouncyCastle provider so signer algorithms the JDK has no name
        // for, such as RSASSA-PSS spelled SHA256withRSAandMGF1, resolve here.
        ContentSigner cs = new JcaContentSignerBuilder(sigAlg).setProvider(BC).build(signingKey);
        for (X509CertificateHolder signerCert : signerCerts) {
            gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder()
                            .setProvider(BC)
                            .build())
                    .setSignedAttributeGenerator(
                            new DefaultSignedAttributeTableGenerator(new AttributeTable(baseAttrs)))
                    .build(cs, signerCert));
        }
        gen.addCertificates(new CollectionStore<X509CertificateHolder>(embedded));
        return gen.generate(new CMSProcessableByteArray(payload), true).getEncoded();
    }

    private byte[] sign(
            byte[] payload,
            Date signingTime,
            PrivateKey signingKey,
            X509Certificate signerCert,
            List<X509Certificate> embedded)
            throws Exception {
        return sign(payload, signingTime, signingKey, signerCert, new JcaCertStore(embedded));
    }

    private byte[] sign(
            byte[] payload,
            Date signingTime,
            PrivateKey signingKey,
            X509Certificate signerCert,
            Store<X509CertificateHolder> embedded)
            throws Exception {
        ASN1EncodableVector baseAttrs = new ASN1EncodableVector();
        baseAttrs.add(
                new org.bouncycastle.asn1.cms.Attribute(CMSAttributes.signingTime, new DERSet(new Time(signingTime))));
        CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
        ContentSigner cs = new JcaContentSignerBuilder("SHA256withRSA").build(signingKey);
        gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
                        new JcaDigestCalculatorProviderBuilder().setProvider(BC).build())
                .setSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(new AttributeTable(baseAttrs)))
                .build(cs, signerCert));
        gen.addCertificates(embedded);
        CMSSignedData signed = gen.generate(new CMSProcessableByteArray(payload), true);
        return signed.getEncoded();
    }

    /**
     * A receipt with one SignerInfo per entry of {@code signers}, each signed
     * by that PKI's leaf over the same payload, embedding every signer's
     * chain once. DER sorts the SignerInfo SET, so the order in the receipt
     * is not the order given here.
     */
    static byte[] signReceiptByEach(byte[] payload, List<TestPki> signers) throws Exception {
        CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
        List<X509Certificate> embedded = new ArrayList<X509Certificate>();
        for (TestPki signer : signers) {
            ContentSigner cs = new JcaContentSignerBuilder("SHA256withRSA").build(signer.leafKey);
            gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder()
                            .setProvider(BC)
                            .build())
                    .build(cs, signer.leaf));
            for (X509Certificate certificate : signer.chain) {
                if (!embedded.contains(certificate)) {
                    embedded.add(certificate);
                }
            }
        }
        gen.addCertificates(new JcaCertStore(embedded));
        return gen.generate(new CMSProcessableByteArray(payload), true).getEncoded();
    }

    /**
     * {@code receipt} with one bit flipped in the middle of the signature of
     * each of its first {@code count} SignerInfos (in receipt order): the
     * chain, payload and digest stay genuine, so only the signature check can
     * reject those signers. A mid-signature bit keeps the RSA value below the
     * modulus, so the check returns false rather than erroring out.
     */
    static byte[] corruptSignatures(byte[] receipt, int count) throws Exception {
        byte[] corrupted = receipt.clone();
        int done = 0;
        for (Object signer : new CMSSignedData(receipt).getSignerInfos().getSigners()) {
            if (done++ == count) {
                break;
            }
            byte[] signature = ((org.bouncycastle.cms.SignerInformation) signer).getSignature();
            corrupted[indexOf(corrupted, signature) + signature.length / 2] ^= 0x01;
        }
        return corrupted;
    }

    /** Where {@code needle} first starts in {@code haystack}; throws when it does not occur. */
    static int indexOf(byte[] haystack, byte[] needle) {
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            boolean match = true;
            for (int j = 0; j < needle.length && match; j++) {
                match = haystack[i + j] == needle[j];
            }
            if (match) {
                return i;
            }
        }
        throw new AssertionError("needle not found");
    }

    /**
     * Builds a receipt payload SET for {@link #signReceipt}: {@code
     * receiptType} defaults to {@code ProductionSandbox}, and each entry of
     * {@code inAppSets} (see {@link #inAppPurchase}) becomes an attr-17.
     * Part of the public test-jar API.
     */
    public static byte[] receiptPayload(
            String bundleId,
            String appVersion,
            byte[] opaque,
            byte[] sha1Hash,
            String creationDate,
            List<byte[]> inAppSets)
            throws Exception {
        return receiptPayload("ProductionSandbox", bundleId, appVersion, opaque, sha1Hash, creationDate, inAppSets);
    }

    /** Same, with an explicit receipt_type (attr 0); {@code null} omits the attribute. */
    static byte[] receiptPayload(
            String receiptType,
            String bundleId,
            String appVersion,
            byte[] opaque,
            byte[] sha1Hash,
            String creationDate,
            List<byte[]> inAppSets)
            throws Exception {
        return receiptPayload(receiptType, bundleId, appVersion, opaque, sha1Hash, creationDate, inAppSets, true, null);
    }

    /**
     * Same, with the two knobs the edge-case fixtures need (see
     * {@link PortDivergenceFixtures}). {@code creationDateAttribute == false}
     * omits attribute 12, the receipt creation date, so a verifier judging
     * certificate validity has nothing to anchor on but "current time".
     * {@code extraAttributeType}, when non-null, appends one attribute
     * carrying that type INTEGER — the only way a type above 2^31-1 reaches
     * a parser, since every modelled type is small.
     */
    static byte[] receiptPayload(
            String receiptType,
            String bundleId,
            String appVersion,
            byte[] opaque,
            byte[] sha1Hash,
            String creationDate,
            List<byte[]> inAppSets,
            boolean creationDateAttribute,
            BigInteger extraAttributeType)
            throws Exception {
        return receiptPayload(
                receiptType,
                bundleId,
                appVersion,
                opaque,
                sha1Hash,
                creationDate,
                inAppSets,
                creationDateAttribute,
                extraAttributeType,
                new byte[] {1, 2, 3});
    }

    /**
     * Same again, choosing what the extra attribute carries. The default
     * {@code {1, 2, 3}} is not valid DER for any modelled attribute, so a
     * parser that truncated an oversized type down onto a modelled one would
     * still refuse the receipt and the vector could not tell the two apart.
     * Handing it a well-formed value the truncated type WOULD accept is what
     * makes that difference observable.
     */
    static byte[] receiptPayload(
            String receiptType,
            String bundleId,
            String appVersion,
            byte[] opaque,
            byte[] sha1Hash,
            String creationDate,
            List<byte[]> inAppSets,
            boolean creationDateAttribute,
            BigInteger extraAttributeType,
            byte[] extraAttributeValue)
            throws Exception {
        return receiptPayload(
                receiptType,
                bundleId,
                appVersion,
                opaque,
                sha1Hash,
                creationDate,
                inAppSets,
                creationDateAttribute,
                extraAttributeType,
                extraAttributeValue,
                Collections.<ASN1Encodable>emptyList());
    }

    /**
     * Same again, with arbitrary attributes appended after the in-app
     * purchases — what {@link LargeReceiptFixture} builds the node-floor
     * receipt out of, since the node budget is spent per TLV and an
     * attribute the library does not model still has to be walked and
     * recorded.
     */
    static byte[] receiptPayload(
            String receiptType,
            String bundleId,
            String appVersion,
            byte[] opaque,
            byte[] sha1Hash,
            String creationDate,
            List<byte[]> inAppSets,
            boolean creationDateAttribute,
            BigInteger extraAttributeType,
            byte[] extraAttributeValue,
            List<ASN1Encodable> extraAttributes)
            throws Exception {
        ASN1EncodableVector attrs = new ASN1EncodableVector();
        if (receiptType != null) {
            attrs.add(attr(0, new DERUTF8String(receiptType).getEncoded()));
        }
        attrs.add(attr(2, new DERUTF8String(bundleId).getEncoded()));
        attrs.add(attr(3, new DERUTF8String(appVersion).getEncoded()));
        attrs.add(attr(18, new DERIA5String(creationDate).getEncoded()));
        attrs.add(attr(4, opaque));
        attrs.add(attr(5, sha1Hash));
        if (creationDateAttribute) {
            attrs.add(attr(12, new DERIA5String(creationDate).getEncoded()));
        }
        attrs.add(attr(19, new DERUTF8String("1.0").getEncoded()));
        attrs.add(attr(9999, new byte[] {1, 2, 3})); // an attribute type the decoder keeps raw
        if (extraAttributeType != null) {
            attrs.add(attr(extraAttributeType, extraAttributeValue));
        }
        for (byte[] inApp : inAppSets) {
            attrs.add(attr(17, inApp));
        }
        for (ASN1Encodable extra : extraAttributes) {
            attrs.add(extra);
        }
        return new DERSet(attrs).getEncoded();
    }

    /** One receipt attribute, for a generator assembling its own set. */
    static ASN1Encodable attribute(int type, byte[] valueOctets) {
        return attr(type, valueOctets);
    }

    /**
     * Builds one in-app purchase attribute SET (the value of an attr-17),
     * for {@link #receiptPayload}'s {@code inAppSets}. Part of the public
     * test-jar API.
     */
    public static byte[] inAppPurchase(
            long quantity,
            String productId,
            String transactionId,
            String originalTransactionId,
            String purchaseDate,
            String expiresDate)
            throws Exception {
        return inAppPurchase(
                quantity,
                productId,
                transactionId,
                originalTransactionId,
                purchaseDate,
                expiresDate,
                Collections.<ASN1Encodable>emptyList());
    }

    /**
     * Same, with arbitrary attributes appended after 1711 — how a fixture
     * carries an in-app attribute the six-argument shape does not model, such
     * as 1713 (is_trial_period). Build them with {@link #attribute}.
     */
    static byte[] inAppPurchase(
            long quantity,
            String productId,
            String transactionId,
            String originalTransactionId,
            String purchaseDate,
            String expiresDate,
            List<ASN1Encodable> extraAttributes)
            throws Exception {
        ASN1EncodableVector attrs = new ASN1EncodableVector();
        attrs.add(attr(1701, new ASN1Integer(quantity).getEncoded()));
        attrs.add(attr(1702, new DERUTF8String(productId).getEncoded()));
        attrs.add(attr(1703, new DERUTF8String(transactionId).getEncoded()));
        attrs.add(attr(1705, new DERUTF8String(originalTransactionId).getEncoded()));
        attrs.add(attr(1704, new DERIA5String(purchaseDate).getEncoded()));
        attrs.add(attr(1706, new DERIA5String(purchaseDate).getEncoded()));
        if (expiresDate != null) {
            attrs.add(attr(1708, new DERIA5String(expiresDate).getEncoded()));
        }
        attrs.add(attr(1711, new ASN1Integer(42).getEncoded()));
        for (ASN1Encodable extra : extraAttributes) {
            attrs.add(extra);
        }
        return new DERSet(attrs).getEncoded();
    }

    /** A payload SET holding one raw attribute — for hostile attribute-value tests. */
    static byte[] singleAttributePayload(int type, byte[] valueOctets) throws Exception {
        return new DERSet(attr(type, valueOctets)).getEncoded();
    }

    /** Same, with a type INTEGER too wide for the long the parser bounds it to. */
    static byte[] singleAttributePayload(BigInteger type, byte[] valueOctets) throws Exception {
        return new DERSet(attr(type, valueOctets)).getEncoded();
    }

    /** Xcode-style double wrap: the payload SET inside an extra OCTET STRING. */
    static byte[] doubleWrap(byte[] payload) throws Exception {
        return new DEROctetString(payload).getEncoded();
    }

    /** The device hash a genuine receipt would carry for this GUID: SHA-1 of GUID, opaque value, bundle id. */
    static byte[] deviceHash(byte[] guid, byte[] opaque, String bundleId) throws Exception {
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        sha1.update(guid);
        sha1.update(opaque);
        sha1.update(new DERUTF8String(bundleId).getEncoded());
        return sha1.digest();
    }

    private static ASN1Encodable attr(int type, byte[] valueOctets) {
        return attr(BigInteger.valueOf(type), valueOctets);
    }

    private static ASN1Encodable attr(BigInteger type, byte[] valueOctets) {
        return new DERSequence(
                new ASN1Encodable[] {new ASN1Integer(type), new ASN1Integer(1), new DEROctetString(valueOctets)});
    }

    // --- plumbing --------------------------------------------------------

    private static KeyPair ecKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    private static KeyPair rsaKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    static X509Certificate cert(
            String subject,
            KeyPair subjectKp,
            String issuer,
            PrivateKey issuerKey,
            boolean ca,
            String markerOid,
            Date notBefore,
            Date notAfter,
            String sigAlg)
            throws Exception {
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                new X500Name(issuer),
                BigInteger.valueOf(SERIAL.getAndIncrement()),
                notBefore,
                notAfter,
                new X500Name(subject),
                subjectKp.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        if (markerOid != null) {
            builder.addExtension(new ASN1ObjectIdentifier(markerOid), false, DERNull.INSTANCE);
        }
        ContentSigner cs = new JcaContentSignerBuilder(sigAlg).build(issuerKey);
        return new JcaX509CertificateConverter().getCertificate(builder.build(cs));
    }

    static String b64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    static String b64url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
