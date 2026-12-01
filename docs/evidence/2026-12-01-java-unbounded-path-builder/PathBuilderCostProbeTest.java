package io.github.emindeniz99.applepurchasereceiptverifier;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertStore;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.Test;

/**
 * What BouncyCastle's path builder costs with no maxPathLength, against
 * the JDK's default of 5, on the two shapes that matter once the length is
 * unbounded (2026-12-01):
 *
 * <ul>
 *   <li>chain-N: a signer N certificates below the root, every CA with its
 *       own name and key, the root left out of the bag. Ten is the most the
 *       ten-certificate cap admits.</li>
 *   <li>mesh-N: N CAs that all carry one subject name. The first is issued
 *       by the root and issues the other N-1; the last one has expired and
 *       is the only one whose key signs the signer. The top-down walk
 *       accepts all of them (it checks names and signatures, not dates),
 *       no path validates, and the builder, which matches issuers by name
 *       only, tries every ordering it is allowed to before it gives up.
 *       Only the holder of a CA key under a pinned root can build this.</li>
 * </ul>
 *
 * Each row prints the library's verdict and time, then the builder alone
 * over the same certificates with maxPathLength 5 and with -1.
 */
class PathBuilderCostProbeTest {

    private static final String WWDR = "1.2.840.113635.100.6.2.1";
    private static final String SIGNING = "1.2.840.113635.100.6.11.1";
    private static final String SHA256_RSA = "SHA256withRSA";

    private final Date notBefore = new Date(System.currentTimeMillis() - 86_400_000L);
    private final Date notAfter = new Date(System.currentTimeMillis() + 365L * 86_400_000L);
    private final Date expired = new Date(System.currentTimeMillis() - 3_600_000L);

    @Test
    void probe() throws Exception {
        System.out.println("PROBE bcprov " + BouncyCastle.PROVIDER.getVersion() + ", java "
                + System.getProperty("java.version"));
        for (int n : new int[] {7, 8, 9, 10}) {
            chain(n);
        }
        for (int n : new int[] {3, 5, 7, 8, 9}) {
            mesh(n);
        }
    }

    /**
     * The cross-signed mesh of rejectsCrossSignedCertificateMeshWithoutWalkingIt:
     * pairs of same-named, same-keyed CAs in layers, under a key that is not
     * embedded. No pinned root vouches for any of it. The certificate cap
     * refuses these receipts on the count; the note's figures for them were
     * taken with ReceiptCertificates.MAX_EMBEDDED_CERTIFICATES raised to 100
     * in a scratch edit, to see what is left when the cap is not there.
     */
    @Test
    void unvouchedMesh() throws Exception {
        TestPki pki = TestPki.receipt();
        Verifier verifier = Checks.verifier(pki);
        String created = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
        byte[] payload = TestPki.receiptPayload(
                "com.example.app", "1", new byte[] {1}, new byte[20], created, Collections.<byte[]>emptyList());
        for (int layers : new int[] {14, 18, 22}) {
            String receipt = Base64.getEncoder().encodeToString(pki.signReceiptWithCrossSignedMesh(payload, layers, 2));
            long best = Long.MAX_VALUE;
            String verdict = "";
            for (int i = 0; i < 20; i++) {
                long start = System.nanoTime();
                VerificationResult<ReceiptPayload> result = verifier.verifyReceipt(receipt);
                best = Math.min(best, System.nanoTime() - start);
                verdict = result.verified() ? "ok" : result.failure().reason() + ": " + result.failure().message();
            }
            System.out.println("PROBE unvouched-mesh layers=" + layers + " certificates=" + (2 * layers + 1) + " -> "
                    + verdict + ", best of 20: " + best / 1000 + " us");
        }
    }

    private void chain(int below) throws Exception {
        KeyPair rootKeys = rsa();
        X509Certificate root = TestPki.cert(
                "CN=Probe Root", rootKeys, "CN=Probe Root", rootKeys.getPrivate(), true, null, notBefore, notAfter,
                SHA256_RSA);
        List<X509Certificate> bag = new ArrayList<>();
        String issuer = "CN=Probe Root";
        PrivateKey issuerKey = rootKeys.getPrivate();
        for (int i = 1; i < below; i++) {
            KeyPair keys = rsa();
            bag.add(TestPki.cert(
                    "CN=Probe CA " + i, keys, issuer, issuerKey, true, WWDR, notBefore, notAfter, SHA256_RSA));
            issuer = "CN=Probe CA " + i;
            issuerKey = keys.getPrivate();
        }
        KeyPair signerKeys = rsa();
        X509Certificate signer = TestPki.cert(
                "CN=Probe Signer", signerKeys, issuer, issuerKey, false, SIGNING, notBefore, notAfter, SHA256_RSA);
        bag.add(0, signer);
        report("chain-" + below, root, signer, signerKeys.getPrivate(), bag);
    }

    private void mesh(int cas) throws Exception {
        KeyPair rootKeys = rsa();
        X509Certificate root = TestPki.cert(
                "CN=Probe Root", rootKeys, "CN=Probe Root", rootKeys.getPrivate(), true, null, notBefore, notAfter,
                SHA256_RSA);
        List<X509Certificate> bag = new ArrayList<>();
        KeyPair first = rsa();
        bag.add(TestPki.cert(
                "CN=Probe Mesh", first, "CN=Probe Root", rootKeys.getPrivate(), true, WWDR, notBefore, notAfter,
                SHA256_RSA));
        KeyPair last = first;
        for (int i = 2; i <= cas; i++) {
            last = rsa();
            // The last CA is the signer's only issuer and has expired.
            bag.add(TestPki.cert(
                    "CN=Probe Mesh", last, "CN=Probe Mesh", first.getPrivate(), true, WWDR, notBefore,
                    i == cas ? expired : notAfter, SHA256_RSA));
        }
        KeyPair signerKeys = rsa();
        X509Certificate signer = TestPki.cert(
                "CN=Probe Signer", signerKeys, "CN=Probe Mesh", last.getPrivate(), false, SIGNING, notBefore,
                notAfter, SHA256_RSA);
        bag.add(0, signer);
        report("mesh-" + cas, root, signer, signerKeys.getPrivate(), bag);
    }

    private void report(
            String shape, X509Certificate root, X509Certificate signer, PrivateKey signerKey, List<X509Certificate> bag)
            throws Exception {
        String created = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
        byte[] payload = TestPki.receiptPayload(
                "com.example.app", "1", new byte[] {1}, new byte[20], created, Collections.<byte[]>emptyList());
        String receipt = Base64.getEncoder().encodeToString(sign(payload, signerKey, signer, bag));
        Verifier verifier = Checks.verifier(root);
        long start = System.nanoTime();
        VerificationResult<ReceiptPayload> result = verifier.verifyReceipt(receipt);
        long libraryMs = (System.nanoTime() - start) / 1_000_000;
        String verdict = result.verified() ? "ok" : String.valueOf(result.failure().reason());
        System.out.println("PROBE " + shape + " bag=" + bag.size() + " library: " + verdict + " in " + libraryMs
                + " ms; builder maxPathLength 5: " + builder(root, signer, bag, 5) + "; builder maxPathLength -1: "
                + builder(root, signer, bag, -1));
    }

    /** The builder as ReceiptCore.validateChain calls it, with {@code maxPathLength} set. */
    private static String builder(X509Certificate root, X509Certificate signer, List<X509Certificate> bag, int max)
            throws Exception {
        X509CertSelector target = new X509CertSelector();
        target.setCertificate(signer);
        PKIXBuilderParameters params =
                new PKIXBuilderParameters(Collections.singleton(new TrustAnchor(root, null)), target);
        params.addCertStore(
                CertStore.getInstance("Collection", new CollectionCertStoreParameters(bag), BouncyCastle.PROVIDER));
        params.setRevocationEnabled(false);
        params.setDate(new Date());
        params.setMaxPathLength(max);
        params.addCertPathChecker(AppleTrust.HANDLED_CRITICAL_EXTENSIONS);
        long start = System.nanoTime();
        String answer;
        try {
            answer = "path of "
                    + CertPathBuilder.getInstance("PKIX", BouncyCastle.PROVIDER)
                            .build(params)
                            .getCertPath()
                            .getCertificates()
                            .size();
        } catch (Exception e) {
            answer = "no path";
        }
        return answer + " in " + (System.nanoTime() - start) / 1_000_000 + " ms";
    }

    private static byte[] sign(byte[] payload, PrivateKey key, X509Certificate signer, List<X509Certificate> bag)
            throws Exception {
        ASN1EncodableVector attributes = new ASN1EncodableVector();
        attributes.add(
                new org.bouncycastle.asn1.cms.Attribute(CMSAttributes.signingTime, new DERSet(new Time(new Date()))));
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
                        new JcaDigestCalculatorProviderBuilder().build())
                .setSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(new AttributeTable(attributes)))
                .build(new JcaContentSignerBuilder(SHA256_RSA).build(key), signer));
        generator.addCertificates(new JcaCertStore(bag));
        return generator.generate(new CMSProcessableByteArray(payload), true).getEncoded();
    }

    private static KeyPair rsa() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }
}
