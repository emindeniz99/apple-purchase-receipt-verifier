package io.github.emindeniz99.applepurchasereceiptverifier;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERUTCTime;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.DLSequence;
import org.bouncycastle.asn1.DLSet;
import org.bouncycastle.asn1.DLTaggedObject;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

/**
 * Probe, not a test: what a name attribute of three elements costs when its
 * third element is a tree of nested SETs behind a string value. Copied into
 * the suite's package to run; see this folder's README. The helpers are
 * UnauthenticatedKeyCostTest's, copied so the file stands alone.
 */
class ThirdElementProbeTest {

    private static final int CAP_DER = ReceiptCore.MAX_RECEIPT_BYTES / 4 * 3;
    private static final AlgorithmIdentifier SHA256_WITH_RSA =
            new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);

    @Test
    void probe() throws Exception {
        TestPki pki = TestPki.receipt();
        SignedData genuine = signedData(pki.signReceipt(TestPki.singleAttributePayload(9999, new byte[16])));
        SignerInfo signer = SignerInfo.getInstance(genuine.getSignerInfos().getObjectAt(0));
        ASN1EncodableVector genuineBag = new ASN1EncodableVector();
        for (int i = 0; i < genuine.getCertificates().size(); i++) {
            genuineBag.add(genuine.getCertificates().getObjectAt(i));
        }

        // The baseline: the genuine receipt and one bag entry of the same
        // size whose name holds the nested SETs as the CN's one value, which
        // the screen has always passed over.
        ASN1EncodableVector plain = copy(genuineBag);
        plain.add(certificateShaped(
                subject(pki.root),
                new DLSequence(new DLSet(
                        new DLSequence(new ASN1Encodable[] {BCStyle.CN, nestedSets(30, CAP_DER - 16384)}))),
                key(pki.leaf)));
        run("bag-cert-subject-two-elements", pki, receipt(genuine, new DLSet(plain), genuine.getSignerInfos()));

        ASN1EncodableVector subjectBag = copy(genuineBag);
        subjectBag.add(certificateShaped(subject(pki.root), hiding(CAP_DER - 16384), key(pki.leaf)));
        run("bag-cert-subject-three-elements", pki, receipt(genuine, new DLSet(subjectBag), genuine.getSignerInfos()));

        ASN1EncodableVector issuerBag = copy(genuineBag);
        issuerBag.add(certificateShaped(hiding(CAP_DER - 16384), subject(pki.leaf), key(pki.leaf)));
        run("bag-cert-issuer-three-elements", pki, receipt(genuine, new DLSet(issuerBag), genuine.getSignerInfos()));

        // A SignerInfo naming that issuer and a serial ten bag certificates
        // share, alone and ahead of the genuine one.
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair attacker = generator.generateKeyPair();
        BigInteger serial = BigInteger.valueOf(4242);
        X509CertificateHolder named = new X509v3CertificateBuilder(
                        new X500Name("CN=x"),
                        serial,
                        Date.from(Instant.now().minus(1, ChronoUnit.DAYS)),
                        Date.from(Instant.now().plus(365, ChronoUnit.DAYS)),
                        new X500Name("CN=Signer"),
                        SubjectPublicKeyInfo.getInstance(attacker.getPublic().getEncoded()))
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(attacker.getPrivate()));
        ASN1EncodableVector strangers = new ASN1EncodableVector();
        for (int i = 0; i < ReceiptCertificates.MAX_EMBEDDED_CERTIFICATES; i++) {
            strangers.add(named.toASN1Structure());
        }
        DLSequence naming = new DLSequence(new ASN1Encodable[] {
            new ASN1Integer(1),
            new DLSequence(new ASN1Encodable[] {hiding(CAP_DER - 32768), new ASN1Integer(serial)}),
            signer.getDigestAlgorithm(),
            new DLTaggedObject(false, 0, signer.getAuthenticatedAttributes()),
            signer.getDigestEncryptionAlgorithm(),
            signer.getEncryptedDigest()
        });
        run("signer-id-issuer-alone", pki, receipt(genuine, new DLSet(strangers), new DLSet(naming)));
        run(
                "signer-id-issuer-then-genuine",
                pki,
                receipt(genuine, new DLSet(genuineBag), new DLSet(new ASN1Encodable[] {naming, signer})));
    }

    private static void run(String label, TestPki pki, byte[] receipt) {
        for (int i = 0; i < 3; i++) {
            long start = System.nanoTime();
            String verdict;
            try {
                Checks.receipt(Checks.verifier(pki), receipt);
                verdict = "ok";
            } catch (VerificationException e) {
                verdict = e.reason() + ": " + e.getMessage();
            }
            System.out.println("PROBE bc=" + BouncyCastle.PROVIDER.getVersion() + " " + label + " call=" + i + " ms="
                    + (System.nanoTime() - start) / 1_000_000 + " -> " + verdict);
        }
    }

    /** A name of one CN attribute of three elements: the type, the string "x" and nested SETs of about {@code bytes}. */
    private static DLSequence hiding(int bytes) throws Exception {
        return new DLSequence(new DLSet(
                new DLSequence(new ASN1Encodable[] {BCStyle.CN, new DERUTF8String("x"), nestedSets(30, bytes)})));
    }

    private static ASN1EncodableVector copy(ASN1EncodableVector from) {
        ASN1EncodableVector to = new ASN1EncodableVector();
        for (int i = 0; i < from.size(); i++) {
            to.add(from.get(i));
        }
        return to;
    }

    private static DLSequence certificateShaped(ASN1Encodable issuer, ASN1Encodable subject, ASN1Encodable key) {
        long now = System.currentTimeMillis();
        ASN1EncodableVector tbs = new ASN1EncodableVector();
        tbs.add(new DLTaggedObject(true, 0, new ASN1Integer(2)));
        tbs.add(new ASN1Integer(4242));
        tbs.add(SHA256_WITH_RSA);
        tbs.add(issuer);
        tbs.add(new DLSequence(new ASN1Encodable[] {
            new DERUTCTime(new Date(now - 86_400_000L)), new DERUTCTime(new Date(now + 86_400_000L))
        }));
        tbs.add(subject);
        tbs.add(key);
        return new DLSequence(
                new ASN1Encodable[] {new DLSequence(tbs), SHA256_WITH_RSA, new DERBitString(new byte[256])});
    }

    private static DLSequence nestedSets(int depth, int bytes) throws Exception {
        ASN1Encodable chain = new ASN1Integer(7);
        for (int i = 0; i < depth; i++) {
            chain = new DLSet(new ASN1Encodable[] {chain, new ASN1Integer(1)});
        }
        int chainBytes = chain.toASN1Primitive().getEncoded(ASN1Encoding.DL).length;
        ASN1EncodableVector chains = new ASN1EncodableVector();
        for (int i = 0; i < bytes / chainBytes; i++) {
            chains.add(chain);
        }
        return new DLSequence(chains);
    }

    private static SignedData signedData(byte[] receipt) {
        return SignedData.getInstance(ContentInfo.getInstance(receipt).getContent());
    }

    private static byte[] receipt(SignedData genuine, ASN1Set certificates, ASN1Set signerInfos) throws Exception {
        DLSequence signedData = new DLSequence(new ASN1Encodable[] {
            new ASN1Integer(1),
            genuine.getDigestAlgorithms(),
            genuine.getEncapContentInfo(),
            new DLTaggedObject(false, 0, certificates),
            signerInfos
        });
        return new DLSequence(
                        new ASN1Encodable[] {CMSObjectIdentifiers.signedData, new DLTaggedObject(true, 0, signedData)})
                .getEncoded(ASN1Encoding.DL);
    }

    private static X500Name subject(java.security.cert.X509Certificate certificate) {
        return X500Name.getInstance(certificate.getSubjectX500Principal().getEncoded());
    }

    private static SubjectPublicKeyInfo key(java.security.cert.X509Certificate certificate) {
        return SubjectPublicKeyInfo.getInstance(certificate.getPublicKey().getEncoded());
    }
}
