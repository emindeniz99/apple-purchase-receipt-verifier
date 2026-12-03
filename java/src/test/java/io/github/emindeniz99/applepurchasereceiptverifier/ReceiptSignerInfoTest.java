package io.github.emindeniz99.applepurchasereceiptverifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.DLSet;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerIdentifier;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSSignedData;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The SignerInfo checks that run after the chain has passed: the signer's key
 * type and digest (neither has an allowlist), and which SignerInfo is looked
 * at. Each receipt here is signed by a certificate that chains to the pinned
 * test root and carries the receipt-signing marker, so the check under test
 * is the only one that can decide the verdict.
 */
class ReceiptSignerInfoTest {

    private static final String BUNDLE = "com.example.app";
    private static final String MARKER_OID = "1.2.840.113635.100.6.11.1";

    private static TestPki pki;
    private static byte[] payload;
    private static Date signedAt;

    @BeforeAll
    static void setUp() throws Exception {
        pki = TestPki.receipt();
        Instant creation = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        signedAt = Date.from(creation);
        payload = TestPki.receiptPayload(
                BUNDLE,
                "1.0",
                new byte[] {1, 2, 3, 4},
                new byte[20],
                creation.toString(),
                Collections.<byte[]>emptyList());
    }

    /**
     * No key-type allowlist: Apple signs receipts with RSA today, but a
     * signer that chains to the pinned root and carries the marker is
     * trusted whatever its key, so a change of key type on Apple's side does
     * not reject genuine receipts.
     */
    @Test
    void aSignerWithAnEcKeyUnderThePinnedRootVerifies() throws Exception {
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair signerKey = ec.generateKeyPair();
        X509Certificate signer = signerUnderTheIntermediate(signerKey);
        ReceiptPayload receipt = verify(signAs(signerKey, "SHA256withECDSA", signer));
        assertEquals(BUNDLE, receipt.bundleId());
    }

    /** No digest allowlist: a digest Apple does not use today verifies when the signature holds. */
    @Test
    void aSha512SignatureUnderThePinnedRootVerifies() throws Exception {
        KeyPair signerKey = rsaKeyPair();
        X509Certificate signer = signerUnderTheIntermediate(signerKey);
        ReceiptPayload receipt = verify(signAs(signerKey, "SHA512withRSA", signer));
        assertEquals(BUNDLE, receipt.bundleId());
    }

    /**
     * Without an allowlist, the signature still has to hold as labelled. A
     * SignerInfo that names SHA-1 as its digest but md5WithRSAEncryption as
     * its signature, with an MD5 signature over its signed attributes, is
     * refused by the CMS verifier because the two disagree.
     */
    @Test
    void aSignatureAlgorithmThatContradictsTheDigestIsAnInvalidSignature() throws Exception {
        KeyPair signerKey = rsaKeyPair();
        X509Certificate signer = signerUnderTheIntermediate(signerKey);
        SignedData signedData = signedData(signAs(signerKey, "SHA1withRSA", signer));
        SignerInfo original = SignerInfo.getInstance(signedData.getSignerInfos().getObjectAt(0));
        Signature md5 = Signature.getInstance("MD5withRSA");
        md5.initSign(signerKey.getPrivate());
        md5.update(original.getAuthenticatedAttributes().getEncoded(ASN1Encoding.DER));
        SignerInfo downgraded = new SignerInfo(
                original.getSID(),
                original.getDigestAlgorithm(),
                original.getAuthenticatedAttributes(),
                new AlgorithmIdentifier(PKCSObjectIdentifiers.md5WithRSAEncryption, DERNull.INSTANCE),
                new DEROctetString(md5.sign()),
                original.getUnauthenticatedAttributes());
        byte[] receipt = withSignerInfos(signedData, new DLSet(downgraded));

        VerificationException e = assertThrows(VerificationException.class, () -> verify(receipt));
        assertEquals(Reason.INVALID_SIGNATURE, e.reason(), e.getMessage());
    }

    /**
     * No SignerInfo at all. A check written as "every signer verifies" is
     * vacuously true over an empty set, which would skip the chain and the
     * signature entirely.
     */
    @Test
    void aReceiptWithNoSignerInfoIsAnInvalidReceiptFormat() throws Exception {
        KeyPair signerKey = rsaKeyPair();
        X509Certificate signer = signerUnderTheIntermediate(signerKey);
        byte[] receipt = withSignerInfos(signedData(signAs(signerKey, "SHA256withRSA", signer)), new DLSet());

        VerificationException e = assertThrows(VerificationException.class, () -> verify(receipt));
        assertEquals(Reason.MALFORMED, e.reason(), e.getMessage());
    }

    private static byte[] withSignerInfos(SignedData original, ASN1Set signerInfos) throws Exception {
        SignedData replaced = new SignedData(
                original.getDigestAlgorithms(),
                original.getEncapContentInfo(),
                original.getCertificates(),
                (ASN1Set) null,
                signerInfos);
        return new ContentInfo(CMSObjectIdentifiers.signedData, replaced).getEncoded();
    }

    /** Control for the two tests above: the same construction with an allowed digest and key verifies. */
    @Test
    void theSameConstructionWithAnRsaKeyAndSha256Verifies() throws Exception {
        KeyPair signerKey = rsaKeyPair();
        X509Certificate signer = signerUnderTheIntermediate(signerKey);
        ReceiptPayload receipt = verify(signAs(signerKey, "SHA256withRSA", signer));
        assertEquals(BUNDLE, receipt.bundleId());
    }

    /**
     * Any SignerInfo that verifies under a pinned chain is enough, in either
     * position: all of them sign the same content, so an extra signer cannot
     * change what Apple signed. Checking only the first would fail this
     * receipt when the stranger came first.
     */
    @Test
    void anyVerifyingSignerInfoIsEnoughInEitherPosition() throws Exception {
        KeyPair genuineKey = rsaKeyPair();
        X509Certificate genuine = signerUnderTheIntermediate(genuineKey);
        KeyPair strangerKey = rsaKeyPair();
        X509Certificate stranger = stranger(strangerKey);
        byte[] fromGenuine = signAs(genuineKey, "SHA256withRSA", genuine);
        byte[] fromStranger = signAs(strangerKey, "SHA256withRSA", stranger);

        assertEquals(
                BUNDLE,
                verify(withSignerInfosInOrder(fromGenuine, fromStranger, stranger))
                        .bundleId());
        assertEquals(
                BUNDLE,
                verify(withSignerInfosInOrder(fromStranger, fromGenuine, genuine))
                        .bundleId());
    }

    /**
     * When no SignerInfo verifies, the first one's failure is the verdict,
     * so a single-signer receipt fails with its
     * one SignerInfo's reason. The DL-ordered SET makes "first" the test's choice.
     */
    @Test
    void whenNoSignerInfoVerifiesTheFirstOnesFailureIsTheVerdict() throws Exception {
        KeyPair genuineKey = rsaKeyPair();
        X509Certificate genuine = signerUnderTheIntermediate(genuineKey);
        KeyPair strangerKey = rsaKeyPair();
        X509Certificate stranger = stranger(strangerKey);
        byte[] brokenGenuine = TestPki.corruptSignatures(signAs(genuineKey, "SHA256withRSA", genuine), 1);
        byte[] fromStranger = signAs(strangerKey, "SHA256withRSA", stranger);

        VerificationException strangerFirst = assertThrows(
                VerificationException.class,
                () -> verify(withSignerInfosInOrder(fromStranger, brokenGenuine, genuine)));
        assertEquals(Reason.UNTRUSTED_CHAIN, strangerFirst.reason(), strangerFirst.getMessage());

        VerificationException genuineFirst = assertThrows(
                VerificationException.class,
                () -> verify(withSignerInfosInOrder(brokenGenuine, fromStranger, stranger)));
        assertEquals(Reason.INVALID_SIGNATURE, genuineFirst.reason(), genuineFirst.getMessage());
    }

    /**
     * A SignerInfo whose algorithm BouncyCastle does not implement fails on
     * its own, and the next one is tried: RFC 4853 has every implementation
     * handle an unimplemented algorithm gracefully, so a second signature in
     * an algorithm we lack cannot reject a receipt the other one proves.
     * Alone, it is an invalid signature, not a malformed receipt.
     */
    @Test
    void aSignerInfoInAnUnimplementedAlgorithmIsSkipped() throws Exception {
        KeyPair signerKey = rsaKeyPair();
        X509Certificate signer = signerUnderTheIntermediate(signerKey);
        SignedData signedData = signedData(signAs(signerKey, "SHA256withRSA", signer));
        SignerInfo genuine = SignerInfo.getInstance(signedData.getSignerInfos().getObjectAt(0));
        SignerInfo unknownDigest = new SignerInfo(
                genuine.getSID(),
                new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.2.3.4")),
                genuine.getAuthenticatedAttributes(),
                genuine.getDigestEncryptionAlgorithm(),
                genuine.getEncryptedDigest(),
                genuine.getUnauthenticatedAttributes());

        assertEquals(
                BUNDLE,
                verify(withSignerInfos(signedData, new DLSet(new ASN1Encodable[] {unknownDigest, genuine})))
                        .bundleId());
        VerificationException alone = assertThrows(
                VerificationException.class, () -> verify(withSignerInfos(signedData, new DLSet(unknownDigest))));
        assertEquals(Reason.INVALID_SIGNATURE, alone.reason(), alone.getMessage());
    }

    /**
     * Signed or unsigned attributes that do not decode fail their own
     * SignerInfo, and the next one is tried (owner, 2026-10-12). The shared
     * cases allow MALFORMED as well, so this pins Java's answer: BouncyCastle
     * reads the attributes only while it verifies.
     */
    @Test
    void aSignerInfoWhoseAttributesDoNotDecodeFailsAlone() throws Exception {
        KeyPair signerKey = rsaKeyPair();
        X509Certificate signer = signerUnderTheIntermediate(signerKey);
        SignedData signedData = signedData(signAs(signerKey, "SHA256withRSA", signer));
        SignerInfo genuine = SignerInfo.getInstance(signedData.getSignerInfos().getObjectAt(0));
        // An INTEGER where Attributes belong, in either attribute field.
        SignerInfo brokenSigned = new SignerInfo(
                genuine.getSID(),
                genuine.getDigestAlgorithm(),
                new DERSet(new ASN1Integer(7)),
                genuine.getDigestEncryptionAlgorithm(),
                genuine.getEncryptedDigest(),
                genuine.getUnauthenticatedAttributes());
        SignerInfo brokenUnsigned = new SignerInfo(
                genuine.getSID(),
                genuine.getDigestAlgorithm(),
                genuine.getAuthenticatedAttributes(),
                genuine.getDigestEncryptionAlgorithm(),
                genuine.getEncryptedDigest(),
                new DERSet(new ASN1Integer(5)));

        for (SignerInfo broken : Arrays.asList(brokenSigned, brokenUnsigned)) {
            assertEquals(
                    BUNDLE,
                    verify(withSignerInfos(signedData, new DLSet(new ASN1Encodable[] {broken, genuine})))
                            .bundleId());
            assertEquals(
                    BUNDLE,
                    verify(withSignerInfos(signedData, new DLSet(new ASN1Encodable[] {genuine, broken})))
                            .bundleId());
        }
    }

    /**
     * A stranger SignerInfo's issuer name is the sender's bytes. One that is
     * not a name (here an attribute of three elements, where the grammar has
     * a type and one value) is read as the BouncyCastle release reads it,
     * and the library adds no check of its own. 1.87 refuses the attribute
     * and the receipt is MALFORMED, as in the core, which decodes no CMS
     * that holds such a name. 1.86, the floor, reads the attribute's first
     * two elements, passes the SignerInfo over as a stranger and verifies
     * the genuine one beside it. The SignerInfos are unsigned, and either
     * way the receipt needs a signature that verifies under a pinned chain
     * (DECISIONS.md R20). The shared case
     * receipt/reject-a-stranger-signer-info-whose-issuer-attribute-has-three-elements
     * holds the same shape on a genuine receipt and allows both answers.
     */
    @Test
    void aStrangerSignerInfoWhoseIssuerIsNotANameIsReadAsTheReleaseReadsIt() throws Exception {
        KeyPair signerKey = rsaKeyPair();
        X509Certificate signer = signerUnderTheIntermediate(signerKey);
        SignedData signedData = signedData(signAs(signerKey, "SHA256withRSA", signer));
        SignerInfo genuine = SignerInfo.getInstance(signedData.getSignerInfos().getObjectAt(0));
        ASN1Encodable threeElementAttribute = new DERSequence(
                new ASN1Encodable[] {new ASN1ObjectIdentifier("2.5.4.3"), new DERUTF8String("x"), new DERUTF8String("y")
                });
        ASN1Encodable oddIssuer = new DERSequence(new DERSet(threeElementAttribute));
        SignerInfo stranger = new SignerInfo(
                new SignerIdentifier(IssuerAndSerialNumber.getInstance(
                        new DERSequence(new ASN1Encodable[] {oddIssuer, new ASN1Integer(7)}))),
                genuine.getDigestAlgorithm(),
                genuine.getAuthenticatedAttributes(),
                genuine.getDigestEncryptionAlgorithm(),
                genuine.getEncryptedDigest(),
                genuine.getUnauthenticatedAttributes());

        for (ASN1Encodable[] order : new ASN1Encodable[][] {{stranger, genuine}, {genuine, stranger}}) {
            if (BouncyCastle.PROVIDER.getVersion() < 1.87) {
                assertEquals(
                        BUNDLE,
                        verify(withSignerInfos(signedData, new DLSet(order))).bundleId());
            } else {
                VerificationException e = assertThrows(
                        VerificationException.class, () -> verify(withSignerInfos(signedData, new DLSet(order))));
                assertEquals(Reason.MALFORMED, e.reason(), e.getMessage());
            }
        }
    }

    private static X509Certificate stranger(KeyPair strangerKey) throws Exception {
        return TestPki.cert(
                "CN=Stranger",
                strangerKey,
                "CN=Stranger",
                strangerKey.getPrivate(),
                false,
                MARKER_OID,
                pki.leaf.getNotBefore(),
                pki.leaf.getNotAfter(),
                "SHA256withRSA");
    }

    private static ReceiptPayload verify(byte[] receipt) throws VerificationException {
        return Checks.receipt(Checks.verifier(pki), receipt);
    }

    private static X509Certificate signerUnderTheIntermediate(KeyPair signerKey) throws Exception {
        return TestPki.cert(
                "CN=Fake Receipt Signing",
                signerKey,
                "CN=Fake WWDR CA",
                pki.intermediateKey,
                false,
                MARKER_OID,
                pki.leaf.getNotBefore(),
                pki.leaf.getNotAfter(),
                "SHA256withRSA");
    }

    private static byte[] signAs(KeyPair signerKey, String sigAlg, X509Certificate signer) throws Exception {
        List<X509CertificateHolder> embedded = new ArrayList<X509CertificateHolder>();
        for (X509Certificate certificate : Arrays.asList(signer, pki.intermediate, pki.root)) {
            embedded.add(new X509CertificateHolder(certificate.getEncoded()));
        }
        return TestPki.signReceiptAs(payload, signedAt, signerKey.getPrivate(), sigAlg, embedded.get(0), embedded);
    }

    /**
     * {@code first}'s SignedData with {@code second}'s SignerInfo appended and
     * {@code extra} added to the certificates. The SET is written in the
     * order given (DL, not DER, which would sort it), so which SignerInfo
     * comes first is the test's choice rather than an accident of encoding.
     */
    private static byte[] withSignerInfosInOrder(byte[] first, byte[] second, X509Certificate extra) throws Exception {
        SignedData a = signedData(first);
        SignedData b = signedData(second);
        ASN1EncodableVector signerInfos = new ASN1EncodableVector();
        signerInfos.add(a.getSignerInfos().getObjectAt(0));
        signerInfos.add(b.getSignerInfos().getObjectAt(0));
        ASN1EncodableVector certificates = new ASN1EncodableVector();
        for (ASN1Encodable certificate : a.getCertificates()) {
            certificates.add(certificate);
        }
        certificates.add(new X509CertificateHolder(extra.getEncoded()).toASN1Structure());
        SignedData combined = new SignedData(
                a.getDigestAlgorithms(),
                a.getEncapContentInfo(),
                new DLSet(certificates),
                (ASN1Set) null,
                new DLSet(signerInfos));
        return new ContentInfo(CMSObjectIdentifiers.signedData, combined).getEncoded();
    }

    private static SignedData signedData(byte[] cms) throws Exception {
        return SignedData.getInstance(new CMSSignedData(cms).toASN1Structure().getContent());
    }

    private static KeyPair rsaKeyPair() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        return rsa.generateKeyPair();
    }
}
