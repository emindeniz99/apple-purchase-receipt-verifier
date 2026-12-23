import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x509.Time;

public class TimeProbe {
    static byte[] tlv(int tag, String s) {
        byte[] c = s.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] out = new byte[c.length + 2];
        out[0] = (byte) tag; out[1] = (byte) c.length;
        System.arraycopy(c, 0, out, 2, c.length);
        return out;
    }
    static void probe(String label, int tag, String text) {
        StringBuilder sb = new StringBuilder(label + " " + text + ": ");
        try {
            ASN1Primitive p = ASN1Primitive.fromByteArray(tlv(tag, text));
            sb.append("read ok (").append(p.getClass().getSimpleName()).append("); ");
            try {
                Time t = Time.getInstance(p);
                sb.append("Time ok; ");
                try { sb.append("getDate=").append(t.getDate().toInstant()); }
                catch (Throwable e) { sb.append("getDate throws ").append(e.getClass().getSimpleName()).append(": ").append(e.getMessage()); }
            } catch (Throwable e) { sb.append("Time.getInstance throws ").append(e.getClass().getSimpleName()).append(": ").append(e.getMessage()); }
        } catch (Throwable e) { sb.append("fromByteArray throws ").append(e.getClass().getSimpleName()).append(": ").append(e.getMessage()); }
        System.out.println(sb);
    }
    public static void main(String[] a) throws Exception {
        System.out.println(new org.bouncycastle.jce.provider.BouncyCastleProvider().getInfo());
        probe("UTCTime", 0x17, "260228000000Z");
        probe("UTCTime", 0x17, "260230000000Z");
        probe("UTCTime", 0x17, "261301000000Z");
        probe("UTCTime", 0x17, "260228250000Z");
        probe("UTCTime", 0x17, "260228006100Z");
        probe("GeneralizedTime", 0x18, "20260230000000Z");
        probe("GeneralizedTime", 0x18, "20260431000000Z");
        probe("GeneralizedTime", 0x18, "20260228000000.5Z");
        probe("UTCTime", 0x17, "2602300000Z");
        probe("UTCTime", 0x17, "260228000000+0000");
        // inside a SEQUENCE, as a list holds it
        byte[] inner = tlv(0x17, "260230000000Z");
        byte[] seq = new byte[inner.length + 2]; seq[0] = 0x30; seq[1] = (byte) inner.length; System.arraycopy(inner, 0, seq, 2, inner.length);
        try { ASN1Sequence s = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(seq)); System.out.println("in a SEQUENCE: read ok, element " + s.getObjectAt(0).getClass().getSimpleName()); }
        catch (Throwable e) { System.out.println("in a SEQUENCE: throws " + e.getClass().getSimpleName() + ": " + e.getMessage()); }
    }
}
