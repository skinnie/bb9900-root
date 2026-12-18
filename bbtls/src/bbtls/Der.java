package bbtls;

import java.math.BigInteger;
import org.bouncycastle.crypto.params.RSAKeyParameters;

/**
 * Minimal DER/ASN1 parser for extracting RSA public keys from X.509 certificates.
 * No dependency on BC's ASN1 package (which has CLDC InputStream conflicts).
 */
public class Der {
    private byte[] data;
    private int pos;

    public Der(byte[] data) { this.data = data; this.pos = 0; }
    public Der(byte[] data, int off) { this.data = data; this.pos = off; }

    public int tag() { return data[pos] & 0xFF; }

    /** Read tag, return it. */
    public int readTag() { return data[pos++] & 0xFF; }

    /** Read length field. */
    public int readLength() {
        int b = data[pos++] & 0xFF;
        if (b < 0x80) return b;
        int n = b & 0x7F;
        int len = 0;
        for (int i = 0; i < n; i++) len = (len << 8) | (data[pos++] & 0xFF);
        return len;
    }

    /** Skip tag+length, return content bytes. */
    public byte[] readValue() {
        readTag();
        int len = readLength();
        byte[] v = new byte[len];
        System.arraycopy(data, pos, v, 0, len);
        pos += len;
        return v;
    }

    /** Enter a SEQUENCE (read tag+length, return content length). */
    public int enterSequence() {
        int tag = readTag();
        if ((tag & 0x1F) != 0x10) throw new RuntimeException("Expected SEQUENCE, got 0x" + Integer.toHexString(tag));
        return readLength();
    }

    /** Skip one TLV element. */
    public void skip() {
        readTag();
        int len = readLength();
        pos += len;
    }

    /** Read an INTEGER as BigInteger. */
    public BigInteger readInteger() {
        int tag = readTag();
        if (tag != 0x02) throw new RuntimeException("Expected INTEGER, got 0x" + Integer.toHexString(tag));
        int len = readLength();
        byte[] v = new byte[len];
        System.arraycopy(data, pos, v, 0, len);
        pos += len;
        return new BigInteger(v);
    }

    /** Read a BIT STRING's content bytes (skip the unused-bits byte). */
    public byte[] readBitString() {
        int tag = readTag();
        if (tag != 0x03) throw new RuntimeException("Expected BIT STRING, got 0x" + Integer.toHexString(tag));
        int len = readLength();
        int unused = data[pos] & 0xFF;
        byte[] v = new byte[len - 1];
        System.arraycopy(data, pos + 1, v, 0, len - 1);
        pos += len;
        return v;
    }

    public int position() { return pos; }
    public void seek(int p) { pos = p; }

    /**
     * Extract RSA public key from a DER-encoded X.509 certificate.
     * Navigates: Certificate -> TBSCertificate -> SubjectPublicKeyInfo -> RSA key.
     */
    public static RSAKeyParameters extractRsaKey(byte[] certDer) {
        Der d = new Der(certDer);

        // Certificate SEQUENCE
        d.enterSequence();
        // TBSCertificate SEQUENCE
        int tbsStart = d.pos;
        d.enterSequence();

        // version [0] EXPLICIT (optional)
        if ((d.tag() & 0xE0) == 0xA0) d.skip();
        // serialNumber INTEGER
        d.skip();
        // signature AlgorithmIdentifier SEQUENCE
        d.skip();
        // issuer Name SEQUENCE
        d.skip();
        // validity SEQUENCE
        d.skip();
        // subject Name SEQUENCE
        d.skip();

        // subjectPublicKeyInfo SEQUENCE
        d.enterSequence();
        // algorithm AlgorithmIdentifier SEQUENCE
        d.skip();
        // subjectPublicKey BIT STRING containing RSA public key SEQUENCE
        byte[] keyBits = d.readBitString();

        // Parse RSA public key: SEQUENCE { modulus INTEGER, exponent INTEGER }
        Der k = new Der(keyBits);
        k.enterSequence();
        BigInteger modulus = k.readInteger();
        BigInteger exponent = k.readInteger();

        return new RSAKeyParameters(false, modulus, exponent);
    }
}
