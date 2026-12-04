import java.io.*;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.encodings.PKCS1Encoding;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.prng.DigestRandomGenerator;
import org.bouncycastle.asn1.*;
import java.math.BigInteger;

class MiniTls {
    private InputStream in;
    private OutputStream out;
    private String hostname;
    private DigestRandomGenerator rng;

    private byte[] clientRandom = new byte[32];
    private byte[] serverRandom = new byte[32];
    private byte[] preMasterSecret = new byte[48];
    private byte[] masterSecret;

    private byte[] clientWriteKey, serverWriteKey;
    private byte[] clientWriteMac, serverWriteMac;
    private long clientSeqNum = 0, serverSeqNum = 0;
    private boolean clientEncrypted = false, serverEncrypted = false;

    private SHA256Digest handshakeDigest = new SHA256Digest();

    MiniTls(InputStream in, OutputStream out, String hostname) {
        this.in = in;
        this.out = out;
        this.hostname = hostname;
        rng = new DigestRandomGenerator(new SHA256Digest());
        rng.addSeedMaterial(System.currentTimeMillis());
        rng.addSeedMaterial(Runtime.getRuntime().freeMemory());
    }

    void handshake() throws Exception {
        rng.nextBytes(clientRandom);
        preMasterSecret[0] = 3; preMasterSecret[1] = 3;
        rng.nextBytes(preMasterSecret, 2, 46);

        byte[] clientHello = buildClientHello();
        sendHandshake(1, clientHello);

        RSAKeyParameters serverPubKey = null;
        boolean done = false;
        while (!done) {
            int[] hdr = readRecordHeader();
            int contentType = hdr[0];
            int len = hdr[1];
            byte[] data = readFully(len);

            if (contentType == 22) {
                int off = 0;
                while (off < data.length) {
                    int hsType = data[off] & 0xFF;
                    int hsLen = ((data[off+1] & 0xFF) << 16) |
                                ((data[off+2] & 0xFF) << 8) |
                                (data[off+3] & 0xFF);
                    byte[] hsBody = new byte[hsLen];
                    System.arraycopy(data, off + 4, hsBody, 0, hsLen);
                    handshakeDigest.update(data, off, 4 + hsLen);

                    if (hsType == 2) parseServerHello(hsBody);
                    else if (hsType == 11) serverPubKey = parseCertificateChain(hsBody);
                    else if (hsType == 14) done = true;
                    off += 4 + hsLen;
                }
            } else if (contentType == 21) {
                throw new Exception("TLS alert: " + (data[0] & 0xFF) + "," + (data[1] & 0xFF));
            }
        }

        if (serverPubKey == null) throw new Exception("No server cert/key");

        PKCS1Encoding rsa = new PKCS1Encoding(new RSAEngine());
        java.security.SecureRandom sr = new java.security.SecureRandom();
        sr.setSeed(System.currentTimeMillis());
        sr.setSeed(Runtime.getRuntime().freeMemory());
        rsa.init(true, new ParametersWithRandom(serverPubKey, sr));
        byte[] encrypted = rsa.processBlock(preMasterSecret, 0, preMasterSecret.length);
        byte[] cke = new byte[2 + encrypted.length];
        cke[0] = (byte)(encrypted.length >> 8);
        cke[1] = (byte)(encrypted.length);
        System.arraycopy(encrypted, 0, cke, 2, encrypted.length);
        sendHandshake(16, cke);

        masterSecret = prf(preMasterSecret, "master secret",
            concat(clientRandom, serverRandom), 48);

        byte[] keyBlock = prf(masterSecret, "key expansion",
            concat(serverRandom, clientRandom), 104);
        int pos = 0;
        clientWriteMac = sub(keyBlock, pos, 20); pos += 20;
        serverWriteMac = sub(keyBlock, pos, 20); pos += 20;
        clientWriteKey = sub(keyBlock, pos, 16); pos += 16;
        serverWriteKey = sub(keyBlock, pos, 16); pos += 16;

        sendRecord(20, new byte[] { 1 });
        clientEncrypted = true;

        byte[] hsHash = new byte[32];
        SHA256Digest snap = new SHA256Digest(handshakeDigest);
        snap.doFinal(hsHash, 0);
        byte[] verifyData = prf(masterSecret, "client finished", hsHash, 12);
        sendHandshake(20, verifyData);

        boolean gotFinished = false;
        while (!gotFinished) {
            int[] h = readRecordHeader();
            byte[] d = readFully(h[1]);
            if (h[0] == 20) {
                serverEncrypted = true;
            } else if (h[0] == 22) {
                byte[] plain = serverEncrypted ? decryptRecord(22, d) : d;
                if (plain.length >= 4 && plain[0] == 20) gotFinished = true;
            } else if (h[0] == 21) {
                byte[] alert = serverEncrypted ? decryptRecord(21, d) : d;
                throw new Exception("Server alert: " + (alert[0]&0xFF) + "," + (alert[1]&0xFF));
            }
        }
    }

    void send(byte[] data) throws Exception {
        sendRecord(23, data);
    }

    private boolean closed = false;

    byte[] recvRecord() throws Exception {
        if (closed) return null;
        while (true) {
            int[] h;
            try { h = readRecordHeader(); } catch (Exception e) { closed = true; return null; }
            byte[] d = readFully(h[1]);
            if (h[0] == 23) {
                return serverEncrypted ? decryptRecord(23, d) : d;
            } else if (h[0] == 21) {
                closed = true;
                return null;
            }
        }
    }

    byte[] recv() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] rec;
        while ((rec = recvRecord()) != null) buf.write(rec);
        return buf.toByteArray();
    }

    private void sendRecord(int contentType, byte[] data) throws Exception {
        byte[] payload = clientEncrypted ? encryptRecord(contentType, data) : data;
        byte[] hdr = new byte[5];
        hdr[0] = (byte) contentType;
        hdr[1] = 3; hdr[2] = 3;
        hdr[3] = (byte)(payload.length >> 8);
        hdr[4] = (byte)(payload.length);
        out.write(hdr);
        out.write(payload);
        out.flush();
    }

    private void sendHandshake(int hsType, byte[] body) throws Exception {
        byte[] msg = new byte[4 + body.length];
        msg[0] = (byte) hsType;
        msg[1] = (byte)(body.length >> 16);
        msg[2] = (byte)(body.length >> 8);
        msg[3] = (byte)(body.length);
        System.arraycopy(body, 0, msg, 4, body.length);
        handshakeDigest.update(msg, 0, msg.length);
        sendRecord(22, msg);
    }

    private int[] readRecordHeader() throws Exception {
        byte[] hdr = readFully(5);
        int type = hdr[0] & 0xFF;
        int len = ((hdr[3] & 0xFF) << 8) | (hdr[4] & 0xFF);
        return new int[] { type, len };
    }

    private byte[] encryptRecord(int contentType, byte[] data) throws Exception {
        byte[] macInput = new byte[8 + 1 + 2 + 2 + data.length];
        int p = 0;
        for (int i = 7; i >= 0; i--) macInput[p++] = (byte)(clientSeqNum >> (i*8));
        macInput[p++] = (byte) contentType;
        macInput[p++] = 3; macInput[p++] = 3;
        macInput[p++] = (byte)(data.length >> 8);
        macInput[p++] = (byte)(data.length);
        System.arraycopy(data, 0, macInput, p, data.length);

        HMac hmac = new HMac(new SHA1Digest());
        hmac.init(new KeyParameter(clientWriteMac));
        hmac.update(macInput, 0, macInput.length);
        byte[] mac = new byte[20];
        hmac.doFinal(mac, 0);
        clientSeqNum++;

        byte[] iv = new byte[16];
        rng.nextBytes(iv);

        byte[] unpadded = concat(data, mac);
        int padLen = 16 - (unpadded.length % 16);
        if (padLen == 0) padLen = 16;
        byte[] plaintext = new byte[unpadded.length + padLen];
        System.arraycopy(unpadded, 0, plaintext, 0, unpadded.length);
        byte padByte = (byte)(padLen - 1);
        for (int i = unpadded.length; i < plaintext.length; i++) plaintext[i] = padByte;

        CBCBlockCipher aes = new CBCBlockCipher(new AESEngine());
        aes.init(true, new ParametersWithIV(new KeyParameter(clientWriteKey), iv));
        byte[] ciphertext = new byte[plaintext.length];
        for (int i = 0; i < plaintext.length; i += 16)
            aes.processBlock(plaintext, i, ciphertext, i);

        return concat(iv, ciphertext);
    }

    private byte[] decryptRecord(int contentType, byte[] data) throws Exception {
        if (data.length < 32) throw new Exception("Record too short");
        byte[] iv = sub(data, 0, 16);
        byte[] ciphertext = sub(data, 16, data.length - 16);

        CBCBlockCipher aes = new CBCBlockCipher(new AESEngine());
        aes.init(false, new ParametersWithIV(new KeyParameter(serverWriteKey), iv));
        byte[] plaintext = new byte[ciphertext.length];
        for (int i = 0; i < ciphertext.length; i += 16)
            aes.processBlock(ciphertext, i, plaintext, i);

        int padByte = plaintext[plaintext.length - 1] & 0xFF;
        int contentLen = plaintext.length - 20 - padByte - 1;
        if (contentLen < 0) throw new Exception("Bad padding");

        byte[] content = sub(plaintext, 0, contentLen);
        byte[] recMac = sub(plaintext, contentLen, 20);

        byte[] macInput = new byte[8 + 1 + 2 + 2 + contentLen];
        int p = 0;
        for (int i = 7; i >= 0; i--) macInput[p++] = (byte)(serverSeqNum >> (i*8));
        macInput[p++] = (byte) contentType;
        macInput[p++] = 3; macInput[p++] = 3;
        macInput[p++] = (byte)(contentLen >> 8);
        macInput[p++] = (byte)(contentLen);
        System.arraycopy(content, 0, macInput, p, contentLen);

        HMac hmac = new HMac(new SHA1Digest());
        hmac.init(new KeyParameter(serverWriteMac));
        hmac.update(macInput, 0, macInput.length);
        byte[] expectedMac = new byte[20];
        hmac.doFinal(expectedMac, 0);

        for (int i = 0; i < 20; i++)
            if (recMac[i] != expectedMac[i]) throw new Exception("MAC verify failed");

        serverSeqNum++;
        return content;
    }

    private byte[] buildClientHello() {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.write(3); b.write(3);
        b.write(clientRandom, 0, 32);
        b.write(0); // session ID

        b.write(0); b.write(2); // 1 cipher suite
        b.write(0); b.write(0x2F); // TLS_RSA_WITH_AES_128_CBC_SHA

        b.write(1); b.write(0); // null compression

        if (hostname != null && !isIpAddress(hostname)) {
            byte[] sni = buildSNI(hostname);
            b.write((sni.length >> 8) & 0xFF);
            b.write(sni.length & 0xFF);
            b.write(sni, 0, sni.length);
        }

        return b.toByteArray();
    }

    private byte[] buildSNI(String host) {
        byte[] name = host.getBytes();
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.write(0); b.write(0); // extension type: server_name
        int nameListLen = 2 + 1 + 2 + name.length;
        b.write((nameListLen >> 8) & 0xFF);
        b.write(nameListLen & 0xFF);
        int listPayload = 1 + 2 + name.length;
        b.write((listPayload >> 8) & 0xFF);
        b.write(listPayload & 0xFF);
        b.write(0); // host_name type
        b.write((name.length >> 8) & 0xFF);
        b.write(name.length & 0xFF);
        b.write(name, 0, name.length);
        return b.toByteArray();
    }

    private static boolean isIpAddress(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '.' && (c < '0' || c > '9')) return false;
        }
        return true;
    }

    private void parseServerHello(byte[] data) throws Exception {
        if (data.length < 35) throw new Exception("ServerHello too short");
        System.arraycopy(data, 2, serverRandom, 0, 32);
        int sidLen = data[34] & 0xFF;
        int csOff = 35 + sidLen;
        int cs = ((data[csOff] & 0xFF) << 8) | (data[csOff+1] & 0xFF);
        if (cs != 0x002F) throw new Exception("Server picked suite 0x" + Integer.toHexString(cs)
            + ", need 0x002F");
    }

    private RSAKeyParameters parseCertificateChain(byte[] data) throws Exception {
        int certLen = ((data[3] & 0xFF) << 16) | ((data[4] & 0xFF) << 8) | (data[5] & 0xFF);
        byte[] certDer = sub(data, 6, certLen);
        return extractRsaPublicKey(certDer);
    }

    private RSAKeyParameters extractRsaPublicKey(byte[] der) throws Exception {
        ASN1InputStream ais = new ASN1InputStream(new ByteArrayInputStream(der));
        ASN1Sequence cert = (ASN1Sequence) ais.readObject();
        ASN1Sequence tbs = (ASN1Sequence) cert.getObjectAt(0);
        int pkiIdx = (tbs.getObjectAt(0) instanceof ASN1TaggedObject) ? 6 : 5;
        ASN1Sequence spki = (ASN1Sequence) tbs.getObjectAt(pkiIdx);
        DERBitString bits = (DERBitString) spki.getObjectAt(1);
        ASN1InputStream pkStream = new ASN1InputStream(new ByteArrayInputStream(bits.getBytes()));
        ASN1Sequence rsaKey = (ASN1Sequence) pkStream.readObject();
        BigInteger modulus = ((ASN1Integer) rsaKey.getObjectAt(0)).getValue();
        BigInteger exponent = ((ASN1Integer) rsaKey.getObjectAt(1)).getValue();
        return new RSAKeyParameters(false, modulus, exponent);
    }

    private byte[] prf(byte[] secret, String label, byte[] seed, int length) {
        return phash(secret, concat(label.getBytes(), seed), length);
    }

    private byte[] phash(byte[] secret, byte[] seed, int length) {
        HMac hmac = new HMac(new SHA256Digest());
        hmac.init(new KeyParameter(secret));
        byte[] result = new byte[length];
        int pos = 0;
        byte[] a = seed;
        while (pos < length) {
            hmac.reset();
            hmac.update(a, 0, a.length);
            byte[] aNew = new byte[32];
            hmac.doFinal(aNew, 0);
            a = aNew;

            hmac.reset();
            hmac.update(a, 0, a.length);
            hmac.update(seed, 0, seed.length);
            byte[] block = new byte[32];
            hmac.doFinal(block, 0);

            int toCopy = Math.min(block.length, length - pos);
            System.arraycopy(block, 0, result, pos, toCopy);
            pos += toCopy;
        }
        return result;
    }

    private byte[] readFully(int len) throws Exception {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) throw new Exception("EOF after " + off + "/" + len + " bytes");
            off += n;
        }
        return buf;
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] r = new byte[a.length + b.length];
        System.arraycopy(a, 0, r, 0, a.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    static byte[] sub(byte[] a, int off, int len) {
        byte[] r = new byte[len];
        System.arraycopy(a, off, r, 0, len);
        return r;
    }
}
