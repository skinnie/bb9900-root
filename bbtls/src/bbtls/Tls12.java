package bbtls;

import java.io.*;
import java.math.BigInteger;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.params.*;

public class Tls12 {
    private static final int CT_CHANGE_CIPHER = 20;
    private static final int CT_ALERT = 21;
    private static final int CT_HANDSHAKE = 22;
    private static final int CT_APPLICATION = 23;
    private static final int HS_CLIENT_HELLO = 1;
    private static final int HS_SERVER_HELLO = 2;
    private static final int HS_CERTIFICATE = 11;
    private static final int HS_SERVER_DONE = 14;
    private static final int HS_CLIENT_KEY_EXCHANGE = 16;
    private static final int HS_FINISHED = 20;

    private InputStream in;
    private OutputStream out;
    private String host;
    private LogCallback logger;

    private byte[] clientRandom = new byte[32];
    private byte[] serverRandom = new byte[32];
    private byte[] masterSecret;
    private byte[] clientWriteMacKey, serverWriteMacKey;
    private byte[] clientWriteKey, serverWriteKey;
    private long clientSeqNum, serverSeqNum;
    private boolean clientEncrypted, serverEncrypted;
    private int macLen = 32;
    private int negotiatedSuite;

    private SHA256Digest hsHash = new SHA256Digest();

    public interface LogCallback { void log(String msg); }

    public Tls12(InputStream in, OutputStream out, String host, LogCallback logger) {
        this.in = in;
        this.out = out;
        this.host = host;
        this.logger = logger;
    }

    private void log(String msg) { if (logger != null) logger.log(msg); }

    public void handshake() throws IOException {
        generateClientRandom();
        log("ClientHello...");
        sendClientHello();
        log("Waiting server...");
        receiveServerMessages();
        log("Suite=0x" + Integer.toHexString(negotiatedSuite) + " keyBits=" + (serverRsaKey != null ? serverRsaKey.getModulus().bitLength() : 0));
        sendClientKeyExchangeAndFinish();
        log("Sent CKE+CCS+Fin, waiting server CCS...");
        receiveServerFinished();
    }

    public void write(byte[] data) throws IOException {
        sendRecord(CT_APPLICATION, data);
    }

    public byte[] read() throws IOException {
        int[] type = new int[1];
        return readRecord(type);
    }

    private void generateClientRandom() {
        long t = System.currentTimeMillis() / 1000;
        clientRandom[0] = (byte)(t >> 24);
        clientRandom[1] = (byte)(t >> 16);
        clientRandom[2] = (byte)(t >> 8);
        clientRandom[3] = (byte)t;
        long seed = t ^ Runtime.getRuntime().freeMemory();
        for (int i = 4; i < 32; i++) {
            seed = seed * 6364136223846793005L + 1442695040888963407L;
            clientRandom[i] = (byte)(seed >> 32);
        }
    }

    private void sendClientHello() throws IOException {
        ByteArrayOutputStream hs = new ByteArrayOutputStream();
        hs.write(3); hs.write(3);
        hs.write(clientRandom);
        hs.write(0);
        // Only offer 0x003C (AES-128-CBC-SHA256) — we hardcode SHA256 MAC
        byte[] ciphers = { 0x00, 0x3C, 0x00, (byte)0xFF };
        writeU16(hs, ciphers.length);
        hs.write(ciphers);
        hs.write(1); hs.write(0);

        ByteArrayOutputStream ext = new ByteArrayOutputStream();
        byte[] hostBytes = toBytes(host);
        ByteArrayOutputStream sni = new ByteArrayOutputStream();
        int nameListLen = 1 + 2 + hostBytes.length;
        writeU16(sni, nameListLen);
        sni.write(0);
        writeU16(sni, hostBytes.length);
        sni.write(hostBytes);
        writeU16(ext, 0);
        writeU16(ext, sni.size());
        ext.write(sni.toByteArray());
        writeU16(ext, 0x000D);
        byte[] sigAlgs = { 0x00, 0x04, 0x04, 0x01, 0x02, 0x01 };
        writeU16(ext, sigAlgs.length);
        ext.write(sigAlgs);

        writeU16(hs, ext.size());
        hs.write(ext.toByteArray());
        sendHandshake(HS_CLIENT_HELLO, hs.toByteArray());
    }

    private RSAKeyParameters serverRsaKey;

    private void receiveServerMessages() throws IOException {
        boolean done = false;
        while (!done) {
            int[] type = new int[1];
            byte[] record = readRecord(type);
            if (type[0] == CT_ALERT) {
                throw new IOException("Alert lv=" + (record[0] & 0xFF) + " desc=" + (record[1] & 0xFF) + " (" + alertName(record[1] & 0xFF) + ")");
            }
            if (type[0] != CT_HANDSHAKE) {
                throw new IOException("Expected hs, got type=" + type[0]);
            }
            int pos = 0;
            while (pos < record.length) {
                int hsType = record[pos] & 0xFF;
                int hsLen = ((record[pos+1] & 0xFF) << 16) | ((record[pos+2] & 0xFF) << 8) | (record[pos+3] & 0xFF);
                hsHash.update(record, pos, 4 + hsLen);
                byte[] hsBody = new byte[hsLen];
                System.arraycopy(record, pos + 4, hsBody, 0, hsLen);
                pos += 4 + hsLen;
                switch (hsType) {
                    case HS_SERVER_HELLO: parseServerHello(hsBody); break;
                    case HS_CERTIFICATE: parseCertificate(hsBody); break;
                    case HS_SERVER_DONE: done = true; break;
                }
            }
        }
    }

    private void parseServerHello(byte[] body) throws IOException {
        if ((body[0] & 0xFF) != 3 || (body[1] & 0xFF) != 3)
            throw new IOException("Not TLS 1.2: " + (body[0]&0xFF) + "." + (body[1]&0xFF));
        System.arraycopy(body, 2, serverRandom, 0, 32);
        int sidLen = body[34] & 0xFF;
        int csOff = 35 + sidLen;
        negotiatedSuite = ((body[csOff] & 0xFF) << 8) | (body[csOff+1] & 0xFF);
        if (negotiatedSuite != 0x003C)
            throw new IOException("Server picked 0x" + Integer.toHexString(negotiatedSuite) + " not 0x003C");
    }

    private void parseCertificate(byte[] body) throws IOException {
        int totalLen = ((body[0]&0xFF)<<16)|((body[1]&0xFF)<<8)|(body[2]&0xFF);
        int certLen = ((body[3]&0xFF)<<16)|((body[4]&0xFF)<<8)|(body[5]&0xFF);
        byte[] certDer = new byte[certLen];
        System.arraycopy(body, 6, certDer, 0, certLen);
        log("Cert " + certLen + "B");
        try {
            serverRsaKey = Der.extractRsaKey(certDer);
        } catch (Exception e) {
            throw new IOException("Cert: " + e.getClass().getName() + " " + e.getMessage());
        }
    }

    private void sendClientKeyExchangeAndFinish() throws IOException {
        if (serverRsaKey == null) throw new IOException("No RSA key");

        byte[] preMaster = new byte[48];
        preMaster[0] = 3; preMaster[1] = 3;
        long seed = System.currentTimeMillis() ^ Runtime.getRuntime().freeMemory() ^ Runtime.getRuntime().totalMemory();
        for (int i = 2; i < 48; i++) {
            seed = seed * 6364136223846793005L + 1442695040888963407L;
            preMaster[i] = (byte)(seed >> 33);
        }

        byte[] encrypted = rsaPkcs1Encrypt(preMaster, serverRsaKey);
        log("RSA enc " + encrypted.length + "B");

        ByteArrayOutputStream cke = new ByteArrayOutputStream();
        writeU16(cke, encrypted.length);
        cke.write(encrypted);
        sendHandshake(HS_CLIENT_KEY_EXCHANGE, cke.toByteArray());
        log("CKE sent");

        deriveKeys(preMaster);

        sendRawRecord(CT_CHANGE_CIPHER, new byte[]{1});
        clientEncrypted = true;
        clientSeqNum = 0;
        log("CCS sent");

        byte[] hsHashBytes = new byte[32];
        SHA256Digest copy = new SHA256Digest(hsHash);
        copy.doFinal(hsHashBytes, 0);
        byte[] verifyData = prf(masterSecret, toBytes("client finished"), hsHashBytes, 12);
        sendHandshake(HS_FINISHED, verifyData);
        log("Finished sent");
    }

    private void receiveServerFinished() throws IOException {
        int[] type = new int[1];
        byte[] data = readRecord(type);
        if (type[0] == CT_ALERT) {
            throw new IOException("Alert lv=" + (data[0] & 0xFF) + " desc=" + (data[1] & 0xFF) + " (" + alertName(data[1] & 0xFF) + ")");
        }
        if (type[0] != CT_CHANGE_CIPHER)
            throw new IOException("Expected CCS, got " + type[0]);
        serverEncrypted = true;
        serverSeqNum = 0;
        log("Server CCS");

        data = readRecord(type);
        if (type[0] == CT_ALERT) {
            throw new IOException("Alert lv=" + (data[0] & 0xFF) + " desc=" + (data[1] & 0xFF) + " (" + alertName(data[1] & 0xFF) + ")");
        }
        if (type[0] != CT_HANDSHAKE)
            throw new IOException("Expected Finished, got " + type[0]);
        if ((data[0] & 0xFF) != HS_FINISHED)
            throw new IOException("Expected Finished(20), got " + (data[0]&0xFF));
        log("Server Finished OK");
    }

    private void deriveKeys(byte[] preMaster) {
        byte[] seed = concat(clientRandom, serverRandom);
        masterSecret = prf(preMaster, toBytes("master secret"), seed, 48);
        byte[] keSeed = concat(serverRandom, clientRandom);
        byte[] keyBlock = prf(masterSecret, toBytes("key expansion"), keSeed, 96);
        clientWriteMacKey = sub(keyBlock, 0, 32);
        serverWriteMacKey = sub(keyBlock, 32, 32);
        clientWriteKey = sub(keyBlock, 64, 16);
        serverWriteKey = sub(keyBlock, 80, 16);
    }

    private byte[] prf(byte[] secret, byte[] label, byte[] seed, int outLen) {
        byte[] ls = concat(label, seed);
        byte[] result = new byte[outLen];
        int pos = 0;
        byte[] a = ls;
        HMac hmac = new HMac(new SHA256Digest());
        hmac.init(new KeyParameter(secret));
        while (pos < outLen) {
            hmac.update(a, 0, a.length);
            byte[] ai = new byte[32];
            hmac.doFinal(ai, 0);
            a = ai;
            hmac.update(a, 0, a.length);
            hmac.update(ls, 0, ls.length);
            byte[] p = new byte[32];
            hmac.doFinal(p, 0);
            int copyLen = Math.min(32, outLen - pos);
            System.arraycopy(p, 0, result, pos, copyLen);
            pos += copyLen;
        }
        return result;
    }

    private void sendHandshake(int type, byte[] body) throws IOException {
        byte[] msg = new byte[4 + body.length];
        msg[0] = (byte)type;
        msg[1] = (byte)(body.length >> 16);
        msg[2] = (byte)(body.length >> 8);
        msg[3] = (byte)body.length;
        System.arraycopy(body, 0, msg, 4, body.length);
        if (type != HS_FINISHED) {
            hsHash.update(msg, 0, msg.length);
        }
        sendRecord(CT_HANDSHAKE, msg);
    }

    private void sendRecord(int contentType, byte[] data) throws IOException {
        if (clientEncrypted) {
            data = encryptRecord(contentType, data, clientWriteMacKey, clientWriteKey, clientSeqNum++);
        }
        sendRawRecord(contentType, data);
    }

    private void sendRawRecord(int contentType, byte[] data) throws IOException {
        byte[] hdr = new byte[5];
        hdr[0] = (byte)contentType;
        hdr[1] = 3; hdr[2] = 3;
        hdr[3] = (byte)(data.length >> 8);
        hdr[4] = (byte)data.length;
        out.write(hdr);
        out.write(data);
        out.flush();
    }

    private byte[] readRecord(int[] outType) throws IOException {
        byte[] hdr = readExact(5);
        outType[0] = hdr[0] & 0xFF;
        int len = ((hdr[3] & 0xFF) << 8) | (hdr[4] & 0xFF);
        if (len > 18432) throw new IOException("Record too large: " + len);
        byte[] data = readExact(len);
        if (serverEncrypted && outType[0] != CT_CHANGE_CIPHER) {
            data = decryptRecord(outType[0], data, serverWriteMacKey, serverWriteKey, serverSeqNum++);
        }
        return data;
    }

    private byte[] encryptRecord(int type, byte[] fragment, byte[] macKey, byte[] encKey, long seqNum) throws IOException {
        byte[] macInput = new byte[8 + 1 + 2 + 2 + fragment.length];
        int p = 0;
        for (int i = 7; i >= 0; i--) macInput[p++] = (byte)(seqNum >> (i*8));
        macInput[p++] = (byte)type;
        macInput[p++] = 3; macInput[p++] = 3;
        macInput[p++] = (byte)(fragment.length >> 8); macInput[p++] = (byte)fragment.length;
        System.arraycopy(fragment, 0, macInput, p, fragment.length);

        HMac hmac = new HMac(new SHA256Digest());
        hmac.init(new KeyParameter(macKey));
        hmac.update(macInput, 0, macInput.length);
        byte[] mac = new byte[macLen];
        hmac.doFinal(mac, 0);

        int contentLen = fragment.length + macLen;
        int padLen = 16 - ((contentLen + 1) % 16);
        if (padLen == 16) padLen = 0;
        byte[] plaintext = new byte[fragment.length + macLen + padLen + 1];
        System.arraycopy(fragment, 0, plaintext, 0, fragment.length);
        System.arraycopy(mac, 0, plaintext, fragment.length, macLen);
        for (int i = 0; i <= padLen; i++) plaintext[fragment.length + macLen + i] = (byte)padLen;

        byte[] iv = new byte[16];
        long s = System.currentTimeMillis() ^ seqNum ^ Runtime.getRuntime().freeMemory();
        for (int i = 0; i < 16; i++) { s = s * 6364136223846793005L + seqNum; iv[i] = (byte)(s >> 33); }

        CBCBlockCipher aes = new CBCBlockCipher(new AESEngine());
        aes.init(true, new ParametersWithIV(new KeyParameter(encKey), iv));
        byte[] ciphertext = new byte[plaintext.length];
        for (int i = 0; i < plaintext.length; i += 16) {
            aes.processBlock(plaintext, i, ciphertext, i);
        }

        byte[] result = new byte[16 + ciphertext.length];
        System.arraycopy(iv, 0, result, 0, 16);
        System.arraycopy(ciphertext, 0, result, 16, ciphertext.length);
        return result;
    }

    private byte[] decryptRecord(int type, byte[] data, byte[] macKey, byte[] encKey, long seqNum) throws IOException {
        if (data.length < 48) throw new IOException("Record too short");
        byte[] iv = sub(data, 0, 16);
        byte[] ciphertext = sub(data, 16, data.length - 16);

        CBCBlockCipher aes = new CBCBlockCipher(new AESEngine());
        aes.init(false, new ParametersWithIV(new KeyParameter(encKey), iv));
        byte[] plaintext = new byte[ciphertext.length];
        for (int i = 0; i < ciphertext.length; i += 16) {
            aes.processBlock(ciphertext, i, plaintext, i);
        }

        int padLen = plaintext[plaintext.length - 1] & 0xFF;
        int contentLen = plaintext.length - padLen - 1 - macLen;
        if (contentLen < 0) throw new IOException("Bad pad");
        byte[] fragment = sub(plaintext, 0, contentLen);

        byte[] macInput = new byte[8 + 1 + 2 + 2 + contentLen];
        int p = 0;
        for (int i = 7; i >= 0; i--) macInput[p++] = (byte)(seqNum >> (i*8));
        macInput[p++] = (byte)type;
        macInput[p++] = 3; macInput[p++] = 3;
        macInput[p++] = (byte)(contentLen >> 8); macInput[p++] = (byte)contentLen;
        System.arraycopy(fragment, 0, macInput, p, contentLen);

        HMac hmac2 = new HMac(new SHA256Digest());
        hmac2.init(new KeyParameter(macKey));
        hmac2.update(macInput, 0, macInput.length);
        byte[] expectedMac = new byte[macLen];
        hmac2.doFinal(expectedMac, 0);

        byte[] actualMac = sub(plaintext, contentLen, macLen);
        for (int i = 0; i < macLen; i++) {
            if (expectedMac[i] != actualMac[i]) throw new IOException("MAC mismatch");
        }
        return fragment;
    }

    private byte[] readExact(int n) throws IOException {
        byte[] buf = new byte[n];
        int off = 0;
        while (off < n) {
            int r = in.read(buf, off, n - off);
            if (r < 0) throw new IOException("EOF at " + off + "/" + n);
            off += r;
        }
        return buf;
    }

    private byte[] rsaPkcs1Encrypt(byte[] data, RSAKeyParameters pubKey) throws IOException {
        int keyLen = (pubKey.getModulus().bitLength() + 7) / 8;
        if (data.length > keyLen - 11) throw new IOException("RSA too long");
        byte[] block = new byte[keyLen];
        block[0] = 0;
        block[1] = 2;
        int padLen = keyLen - data.length - 3;
        long s = System.currentTimeMillis() ^ Runtime.getRuntime().freeMemory();
        for (int i = 0; i < padLen; i++) {
            byte b;
            do {
                s = s * 6364136223846793005L + 1442695040888963407L;
                b = (byte)(s >> 33);
            } while (b == 0);
            block[2 + i] = b;
        }
        block[2 + padLen] = 0;
        System.arraycopy(data, 0, block, 3 + padLen, data.length);
        BigInteger m = new BigInteger(1, block);
        BigInteger c = m.modPow(pubKey.getExponent(), pubKey.getModulus());
        byte[] enc = c.toByteArray();
        if (enc.length > keyLen) {
            byte[] tmp = new byte[keyLen];
            System.arraycopy(enc, enc.length - keyLen, tmp, 0, keyLen);
            enc = tmp;
        } else if (enc.length < keyLen) {
            byte[] tmp = new byte[keyLen];
            System.arraycopy(enc, 0, tmp, keyLen - enc.length, enc.length);
            enc = tmp;
        }
        return enc;
    }

    private static String alertName(int desc) {
        switch (desc) {
            case 0: return "close_notify";
            case 10: return "unexpected_message";
            case 20: return "bad_record_mac";
            case 40: return "handshake_failure";
            case 42: return "bad_certificate";
            case 47: return "illegal_parameter";
            case 48: return "unknown_ca";
            case 50: return "decode_error";
            case 51: return "decrypt_error";
            case 70: return "protocol_version";
            case 71: return "insufficient_security";
            case 80: return "internal_error";
            case 86: return "inappropriate_fallback";
            default: return "unknown(" + desc + ")";
        }
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] c = new byte[a.length + b.length];
        System.arraycopy(a, 0, c, 0, a.length);
        System.arraycopy(b, 0, c, a.length, b.length);
        return c;
    }

    static byte[] sub(byte[] a, int off, int len) {
        byte[] b = new byte[len];
        System.arraycopy(a, off, b, 0, len);
        return b;
    }

    static byte[] toBytes(String s) {
        byte[] b = new byte[s.length()];
        for (int i = 0; i < s.length(); i++) b[i] = (byte)s.charAt(i);
        return b;
    }

    static void writeU16(OutputStream out, int v) throws IOException {
        out.write(v >> 8); out.write(v);
    }
}
