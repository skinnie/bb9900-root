import java.io.*;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.crypto.prng.DigestRandomGenerator;
import java.security.SecureRandom;

/**
 * TLS 1.3 client: TLS_AES_128_GCM_SHA256 (0x1301) with X25519 key exchange.
 * RFC 8446 minimal implementation — just enough for a single request/response.
 */
class MiniTls13 {
    private InputStream in;
    private OutputStream out;
    private String hostname;

    // handshake state
    private byte[] clientRandom = new byte[32];
    private X25519PrivateKeyParameters privKey;
    private byte[] clientPubKey = new byte[32];
    private byte[] sharedSecret = new byte[32];

    // transcript hash — accumulates all handshake messages
    private SHA256Digest transcript = new SHA256Digest();

    // handshake traffic keys
    private byte[] hsClientKey, hsServerKey;
    private byte[] hsClientIv, hsServerIv;
    private long hsClientSeq = 0, hsServerSeq = 0;

    // application traffic keys
    private byte[] appClientKey, appServerKey;
    private byte[] appClientIv, appServerIv;
    private long appClientSeq = 0, appServerSeq = 0;

    private boolean hsEncrypted = false;
    private boolean appEncrypted = false;

    MiniTls13(InputStream in, OutputStream out, String hostname) {
        this.in = in;
        this.out = out;
        this.hostname = hostname;
    }

    void handshake() throws Exception {
        SecureRandom sr = new SecureRandom();
        sr.setSeed(System.currentTimeMillis());
        sr.setSeed(Runtime.getRuntime().freeMemory());

        // generate X25519 keypair
        privKey = new X25519PrivateKeyParameters(sr);
        X25519PublicKeyParameters pubKey = privKey.generatePublicKey();
        pubKey.encode(clientPubKey, 0);

        sr.nextBytes(clientRandom);

        // 1. ClientHello
        byte[] clientHello = buildClientHello();
        sendHandshakeRecord(clientHello);

        // 2. Read ServerHello (plaintext)
        byte[] serverHello = readHandshakeRecord();
        if ((serverHello[0] & 0xFF) != 2) throw new Exception("Expected ServerHello, got " + (serverHello[0] & 0xFF));
        parseServerHello(serverHello);

        // derive handshake keys from shared secret + transcript
        byte[] earlySecret = hkdfExtract(new byte[32], new byte[32]);
        byte[] derivedSecret = deriveSecret(earlySecret, "derived", emptyHash());
        byte[] handshakeSecret = hkdfExtract(derivedSecret, sharedSecret);

        byte[] chsTraffic = deriveSecret(handshakeSecret, "c hs traffic", transcriptHash());
        byte[] shsTraffic = deriveSecret(handshakeSecret, "s hs traffic", transcriptHash());

        hsClientKey = hkdfExpandLabel(chsTraffic, "key", new byte[0], 16);
        hsClientIv = hkdfExpandLabel(chsTraffic, "iv", new byte[0], 12);
        hsServerKey = hkdfExpandLabel(shsTraffic, "key", new byte[0], 16);
        hsServerIv = hkdfExpandLabel(shsTraffic, "iv", new byte[0], 12);

        hsEncrypted = true;

        // 3. Read server encrypted handshake messages
        // (EncryptedExtensions, Certificate, CertificateVerify, Finished)
        byte[] serverFinishedData = null;
        boolean gotFinished = false;
        while (!gotFinished) {
            byte[] record = readEncryptedRecord();
            // strip trailing zeros then last byte = inner content type
            int end = record.length - 1;
            while (end > 0 && record[end] == 0) end--;
            int contentType = record[end] & 0xFF;
            byte[] payload = new byte[end];
            System.arraycopy(record, 0, payload, 0, end);

            if (contentType == 22) { // handshake
                int off = 0;
                while (off < payload.length) {
                    int hsType = payload[off] & 0xFF;
                    int hsLen = ((payload[off+1] & 0xFF) << 16)
                              | ((payload[off+2] & 0xFF) << 8)
                              | (payload[off+3] & 0xFF);

                    if (hsType == 20) { // Finished
                        // snapshot transcript BEFORE adding server Finished
                        preFinishedTranscript = new SHA256Digest(transcript);
                        transcript.update(payload, off, 4 + hsLen);
                        serverFinishedData = new byte[hsLen];
                        System.arraycopy(payload, off + 4, serverFinishedData, 0, hsLen);
                        gotFinished = true;
                    } else {
                        transcript.update(payload, off, 4 + hsLen);
                    }
                    off += 4 + hsLen;
                }
            } else if (contentType == 21) {
                throw new Exception("Server alert in hs: " + (payload.length > 1
                    ? ((payload[0]&0xFF) + "," + (payload[1]&0xFF)) : "?"));
            }
        }

        // 4. Verify server Finished
        byte[] preFinishedHash = new byte[32];
        preFinishedTranscript.doFinal(preFinishedHash, 0);
        byte[] serverFinishKey = hkdfExpandLabel(shsTraffic, "finished", new byte[0], 32);
        byte[] expectedFinish = hmacSha256(serverFinishKey, preFinishedHash);
        for (int i = 0; i < 32; i++) {
            if (serverFinishedData[i] != expectedFinish[i])
                throw new Exception("Server Finished verify failed");
        }

        // 5. Derive application keys (using transcript AFTER server Finished)
        byte[] derivedHS = deriveSecret(handshakeSecret, "derived", emptyHash());
        byte[] masterSecret = hkdfExtract(derivedHS, new byte[32]);

        // snapshot transcript for client finished (includes server finished)
        byte[] tsHash = transcriptHash();

        byte[] cAppTraffic = deriveSecret(masterSecret, "c ap traffic", tsHash);
        byte[] sAppTraffic = deriveSecret(masterSecret, "s ap traffic", tsHash);

        appClientKey = hkdfExpandLabel(cAppTraffic, "key", new byte[0], 16);
        appClientIv = hkdfExpandLabel(cAppTraffic, "iv", new byte[0], 12);
        appServerKey = hkdfExpandLabel(sAppTraffic, "key", new byte[0], 16);
        appServerIv = hkdfExpandLabel(sAppTraffic, "iv", new byte[0], 12);

        // 6. Send client Finished
        byte[] clientFinishKey = hkdfExpandLabel(chsTraffic, "finished", new byte[0], 32);
        byte[] clientFinishVerify = hmacSha256(clientFinishKey, tsHash);
        byte[] finishedMsg = new byte[4 + clientFinishVerify.length];
        finishedMsg[0] = 20; // Finished
        finishedMsg[1] = 0;
        finishedMsg[2] = 0;
        finishedMsg[3] = (byte) clientFinishVerify.length;
        System.arraycopy(clientFinishVerify, 0, finishedMsg, 4, clientFinishVerify.length);
        sendEncryptedHandshake(finishedMsg);

        appEncrypted = true;
    }

    void send(byte[] data) throws Exception {
        // application data: encrypt with app keys, inner content type 23
        byte[] inner = new byte[data.length + 1];
        System.arraycopy(data, 0, inner, 0, data.length);
        inner[data.length] = 23; // application_data content type
        byte[] encrypted = gcmEncrypt(appClientKey, appClientIv, appClientSeq++, inner);
        writeRecord(23, encrypted);
    }

    private boolean closed = false;

    byte[] recvRecord() throws Exception {
        if (closed) return null;
        while (true) {
            int[] hdr;
            try { hdr = readRecordHeader(); } catch (Exception e) { closed = true; return null; }
            byte[] data = readFully(hdr[1]);

            if (hdr[0] == 23) {
                byte[] decrypted = gcmDecrypt(appServerKey, appServerIv, appServerSeq++, data);
                int end = decrypted.length - 1;
                while (end > 0 && decrypted[end] == 0) end--;
                int innerType = decrypted[end] & 0xFF;
                if (innerType == 23) {
                    byte[] result = new byte[end];
                    System.arraycopy(decrypted, 0, result, 0, end);
                    return result;
                } else if (innerType == 21) {
                    closed = true;
                    return null;
                }
            } else if (hdr[0] == 21) {
                closed = true;
                return null;
            }
        }
    }

    byte[] recv() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] chunk;
        while ((chunk = recvRecord()) != null) {
            buf.write(chunk, 0, chunk.length);
        }
        return buf.toByteArray();
    }

    // ---- Record I/O ----

    private void writeRecord(int type, byte[] data) throws Exception {
        byte[] hdr = new byte[5];
        hdr[0] = (byte) type;
        hdr[1] = 3; hdr[2] = 3; // legacy version TLS 1.2
        hdr[3] = (byte)(data.length >> 8);
        hdr[4] = (byte)(data.length);
        out.write(hdr);
        out.write(data);
        out.flush();
    }

    private void sendHandshakeRecord(byte[] msg) throws Exception {
        // add to transcript
        transcript.update(msg, 0, msg.length);
        writeRecord(22, msg);
    }

    private byte[] readHandshakeRecord() throws Exception {
        int[] hdr = readRecordHeader();
        byte[] data = readFully(hdr[1]);
        if (hdr[0] == 21) throw new Exception("TLS alert: " + (data[0]&0xFF) + "," + (data[1]&0xFF));
        if (hdr[0] != 22) throw new Exception("Expected handshake record, got type " + hdr[0]);
        transcript.update(data, 0, data.length);
        return data;
    }

    private byte[] readEncryptedRecord() throws Exception {
        while (true) {
            int[] hdr = readRecordHeader();
            byte[] data = readFully(hdr[1]);
            if (hdr[0] == 20) continue; // skip middlebox compat ChangeCipherSpec
            if (hdr[0] == 21) throw new Exception("Alert: " + (data[0]&0xFF) + "," + (data[1]&0xFF));
            // decrypt with handshake server keys
            return gcmDecrypt(hsServerKey, hsServerIv, hsServerSeq++, data);
        }
    }

    private void sendEncryptedHandshake(byte[] msg) throws Exception {
        byte[] inner = new byte[msg.length + 1];
        System.arraycopy(msg, 0, inner, 0, msg.length);
        inner[msg.length] = 22; // handshake content type
        byte[] encrypted = gcmEncrypt(hsClientKey, hsClientIv, hsClientSeq++, inner);
        writeRecord(23, encrypted); // outer type is application_data (0x17)
    }

    private int[] readRecordHeader() throws Exception {
        byte[] hdr = readFully(5);
        return new int[] { hdr[0] & 0xFF, ((hdr[3] & 0xFF) << 8) | (hdr[4] & 0xFF) };
    }

    // ---- AES-128-GCM ----

    private byte[] gcmEncrypt(byte[] key, byte[] baseIv, long seq, byte[] plaintext) throws Exception {
        byte[] nonce = buildNonce(baseIv, seq);
        byte[] aad = new byte[] { 23, 3, 3, // application_data, TLS 1.2
            (byte)((plaintext.length + 16) >> 8), (byte)(plaintext.length + 16) };

        GCMBlockCipher gcm = new GCMBlockCipher(new AESEngine());
        gcm.init(true, new AEADParameters(new KeyParameter(key), 128, nonce, aad));
        byte[] out = new byte[gcm.getOutputSize(plaintext.length)];
        int len = gcm.processBytes(plaintext, 0, plaintext.length, out, 0);
        len += gcm.doFinal(out, len);
        byte[] result = new byte[len];
        System.arraycopy(out, 0, result, 0, len);
        return result;
    }

    private byte[] gcmDecrypt(byte[] key, byte[] baseIv, long seq, byte[] ciphertext) throws Exception {
        byte[] nonce = buildNonce(baseIv, seq);
        byte[] aad = new byte[] { 23, 3, 3,
            (byte)(ciphertext.length >> 8), (byte)(ciphertext.length) };

        GCMBlockCipher gcm = new GCMBlockCipher(new AESEngine());
        gcm.init(false, new AEADParameters(new KeyParameter(key), 128, nonce, aad));
        byte[] out = new byte[gcm.getOutputSize(ciphertext.length)];
        int len = gcm.processBytes(ciphertext, 0, ciphertext.length, out, 0);
        len += gcm.doFinal(out, len);
        byte[] result = new byte[len];
        System.arraycopy(out, 0, result, 0, len);
        return result;
    }

    private byte[] buildNonce(byte[] baseIv, long seq) {
        byte[] nonce = new byte[12];
        System.arraycopy(baseIv, 0, nonce, 0, 12);
        for (int i = 0; i < 8; i++) {
            nonce[11 - i] ^= (byte)(seq >> (i * 8));
        }
        return nonce;
    }

    // ---- HKDF (RFC 5869) with SHA-256 ----

    private byte[] hkdfExtract(byte[] salt, byte[] ikm) {
        HMac hmac = new HMac(new SHA256Digest());
        hmac.init(new KeyParameter(salt));
        hmac.update(ikm, 0, ikm.length);
        byte[] out = new byte[32];
        hmac.doFinal(out, 0);
        return out;
    }

    private byte[] hkdfExpandLabel(byte[] secret, String label, byte[] context, int length) {
        // HkdfLabel = length(2) + "tls13 " + label + context
        byte[] fullLabel = ("tls13 " + label).getBytes();
        byte[] hkdfLabel = new byte[2 + 1 + fullLabel.length + 1 + context.length];
        hkdfLabel[0] = (byte)(length >> 8);
        hkdfLabel[1] = (byte)(length);
        hkdfLabel[2] = (byte)(fullLabel.length);
        System.arraycopy(fullLabel, 0, hkdfLabel, 3, fullLabel.length);
        hkdfLabel[3 + fullLabel.length] = (byte)(context.length);
        System.arraycopy(context, 0, hkdfLabel, 4 + fullLabel.length, context.length);

        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(HKDFParameters.skipExtractParameters(secret, hkdfLabel));
        byte[] out = new byte[length];
        hkdf.generateBytes(out, 0, length);
        return out;
    }

    private byte[] deriveSecret(byte[] secret, String label, byte[] hash) {
        return hkdfExpandLabel(secret, label, hash, 32);
    }

    // ---- Transcript hash ----

    private byte[] transcriptHash() {
        SHA256Digest snap = new SHA256Digest(transcript);
        byte[] h = new byte[32];
        snap.doFinal(h, 0);
        return h;
    }

    // For server Finished verify: hash of transcript BEFORE server Finished was added.
    // We handle this by snapshotting before processing Finished in the handshake loop.
    private SHA256Digest preFinishedTranscript;

    private byte[] transcriptHashBefore(byte[] finishedData) {
        if (preFinishedTranscript != null) {
            byte[] h = new byte[32];
            preFinishedTranscript.doFinal(h, 0);
            return h;
        }
        return transcriptHash();
    }

    private byte[] emptyHash() {
        SHA256Digest d = new SHA256Digest();
        byte[] h = new byte[32];
        d.doFinal(h, 0);
        return h;
    }

    private byte[] hmacSha256(byte[] key, byte[] data) {
        HMac hmac = new HMac(new SHA256Digest());
        hmac.init(new KeyParameter(key));
        hmac.update(data, 0, data.length);
        byte[] out = new byte[32];
        hmac.doFinal(out, 0);
        return out;
    }

    // ---- ClientHello builder ----

    private byte[] buildClientHello() {
        ByteArrayOutputStream body = new ByteArrayOutputStream();

        // ClientHello body
        body.write(3); body.write(3); // legacy_version TLS 1.2
        body.write(clientRandom, 0, 32);
        body.write(0); // legacy_session_id = empty

        // cipher suites
        body.write(0); body.write(2);
        body.write(0x13); body.write(0x01); // TLS_AES_128_GCM_SHA256

        // legacy_compression
        body.write(1); body.write(0);

        // extensions
        byte[] extensions = buildExtensions();
        body.write((extensions.length >> 8) & 0xFF);
        body.write(extensions.length & 0xFF);
        body.write(extensions, 0, extensions.length);

        byte[] bodyBytes = body.toByteArray();

        // wrap in handshake header: type(1) + length(3)
        byte[] msg = new byte[4 + bodyBytes.length];
        msg[0] = 1; // ClientHello
        msg[1] = (byte)(bodyBytes.length >> 16);
        msg[2] = (byte)(bodyBytes.length >> 8);
        msg[3] = (byte)(bodyBytes.length);
        System.arraycopy(bodyBytes, 0, msg, 4, bodyBytes.length);
        return msg;
    }

    private byte[] buildExtensions() {
        ByteArrayOutputStream ext = new ByteArrayOutputStream();

        // supported_versions (0x002B) — REQUIRED for TLS 1.3
        byte[] sv = { 0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04 }; // TLS 1.3
        ext.write(sv, 0, sv.length);

        // supported_groups (0x000A) — x25519
        byte[] sg = { 0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D }; // x25519 = 0x001D
        ext.write(sg, 0, sg.length);

        // key_share (0x0033) — x25519 public key
        // ext type(2) + ext len(2) + client_shares_len(2) + group(2) + key_len(2) + key(32)
        byte[] ks = new byte[2 + 2 + 2 + 2 + 2 + 32];
        ks[0] = 0x00; ks[1] = 0x33; // key_share
        int ksDataLen = 2 + 2 + 2 + 32; // shares_len + group + key_len + key
        ks[2] = (byte)(ksDataLen >> 8); ks[3] = (byte)ksDataLen;
        int sharesLen = 2 + 2 + 32; // group + key_len + key
        ks[4] = (byte)(sharesLen >> 8); ks[5] = (byte)sharesLen;
        ks[6] = 0x00; ks[7] = 0x1D; // x25519
        ks[8] = 0x00; ks[9] = 0x20; // 32 bytes
        System.arraycopy(clientPubKey, 0, ks, 10, 32);
        ext.write(ks, 0, ks.length);

        // signature_algorithms (0x000D) — rsa_pss_rsae_sha256, rsa_pkcs1_sha256, ecdsa_secp256r1_sha256
        byte[] sa = {
            0x00, 0x0D, // sig_algs type
            0x00, 0x08, // ext data len
            0x00, 0x06, // list len
            0x08, 0x04, // rsa_pss_rsae_sha256
            0x04, 0x01, // rsa_pkcs1_sha256
            0x04, 0x03  // ecdsa_secp256r1_sha256
        };
        ext.write(sa, 0, sa.length);

        // SNI if hostname is not an IP
        if (hostname != null && !isIpAddress(hostname)) {
            byte[] sni = buildSNI(hostname);
            ext.write(sni, 0, sni.length);
        }

        return ext.toByteArray();
    }

    private byte[] buildSNI(String host) {
        byte[] name = host.getBytes();
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.write(0); b.write(0); // server_name type
        int nameListLen = 2 + 1 + 2 + name.length;
        b.write((nameListLen >> 8) & 0xFF);
        b.write(nameListLen & 0xFF);
        int listPayload = 1 + 2 + name.length;
        b.write((listPayload >> 8) & 0xFF);
        b.write(listPayload & 0xFF);
        b.write(0); // host_name
        b.write((name.length >> 8) & 0xFF);
        b.write(name.length & 0xFF);
        b.write(name, 0, name.length);
        return b.toByteArray();
    }

    // ---- ServerHello parser ----

    private void parseServerHello(byte[] msg) throws Exception {
        // msg[0]=2(type), msg[1..3]=length, msg[4..5]=version, msg[6..37]=random,
        // msg[38]=sessionIdLen, then sessionId, then cipherSuite(2), compression(1), extensions
        int bodyOff = 4;
        if (msg.length < bodyOff + 35) throw new Exception("ServerHello too short (" + msg.length + " bytes)");
        int sidLen = msg[bodyOff + 34] & 0xFF;
        if (msg.length < bodyOff + 35 + sidLen + 3)
            throw new Exception("ServerHello truncated (sidLen=" + sidLen + ", len=" + msg.length + ")");
        int csOff = bodyOff + 35 + sidLen;
        int cs = ((msg[csOff] & 0xFF) << 8) | (msg[csOff + 1] & 0xFF);
        if (cs != 0x1301) throw new Exception("Server picked suite 0x" + Integer.toHexString(cs)
            + ", need 0x1301");

        // parse extensions to find key_share
        int extOff = csOff + 3; // skip cipher suite(2) + compression(1)
        if (extOff + 2 > msg.length) throw new Exception("No extensions in ServerHello");
        int extLen = ((msg[extOff] & 0xFF) << 8) | (msg[extOff + 1] & 0xFF);
        int pos = extOff + 2;
        int end = pos + extLen;
        boolean gotKeyShare = false;

        while (pos + 4 <= end) {
            int extType = ((msg[pos] & 0xFF) << 8) | (msg[pos + 1] & 0xFF);
            int extDataLen = ((msg[pos + 2] & 0xFF) << 8) | (msg[pos + 3] & 0xFF);
            pos += 4;

            if (extType == 0x0033) { // key_share
                int group = ((msg[pos] & 0xFF) << 8) | (msg[pos + 1] & 0xFF);
                if (group != 0x001D) throw new Exception("Server key_share group 0x" + Integer.toHexString(group));
                int keyLen = ((msg[pos + 2] & 0xFF) << 8) | (msg[pos + 3] & 0xFF);
                byte[] serverPub = new byte[keyLen];
                System.arraycopy(msg, pos + 4, serverPub, 0, keyLen);

                // compute shared secret
                X25519PublicKeyParameters serverPubKey = new X25519PublicKeyParameters(serverPub, 0);
                privKey.generateSecret(serverPubKey, sharedSecret, 0);
                gotKeyShare = true;
            }
            pos += extDataLen;
        }
        if (!gotKeyShare) throw new Exception("No key_share in ServerHello");
    }

    private static boolean isIpAddress(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '.' && (c < '0' || c > '9')) return false;
        }
        return true;
    }

    private byte[] readFully(int len) throws Exception {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) throw new Exception("EOF after " + off + "/" + len);
            off += n;
        }
        return buf;
    }
}
