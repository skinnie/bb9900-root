import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;
import javax.microedition.io.Connector;
import javax.microedition.io.StreamConnection;
import java.io.*;

/**
 * TlsTest — proves TLS 1.2 from an unsigned BB app using Bouncy Castle crypto
 * over a raw TCP socket. The native BB HTTPS stack only speaks TLS 1.0, which
 * modern servers reject. This bypasses it entirely.
 *
 * Cipher suite: TLS_RSA_WITH_AES_128_CBC_SHA (0x002F)
 * Key exchange: RSA (encrypt pre-master secret with server's RSA public key)
 * Bulk cipher: AES-128-CBC
 * MAC: HMAC-SHA1
 */
public class TlsTest extends UiApplication {
    static final long GUID = 0xABCD000071500000L;

    public static void main(String[] a) {
        new TlsTest().enterEventDispatcher();
    }

    TlsTest() {
        try { EventLogger.register(GUID, "TlsTest", EventLogger.VIEWER_STRING); } catch (Throwable t) {}
        final MainScreen scr = new MainScreen();
        scr.setTitle("TLS 1.2 Test");
        final RichTextField status = new RichTextField("Starting TLS 1.2 handshake...");
        scr.add(status);
        pushScreen(scr);

        new Thread() {
            public void run() {
                final String result = doTls();
                log(result);
                UiApplication.getUiApplication().invokeLater(new Runnable() {
                    public void run() { status.setText(result); }
                });
            }
        }.start();
    }

    static void log(String s) {
        try { EventLogger.logEvent(GUID, s.getBytes(), EventLogger.ALWAYS_LOG); } catch (Throwable t) {}
    }

    static String doTls() {
        StreamConnection sc = null;
        InputStream in = null;
        OutputStream out = null;
        try {
            sc = (StreamConnection) Connector.open(
                "socket://example.com:443;interface=wifi;deviceside=true");
            in = sc.openInputStream();
            out = sc.openOutputStream();

            MiniTls tls = new MiniTls(in, out);
            tls.handshake();

            byte[] req = "GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n".getBytes();
            tls.send(req);

            byte[] resp = tls.recv();
            if (resp == null || resp.length == 0) return "TLS OK but empty response";

            int show = resp.length < 200 ? resp.length : 200;
            return "TLS 1.2 SUCCESS (" + resp.length + " bytes):\n"
                + new String(resp, 0, show);

        } catch (Throwable t) {
            return "TLS FAIL: " + t.getClass().getName() + ": " + t.getMessage();
        } finally {
            try { if (in != null) in.close(); } catch (Throwable t) {}
            try { if (out != null) out.close(); } catch (Throwable t) {}
            try { if (sc != null) sc.close(); } catch (Throwable t) {}
        }
    }
}
