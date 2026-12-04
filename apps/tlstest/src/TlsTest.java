import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;
import javax.microedition.io.Connector;
import javax.microedition.io.StreamConnection;
import java.io.*;

public class TlsTest extends UiApplication {
    static final long GUID = 0xABCD000071500000L;

    public static void main(String[] a) {
        new TlsTest().enterEventDispatcher();
    }

    TlsTest() {
        try { EventLogger.register(GUID, "TlsTest", EventLogger.VIEWER_STRING); } catch (Throwable t) {}
        final MainScreen scr = new MainScreen();
        scr.setTitle("TLS Test");
        final RichTextField status = new RichTextField("Testing TLS 1.3 then 1.2...");
        scr.add(status);
        pushScreen(scr);

        new Thread() {
            public void run() {
                final String result = doTest();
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

    static String doTest() {
        // Try TLS 1.3 first
        String r13 = doTls13();
        if (r13.startsWith("TLS 1.3 SUCCESS")) return r13;

        // Fall back to TLS 1.2
        String r12 = doTls12();
        return "TLS 1.3: " + r13 + "\n\n" + r12;
    }

    static StreamConnection openSocket(String host, int port) throws IOException {
        String[] urls = {
            "socket://" + host + ":" + port + ";interface=wifi;deviceside=true",
            "socket://" + host + ":" + port + ";deviceside=true",
            "socket://" + host + ":" + port
        };
        IOException last = null;
        for (int i = 0; i < urls.length; i++) {
            try {
                return (StreamConnection) Connector.open(urls[i]);
            } catch (IOException e) { last = e; }
        }
        throw last;
    }

    static String doTls13() {
        StreamConnection sc = null;
        InputStream in = null;
        OutputStream out = null;
        try {
            sc = openSocket("example.com", 443);
            in = sc.openInputStream();
            out = sc.openOutputStream();

            MiniTls13 tls = new MiniTls13(in, out, "example.com");
            tls.handshake();

            byte[] req = "GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n".getBytes();
            tls.send(req);
            byte[] resp = tls.recv();
            if (resp == null || resp.length == 0) return "TLS 1.3 OK but empty response";
            int show = resp.length < 200 ? resp.length : 200;
            return "TLS 1.3 SUCCESS (" + resp.length + " bytes):\n"
                + new String(resp, 0, show);
        } catch (Throwable t) {
            return "TLS 1.3 FAIL: " + t.getClass().getName() + ": " + t.getMessage();
        } finally {
            try { if (in != null) in.close(); } catch (Throwable t) {}
            try { if (out != null) out.close(); } catch (Throwable t) {}
            try { if (sc != null) sc.close(); } catch (Throwable t) {}
        }
    }

    static String doTls12() {
        StreamConnection sc = null;
        InputStream in = null;
        OutputStream out = null;
        try {
            sc = openSocket("example.com", 443);
            in = sc.openInputStream();
            out = sc.openOutputStream();

            MiniTls tls = new MiniTls(in, out, "example.com");
            tls.handshake();

            byte[] req = "GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n".getBytes();
            tls.send(req);
            byte[] resp = tls.recv();
            if (resp == null || resp.length == 0) return "TLS 1.2 OK but empty response";
            int show = resp.length < 200 ? resp.length : 200;
            return "TLS 1.2 SUCCESS (" + resp.length + " bytes):\n"
                + new String(resp, 0, show);
        } catch (Throwable t) {
            return "TLS 1.2 FAIL: " + t.getClass().getName() + ": " + t.getMessage();
        } finally {
            try { if (in != null) in.close(); } catch (Throwable t) {}
            try { if (out != null) out.close(); } catch (Throwable t) {}
            try { if (sc != null) sc.close(); } catch (Throwable t) {}
        }
    }
}
