package bbtls;

import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import javax.microedition.io.*;
import java.io.*;

public class TlsTest extends UiApplication {
    public static void main(String[] args) {
        new TlsTest().enterEventDispatcher();
    }

    private RichTextField status;

    TlsTest() {
        MainScreen s = new MainScreen();
        s.setTitle("TLS 1.2 Test");
        status = new RichTextField("Ready");
        s.add(status);
        s.add(new ButtonField("1. Socket only", ButtonField.CONSUME_CLICK) {
            protected boolean navigationClick(int st, int t) { run(1); return true; }
        });
        s.add(new ButtonField("2. Full TLS 1.2 handshake", ButtonField.CONSUME_CLICK) {
            protected boolean navigationClick(int st, int t) { run(2); return true; }
        });
        s.add(new ButtonField("3. HTTPS GET", ButtonField.CONSUME_CLICK) {
            protected boolean navigationClick(int st, int t) { run(3); return true; }
        });
        s.add(new SeparatorField());
        s.add(new ButtonField("4. Browser", ButtonField.CONSUME_CLICK) {
            protected boolean navigationClick(int st, int t) {
                pushScreen(new TlsBrowser());
                return true;
            }
        });
        pushScreen(s);
    }

    private void run(final int test) {
        new Thread() { public void run() { doTest(test); } }.start();
    }

    private void log(final String msg) {
        invokeLater(new Runnable() {
            public void run() { status.setText(status.getText() + "\n" + msg); }
        });
    }

    private void doTest(int test) {
        String host = "example.com";
        log("--- Test " + test + " ---");
        log("Connecting to " + host + ":443...");
        StreamConnection conn = null;
        InputStream in = null;
        OutputStream out = null;
        try {
            conn = (StreamConnection) Connector.open("socket://" + host + ":443;interface=wifi");
            log("Socket open!");
            if (test == 1) { log("SUCCESS: sockets work"); return; }

            out = conn.openOutputStream();
            in = conn.openInputStream();

            Tls12.LogCallback lc = new Tls12.LogCallback() { public void log(String m) { TlsTest.this.log(m); } };
            Tls12 tls = new Tls12(in, out, host, lc);
            log("Starting TLS 1.2 handshake...");
            tls.handshake();
            log("TLS 1.2 handshake COMPLETE!");
            if (test == 2) { return; }

            // HTTPS GET
            String req = "GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
            tls.write(Tls12.toBytes(req));
            log("Sent HTTP request");

            byte[] resp = tls.read();
            String respStr = new String(resp, 0, Math.min(resp.length, 200));
            log("Response (" + resp.length + " bytes):");
            log(respStr);
            log("SUCCESS: HTTPS over TLS 1.2!");
        } catch (Exception e) {
            log("ERROR: " + e.getClass().getName());
            log(e.getMessage());
        } finally {
            try { if (in != null) in.close(); } catch (Exception e) {}
            try { if (out != null) out.close(); } catch (Exception e) {}
            try { if (conn != null) conn.close(); } catch (Exception e) {}
        }
    }
}
