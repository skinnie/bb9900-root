package bbtls;

import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import javax.microedition.io.*;
import java.io.*;

/**
 * Minimal HTTPS browser using TLS 1.2.
 * Fetches a URL via raw socket + bbtls handshake, displays the response.
 */
public class TlsBrowser extends MainScreen {
    private EditField urlField;
    private RichTextField statusField;
    private RichTextField bodyField;

    TlsBrowser() {
        setTitle("TLS 1.2 Browser");
        urlField = new EditField("URL: ", "https://example.com/", 256, EditField.FILTER_URL);
        add(urlField);
        add(new ButtonField("Go", ButtonField.CONSUME_CLICK) {
            protected boolean navigationClick(int s, int t) { fetch(); return true; }
        });
        add(new SeparatorField());
        statusField = new RichTextField("Ready");
        add(statusField);
        add(new SeparatorField());
        bodyField = new RichTextField("");
        add(bodyField);
    }

    private void fetch() {
        final String rawUrl = urlField.getText().trim();
        new Thread() {
            public void run() { doFetch(rawUrl); }
        }.start();
    }

    private void log(final String msg) {
        UiApplication.getUiApplication().invokeLater(new Runnable() {
            public void run() { statusField.setText(msg); }
        });
    }

    private void setBody(final String text) {
        UiApplication.getUiApplication().invokeLater(new Runnable() {
            public void run() { bodyField.setText(text); }
        });
    }

    private void doFetch(String rawUrl) {
        log("Fetching...");
        setBody("");

        String host;
        int port = 443;
        String path = "/";
        boolean https = true;

        if (rawUrl.startsWith("https://")) {
            rawUrl = rawUrl.substring(8);
        } else if (rawUrl.startsWith("http://")) {
            rawUrl = rawUrl.substring(7);
            port = 80;
            https = false;
        }

        int slash = rawUrl.indexOf('/');
        if (slash > 0) {
            path = rawUrl.substring(slash);
            rawUrl = rawUrl.substring(0, slash);
        }
        int colon = rawUrl.indexOf(':');
        if (colon > 0) {
            port = Integer.parseInt(rawUrl.substring(colon + 1));
            host = rawUrl.substring(0, colon);
        } else {
            host = rawUrl;
        }

        StreamConnection conn = null;
        try {
            log("Connecting to " + host + ":" + port + "...");
            conn = (StreamConnection) Connector.open(
                "socket://" + host + ":" + port + ";interface=wifi");
            log("Connected");

            OutputStream out = conn.openOutputStream();
            InputStream in = conn.openInputStream();

            if (https) {
                log("TLS 1.2 handshake...");
                Tls12.LogCallback lc = new Tls12.LogCallback() {
                    public void log(String m) { TlsBrowser.this.log(m); }
                };
                Tls12 tls = new Tls12(in, out, host, lc);
                tls.handshake();
                log("TLS 1.2 OK — sending request");

                String req = "GET " + path + " HTTP/1.1\r\nHost: " + host
                    + "\r\nConnection: close\r\nUser-Agent: bbtls/1.0\r\n\r\n";
                tls.write(Tls12.toBytes(req));

                StringBuffer sb = new StringBuffer();
                try {
                    while (true) {
                        byte[] chunk = tls.read();
                        if (chunk == null || chunk.length == 0) break;
                        sb.append(new String(chunk, 0, chunk.length, "UTF-8"));
                        if (sb.length() > 32000) break;
                    }
                } catch (IOException e) {
                    // Connection closed by server — normal for Connection: close
                }
                showResponse(sb.toString());
            } else {
                String req = "GET " + path + " HTTP/1.1\r\nHost: " + host
                    + "\r\nConnection: close\r\nUser-Agent: bbtls/1.0\r\n\r\n";
                out.write(Tls12.toBytes(req));
                out.flush();

                byte[] buf = new byte[8192];
                StringBuffer sb = new StringBuffer();
                int n;
                while ((n = in.read(buf)) > 0) {
                    sb.append(new String(buf, 0, n, "UTF-8"));
                    if (sb.length() > 32000) break;
                }
                showResponse(sb.toString());
            }
        } catch (Exception e) {
            log("Error: " + e.getClass().getName() + " " + e.getMessage());
        } finally {
            try { if (conn != null) conn.close(); } catch (Exception e) {}
        }
    }

    private void showResponse(String response) {
        int headerEnd = response.indexOf("\r\n\r\n");
        if (headerEnd > 0) {
            String headers = response.substring(0, headerEnd);
            String body = response.substring(headerEnd + 4);
            int firstLine = headers.indexOf("\r\n");
            String status = firstLine > 0 ? headers.substring(0, firstLine) : headers;
            log(status);
            setBody(body.length() > 16000 ? body.substring(0, 16000) + "\n[truncated]" : body);
        } else {
            log("Response received");
            setBody(response.length() > 16000 ? response.substring(0, 16000) : response);
        }
    }
}
