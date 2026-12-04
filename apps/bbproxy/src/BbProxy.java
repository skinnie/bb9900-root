import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;
import javax.microedition.io.*;
import java.io.*;
import java.util.Vector;

public class BbProxy extends UiApplication {
    static final long GUID = 0xABCD000077720000L;
    static final int LISTEN_PORT = 8080;

    volatile boolean running;
    volatile int reqCount;
    RichTextField statusField;
    RichTextField logField;
    StringBuffer logBuf = new StringBuffer();

    public static void main(String[] a) {
        new BbProxy().enterEventDispatcher();
    }

    BbProxy() {
        try { EventLogger.register(GUID, "BbProxy", EventLogger.VIEWER_STRING); } catch (Throwable t) {}
        pushScreen(new ProxyScreen());
    }

    void log(final String s) {
        try { EventLogger.logEvent(GUID, s.getBytes(), EventLogger.ALWAYS_LOG); } catch (Throwable t) {}
        synchronized (logBuf) {
            if (logBuf.length() > 4000) {
                logBuf.delete(0, logBuf.length() - 2000);
            }
            logBuf.append(s);
            logBuf.append('\n');
        }
        invokeLater(new Runnable() {
            public void run() {
                synchronized (logBuf) {
                    logField.setText(logBuf.toString());
                }
                statusField.setText(running ? "RUNNING — " + reqCount + " requests" : "STOPPED");
            }
        });
    }

    class ProxyScreen extends MainScreen {
        ProxyScreen() {
            setTitle("BB HTTPS Proxy");
            statusField = new RichTextField("STOPPED");
            logField = new RichTextField("");
            add(statusField);
            add(new SeparatorField());
            add(new RichTextField("Set browser proxy to 127.0.0.1:" + LISTEN_PORT));
            add(new RichTextField("Use http:// URLs — proxy upgrades to HTTPS"));
            add(new SeparatorField());
            add(logField);
        }

        protected void makeMenu(Menu menu, int instance) {
            if (!running) {
                menu.add(new MenuItem("Start", 100, 10) {
                    public void run() { startProxy(); }
                });
            } else {
                menu.add(new MenuItem("Stop", 100, 10) {
                    public void run() { stopProxy(); }
                });
            }
            super.makeMenu(menu, instance);
        }
    }

    void startProxy() {
        if (running) return;
        running = true;
        reqCount = 0;
        log("Starting proxy on port " + LISTEN_PORT + "...");
        new Thread(new Runnable() {
            public void run() { acceptLoop(); }
        }).start();
    }

    void stopProxy() {
        running = false;
        log("Stopping...");
    }

    void acceptLoop() {
        StreamConnectionNotifier server = null;
        try {
            server = (StreamConnectionNotifier) Connector.open(
                "serversocket://:" + LISTEN_PORT);
            log("Listening on port " + LISTEN_PORT);

            while (running) {
                final StreamConnection client = server.acceptAndOpen();
                new Thread(new Runnable() {
                    public void run() { handleClient(client); }
                }).start();
            }
        } catch (Throwable e) {
            log("Accept error: " + e.getMessage());
        } finally {
            running = false;
            try { if (server != null) server.close(); } catch (Throwable t) {}
            log("Proxy stopped");
        }
    }

    void handleClient(StreamConnection client) {
        InputStream cin = null;
        OutputStream cout = null;
        StreamConnection remote = null;
        try {
            cin = client.openInputStream();
            cout = client.openOutputStream();

            String reqLine = readLine(cin);
            if (reqLine == null || reqLine.length() == 0) return;

            reqCount++;

            if (reqLine.startsWith("CONNECT ")) {
                handleConnect(reqLine, cin, cout);
                return;
            }

            // Parse: GET http://host[:port]/path HTTP/1.x
            int methodEnd = reqLine.indexOf(' ');
            if (methodEnd < 0) return;
            String method = reqLine.substring(0, methodEnd);

            int urlStart = methodEnd + 1;
            int urlEnd = reqLine.indexOf(' ', urlStart);
            if (urlEnd < 0) urlEnd = reqLine.length();
            String url = reqLine.substring(urlStart, urlEnd);

            String version = urlEnd < reqLine.length() ? reqLine.substring(urlEnd) : " HTTP/1.0";

            String host; int port; String path; boolean useTls;

            if (url.startsWith("http://")) {
                useTls = false;
                String rest = url.substring(7);
                int slashIdx = rest.indexOf('/');
                String hostPort = slashIdx >= 0 ? rest.substring(0, slashIdx) : rest;
                path = slashIdx >= 0 ? rest.substring(slashIdx) : "/";
                int colonIdx = hostPort.indexOf(':');
                if (colonIdx >= 0) {
                    host = hostPort.substring(0, colonIdx);
                    port = Integer.parseInt(hostPort.substring(colonIdx + 1));
                } else {
                    host = hostPort;
                    port = 80;
                }
                // Upgrade to TLS for non-local hosts
                if (!host.equals("127.0.0.1") && !host.equals("localhost")) {
                    useTls = true;
                    if (port == 80) port = 443;
                }
            } else {
                // Relative URL — shouldn't happen with proxy config but handle it
                log("Non-proxy request: " + reqLine);
                String err = "HTTP/1.0 400 Bad Request\r\n\r\nUse http:// URLs with this proxy";
                cout.write(err.getBytes());
                cout.flush();
                return;
            }

            // Read remaining headers
            Vector headers = new Vector();
            String hostHeader = null;
            while (true) {
                String line = readLine(cin);
                if (line == null || line.length() == 0) break;
                String lower = line.toLowerCase();
                if (lower.startsWith("proxy-")) continue; // skip proxy headers
                if (lower.startsWith("host:")) {
                    hostHeader = line;
                }
                headers.addElement(line);
            }

            // Read body if Content-Length present
            byte[] body = null;
            for (int i = 0; i < headers.size(); i++) {
                String h = ((String) headers.elementAt(i)).toLowerCase();
                if (h.startsWith("content-length:")) {
                    int cl = Integer.parseInt(h.substring(15).trim());
                    if (cl > 0) {
                        body = new byte[cl];
                        int off = 0;
                        while (off < cl) {
                            int n = cin.read(body, off, cl - off);
                            if (n < 0) break;
                            off += n;
                        }
                    }
                    break;
                }
            }

            log(method + " " + host + ":" + port + path + (useTls ? " [TLS]" : ""));

            // Connect to remote
            StreamConnection remoteSc = openSocket(host, port);
            InputStream rin;
            OutputStream rout;

            if (useTls) {
                InputStream rawIn = remoteSc.openInputStream();
                OutputStream rawOut = remoteSc.openOutputStream();
                MiniTls13 tls = new MiniTls13(rawIn, rawOut, host);
                try {
                    tls.handshake();
                    log("  TLS 1.3 OK");
                } catch (Exception e) {
                    log("  TLS 1.3 fail: " + e.getMessage());
                    // Try without TLS as fallback
                    try { remoteSc.close(); } catch (Throwable t) {}
                    useTls = false;
                    if (port == 443) port = 80;
                    remoteSc = openSocket(host, port);
                    rawIn = remoteSc.openInputStream();
                    rawOut = remoteSc.openOutputStream();
                    rin = rawIn;
                    rout = rawOut;
                    sendRequest(rout, method, path, host, port, version, headers, body);
                    relayResponse(rin, cout);
                    return;
                }
                rin = new Tls13InputStream(tls);
                rout = new Tls13OutputStream(tls);
            } else {
                rin = remoteSc.openInputStream();
                rout = remoteSc.openOutputStream();
            }

            sendRequest(rout, method, path, host, port, version, headers, body);
            relayResponse(rin, cout);

        } catch (Throwable e) {
            log("Req error: " + e.getMessage());
            try {
                String err = "HTTP/1.0 502 Bad Gateway\r\n\r\n" + e.getMessage();
                if (cout != null) { cout.write(err.getBytes()); cout.flush(); }
            } catch (Throwable t) {}
        } finally {
            try { if (cin != null) cin.close(); } catch (Throwable t) {}
            try { if (cout != null) cout.close(); } catch (Throwable t) {}
            try { client.close(); } catch (Throwable t) {}
            try { if (remote != null) remote.close(); } catch (Throwable t) {}
        }
    }

    void handleConnect(String reqLine, InputStream cin, OutputStream cout) {
        // CONNECT host:port HTTP/1.x — tunnel mode
        // We can't do this transparently since the browser will try its own TLS
        // inside the tunnel. Send back an error suggesting http:// instead.
        try {
            // Drain remaining headers
            while (true) {
                String line = readLine(cin);
                if (line == null || line.length() == 0) break;
            }
            String host = reqLine.substring(8);
            int sp = host.indexOf(' ');
            if (sp > 0) host = host.substring(0, sp);
            log("CONNECT " + host + " — rejected (use http://)");
            String resp = "HTTP/1.0 501 Use http:// URLs with this proxy\r\n"
                + "Content-Type: text/plain\r\n\r\n"
                + "This proxy upgrades http:// to HTTPS automatically.\n"
                + "Change https:// to http:// in the URL and retry.";
            cout.write(resp.getBytes());
            cout.flush();
        } catch (Throwable t) {}
    }

    void sendRequest(OutputStream rout, String method, String path, String host,
                     int port, String version, Vector headers, byte[] body)
            throws IOException {
        StringBuffer sb = new StringBuffer();
        sb.append(method); sb.append(' '); sb.append(path); sb.append(version);
        sb.append("\r\n");

        boolean hasHost = false;
        for (int i = 0; i < headers.size(); i++) {
            String h = (String) headers.elementAt(i);
            if (h.toLowerCase().startsWith("host:")) {
                hasHost = true;
                sb.append("Host: "); sb.append(host);
                if (port != 443 && port != 80) { sb.append(':'); sb.append(port); }
                sb.append("\r\n");
            } else {
                sb.append(h); sb.append("\r\n");
            }
        }
        if (!hasHost) {
            sb.append("Host: "); sb.append(host);
            if (port != 443 && port != 80) { sb.append(':'); sb.append(port); }
            sb.append("\r\n");
        }
        sb.append("Connection: close\r\n");
        sb.append("\r\n");

        rout.write(sb.toString().getBytes());
        if (body != null) rout.write(body);
        rout.flush();
    }

    void relayResponse(InputStream rin, OutputStream cout) throws IOException {
        byte[] buf = new byte[4096];
        int total = 0;
        while (true) {
            int n;
            try {
                n = rin.read(buf);
            } catch (Throwable t) {
                break;
            }
            if (n < 0) break;
            cout.write(buf, 0, n);
            cout.flush();
            total += n;
        }
        log("  " + total + " bytes relayed");
    }

    static StreamConnection openSocket(String host, int port) throws IOException {
        String[] urls = {
            "socket://" + host + ":" + port + ";interface=wifi;deviceside=true",
            "socket://" + host + ":" + port + ";deviceside=true",
            "socket://" + host + ":" + port
        };
        IOException last = null;
        for (int i = 0; i < urls.length; i++) {
            try { return (StreamConnection) Connector.open(urls[i]); }
            catch (IOException e) { last = e; }
        }
        throw last;
    }

    String readLine(InputStream in) throws IOException {
        StringBuffer sb = new StringBuffer();
        int c;
        while ((c = in.read()) >= 0) {
            if (c == '\n') break;
            if (c != '\r') sb.append((char) c);
        }
        if (c < 0 && sb.length() == 0) return null;
        return sb.toString();
    }

    // --- TLS 1.3 stream wrappers ---

    static class Tls13InputStream extends InputStream {
        MiniTls13 tls;
        byte[] pending;
        int pendingOff;
        Tls13InputStream(MiniTls13 tls) { this.tls = tls; }
        public int read() throws IOException {
            byte[] b = new byte[1];
            int n = read(b, 0, 1);
            return n < 0 ? -1 : (b[0] & 0xFF);
        }
        public int read(byte[] buf, int off, int len) throws IOException {
            if (pending != null && pendingOff < pending.length) {
                int avail = pending.length - pendingOff;
                int n = avail < len ? avail : len;
                System.arraycopy(pending, pendingOff, buf, off, n);
                pendingOff += n;
                if (pendingOff >= pending.length) pending = null;
                return n;
            }
            try {
                byte[] rec = tls.recvRecord();
                if (rec == null) return -1;
                int n = rec.length < len ? rec.length : len;
                System.arraycopy(rec, 0, buf, off, n);
                if (n < rec.length) {
                    pending = rec;
                    pendingOff = n;
                }
                return n;
            } catch (Exception e) {
                throw new IOException(e.getMessage());
            }
        }
    }

    static class Tls13OutputStream extends OutputStream {
        MiniTls13 tls;
        Tls13OutputStream(MiniTls13 tls) { this.tls = tls; }
        public void write(int b) throws IOException {
            write(new byte[] { (byte) b }, 0, 1);
        }
        public void write(byte[] buf, int off, int len) throws IOException {
            byte[] data = buf;
            if (off != 0 || len != buf.length) {
                data = new byte[len];
                System.arraycopy(buf, off, data, 0, len);
            }
            try { tls.send(data); } catch (Exception e) { throw new IOException(e.getMessage()); }
        }
        public void flush() {}
    }
}
