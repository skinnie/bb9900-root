import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;
import javax.microedition.io.Connector;
import javax.microedition.io.StreamConnection;
import javax.microedition.rms.RecordStore;
import java.io.*;
import java.util.Vector;

public class NasBox extends UiApplication {
    static final long GUID = 0xABCD000074A50000L;

    String host, user, pass;
    int port;
    boolean useTls;
    String currentPath = "/";

    public static void main(String[] a) {
        new NasBox().enterEventDispatcher();
    }

    NasBox() {
        try { EventLogger.register(GUID, "NasBox", EventLogger.VIEWER_STRING); } catch (Throwable t) {}
        loadSettings();
        pushScreen(new ConnectScreen());
    }

    void log(String s) {
        try { EventLogger.logEvent(GUID, s.getBytes(), EventLogger.ALWAYS_LOG); } catch (Throwable t) {}
    }

    // --- Settings persistence via RMS ---

    void loadSettings() {
        host = ""; port = 5005; useTls = false; user = ""; pass = "";
        try {
            RecordStore rs = RecordStore.openRecordStore("nasbox", false);
            byte[] d = rs.getRecord(1);
            rs.closeRecordStore();
            String s = new String(d);
            String[] parts = split(s, '\n');
            if (parts.length >= 5) {
                host = parts[0]; port = Integer.parseInt(parts[1]);
                useTls = "1".equals(parts[2]); user = parts[3]; pass = parts[4];
            }
        } catch (Throwable t) {}
    }

    void saveSettings() {
        try {
            String s = host + "\n" + port + "\n" + (useTls ? "1" : "0") + "\n" + user + "\n" + pass;
            byte[] d = s.getBytes();
            try {
                RecordStore rs = RecordStore.openRecordStore("nasbox", false);
                rs.setRecord(1, d, 0, d.length);
                rs.closeRecordStore();
            } catch (Throwable t) {
                RecordStore rs = RecordStore.openRecordStore("nasbox", true);
                rs.addRecord(d, 0, d.length);
                rs.closeRecordStore();
            }
        } catch (Throwable t) { log("saveSettings: " + t); }
    }

    // --- Connect Screen ---

    class ConnectScreen extends MainScreen {
        EditField hostF, portF, userF;
        PasswordEditField passF;
        CheckboxField tlsF;

        ConnectScreen() {
            setTitle("NAS Browser");
            hostF = new EditField("Host: ", host);
            portF = new EditField("Port: ", String.valueOf(port), 6, EditField.FILTER_NUMERIC);
            tlsF = new CheckboxField("HTTPS", useTls);
            userF = new EditField("User: ", user);
            passF = new PasswordEditField("Pass: ", pass);
            add(hostF); add(portF); add(tlsF);
            add(new SeparatorField());
            add(userF); add(passF);
            add(new SeparatorField());
            add(new RichTextField("Enter NAS address and credentials, then press Menu > Connect"));
        }

        protected void makeMenu(Menu menu, int instance) {
            menu.add(new MenuItem("Connect", 100, 10) {
                public void run() { doConnect(); }
            });
            super.makeMenu(menu, instance);
        }

        void doConnect() {
            host = hostF.getText().trim();
            try { port = Integer.parseInt(portF.getText().trim()); } catch (Throwable t) { port = 5006; }
            useTls = tlsF.getChecked();
            user = userF.getText();
            pass = passF.getText();

            if (host.length() == 0) {
                Dialog.alert("Enter a host");
                return;
            }
            saveSettings();
            currentPath = "/";
            pushScreen(new FileListScreen());
        }
    }

    // --- File List Screen ---

    class FileListScreen extends MainScreen {
        ObjectListField list;
        Vector entries = new Vector(); // DavEntry objects
        RichTextField statusField;

        FileListScreen() {
            setTitle(currentPath);
            statusField = new RichTextField("Loading...");
            add(statusField);
            list = new ObjectListField();
            add(list);
            new Thread() { public void run() { loadDir(); } }.start();
        }

        protected void makeMenu(Menu menu, int instance) {
            menu.add(new MenuItem("Open", 100, 10) {
                public void run() { openSelected(); }
            });
            menu.add(new MenuItem("Refresh", 200, 10) {
                public void run() { new Thread() { public void run() { loadDir(); } }.start(); }
            });
            menu.add(new MenuItem("Up", 300, 10) {
                public void run() { goUp(); }
            });
            super.makeMenu(menu, instance);
        }

        protected boolean navigationClick(int status, int time) {
            openSelected();
            return true;
        }

        void openSelected() {
            int idx = list.getSelectedIndex();
            if (idx < 0 || idx >= entries.size()) return;
            DavEntry e = (DavEntry) entries.elementAt(idx);
            if (e.isDir) {
                currentPath = e.href;
                if (!currentPath.endsWith("/")) currentPath += "/";
                UiApplication.getUiApplication().pushScreen(new FileListScreen());
            } else {
                UiApplication.getUiApplication().pushScreen(new FileViewScreen(e));
            }
        }

        void goUp() {
            if (currentPath.equals("/")) return;
            String p = currentPath;
            if (p.endsWith("/")) p = p.substring(0, p.length() - 1);
            int slash = p.lastIndexOf('/');
            currentPath = (slash <= 0) ? "/" : p.substring(0, slash + 1);
            UiApplication.getUiApplication().pushScreen(new FileListScreen());
        }

        void loadDir() {
            try {
                String xml = propfind(currentPath);
                log("PROPFIND " + currentPath + " -> " + xml.length() + " bytes");
                final Vector parsed = parsePropfind(xml, currentPath);
                entries = parsed;
                final String[] labels = new String[parsed.size()];
                for (int i = 0; i < parsed.size(); i++) {
                    DavEntry e = (DavEntry) parsed.elementAt(i);
                    labels[i] = (e.isDir ? "[DIR] " : "") + e.name
                        + (e.size > 0 ? " (" + friendlySize(e.size) + ")" : "");
                }
                UiApplication.getUiApplication().invokeLater(new Runnable() {
                    public void run() {
                        statusField.setText(parsed.size() + " items in " + currentPath);
                        list.set(labels);
                    }
                });
            } catch (final Throwable t) {
                log("loadDir FAIL: " + t);
                UiApplication.getUiApplication().invokeLater(new Runnable() {
                    public void run() {
                        statusField.setText("Error: " + t.getMessage());
                    }
                });
            }
        }
    }

    // --- File View Screen ---

    class FileViewScreen extends MainScreen {
        RichTextField content;
        DavEntry entry;

        FileViewScreen(DavEntry e) {
            this.entry = e;
            setTitle(e.name);
            content = new RichTextField("Loading " + e.name + " (" + friendlySize(e.size) + ")...");
            add(content);
            new Thread() { public void run() { loadFile(); } }.start();
        }

        void loadFile() {
            try {
                byte[] data = httpGet(entry.href);
                int show = data.length < 4000 ? data.length : 4000;
                final String text = new String(data, 0, show);
                final int total = data.length;
                UiApplication.getUiApplication().invokeLater(new Runnable() {
                    public void run() {
                        content.setText(entry.name + " (" + total + " bytes):\n\n" + text);
                    }
                });
            } catch (final Throwable t) {
                log("loadFile FAIL: " + t);
                UiApplication.getUiApplication().invokeLater(new Runnable() {
                    public void run() { content.setText("Error: " + t.getMessage()); }
                });
            }
        }
    }

    // --- HTTPS / HTTP Client ---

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

    byte[] httpRequest(String method, String path, String extraHeaders, byte[] body) throws Exception {
        StreamConnection sc = openSocket(host, port);
        InputStream sin = sc.openInputStream();
        OutputStream sout = sc.openOutputStream();

        try {
            if (useTls) {
                try {
                    MiniTls13 tls13 = new MiniTls13(sin, sout, host);
                    tls13.handshake();
                    log("TLS 1.3 OK");
                    sin = new Tls13InputStream(tls13);
                    sout = new Tls13OutputStream(tls13);
                } catch (Exception e) {
                    log("TLS 1.3 fail: " + e.getMessage() + ", trying 1.2");
                    try { sin.close(); } catch (Throwable t) {}
                    try { sout.close(); } catch (Throwable t) {}
                    try { sc.close(); } catch (Throwable t) {}
                    sc = openSocket(host, port);
                    sin = sc.openInputStream();
                    sout = sc.openOutputStream();
                    MiniTls tls = new MiniTls(sin, sout, host);
                    tls.handshake();
                    log("TLS 1.2 OK");
                    sin = new TlsInputStream(tls);
                    sout = new TlsOutputStream(tls);
                }
            }

            StringBuffer req = new StringBuffer();
            req.append(method).append(' ').append(path).append(" HTTP/1.1\r\n");
            req.append("Host: ").append(host);
            if ((useTls && port != 443) || (!useTls && port != 80))
                req.append(':').append(port);
            req.append("\r\n");

            if (user.length() > 0) {
                req.append("Authorization: Basic ").append(base64((user + ":" + pass).getBytes()));
                req.append("\r\n");
            }

            if (body != null) {
                req.append("Content-Length: ").append(body.length).append("\r\n");
                req.append("Content-Type: application/xml\r\n");
            }

            if (extraHeaders != null) req.append(extraHeaders);
            req.append("Connection: close\r\n\r\n");

            sout.write(req.toString().getBytes());
            if (body != null) sout.write(body);
            sout.flush();

            return readHttpResponse(sin);
        } finally {
            try { sin.close(); } catch (Throwable t) {}
            try { sout.close(); } catch (Throwable t) {}
            try { sc.close(); } catch (Throwable t) {}
        }
    }

    byte[] readHttpResponse(InputStream in) throws Exception {
        ByteArrayOutputStream headerBuf = new ByteArrayOutputStream();
        int prev = 0, cur;
        int crlfCount = 0;
        while ((cur = in.read()) >= 0) {
            headerBuf.write(cur);
            if (cur == '\n' && prev == '\r') crlfCount++;
            else if (cur != '\r') crlfCount = 0;
            if (crlfCount >= 2) break;
            prev = cur;
        }

        String headers = headerBuf.toString();
        int statusStart = headers.indexOf(' ') + 1;
        int statusCode = 0;
        try {
            statusCode = Integer.parseInt(headers.substring(statusStart, statusStart + 3));
        } catch (Throwable t) {}

        if (statusCode == 401) throw new Exception("401 Unauthorized");
        if (statusCode == 404) throw new Exception("404 Not Found");

        int contentLength = -1;
        boolean chunked = false;
        String lcHeaders = headers.toLowerCase();
        int clIdx = lcHeaders.indexOf("content-length:");
        if (clIdx >= 0) {
            int clEnd = lcHeaders.indexOf('\r', clIdx);
            if (clEnd < 0) clEnd = lcHeaders.indexOf('\n', clIdx);
            String clVal = headers.substring(clIdx + 15, clEnd).trim();
            try { contentLength = Integer.parseInt(clVal); } catch (Throwable t) {}
        }
        if (lcHeaders.indexOf("transfer-encoding: chunked") >= 0) chunked = true;

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        if (chunked) {
            readChunked(in, body);
        } else if (contentLength >= 0) {
            byte[] buf = new byte[4096];
            int remaining = contentLength;
            while (remaining > 0) {
                int n = in.read(buf, 0, Math.min(buf.length, remaining));
                if (n < 0) break;
                body.write(buf, 0, n);
                remaining -= n;
            }
        } else {
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) >= 0) body.write(buf, 0, n);
        }

        return body.toByteArray();
    }

    void readChunked(InputStream in, ByteArrayOutputStream body) throws Exception {
        while (true) {
            String sizeLine = readLine(in);
            int chunkSize = Integer.parseInt(sizeLine.trim(), 16);
            if (chunkSize == 0) { readLine(in); break; }
            byte[] buf = new byte[chunkSize];
            int off = 0;
            while (off < chunkSize) {
                int n = in.read(buf, off, chunkSize - off);
                if (n < 0) break;
                off += n;
            }
            body.write(buf, 0, off);
            readLine(in); // trailing CRLF
        }
    }

    String readLine(InputStream in) throws Exception {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) >= 0) {
            if (c == '\n') break;
            if (c != '\r') line.write(c);
        }
        return line.toString();
    }

    // --- WebDAV ---

    String propfind(String path) throws Exception {
        String body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
            + "<D:propfind xmlns:D=\"DAV:\">"
            + "<D:prop><D:displayname/><D:getcontentlength/><D:resourcetype/></D:prop>"
            + "</D:propfind>";
        byte[] resp = httpRequest("PROPFIND", path, "Depth: 1\r\n", body.getBytes());
        return new String(resp);
    }

    byte[] httpGet(String path) throws Exception {
        return httpRequest("GET", path, null, null);
    }

    // --- WebDAV XML parsing (minimal, no real XML parser on CLDC) ---

    Vector parsePropfind(String xml, String basePath) {
        Vector result = new Vector();
        int pos = 0;
        while (true) {
            int respStart = indexOfIgnoreNs(xml, "<response", pos);
            if (respStart < 0) break;
            int respEnd = indexOfIgnoreNs(xml, "</response>", respStart);
            if (respEnd < 0) break;
            String block = xml.substring(respStart, respEnd);

            String href = extractTag(block, "href");
            String displayname = extractTag(block, "displayname");
            String lenStr = extractTag(block, "getcontentlength");
            boolean isDir = block.indexOf("<collection") >= 0
                || indexOfIgnoreNs(block, "<collection", 0) >= 0;

            if (href != null && !href.equals(basePath)
                && !(href + "/").equals(basePath)
                && !basePath.equals(href + "/")) {
                DavEntry e = new DavEntry();
                e.href = href;
                e.isDir = isDir;
                e.size = 0;
                if (lenStr != null) {
                    try { e.size = Long.parseLong(lenStr.trim()); } catch (Throwable t) {}
                }
                if (displayname != null && displayname.length() > 0) {
                    e.name = displayname;
                } else {
                    String h = href;
                    if (h.endsWith("/")) h = h.substring(0, h.length() - 1);
                    int sl = h.lastIndexOf('/');
                    e.name = (sl >= 0) ? h.substring(sl + 1) : h;
                }
                result.addElement(e);
            }
            pos = respEnd + 11;
        }
        return result;
    }

    int indexOfIgnoreNs(String xml, String localTag, int from) {
        int idx = xml.indexOf(localTag, from);
        if (idx >= 0) return idx;
        String afterLt = localTag.substring(1);
        boolean isClose = afterLt.startsWith("/");
        String tagName = isClose ? afterLt.substring(1) : afterLt;
        String[] prefixes = { "D:", "d:", "DAV:", "lp1:", "lp2:" };
        for (int i = 0; i < prefixes.length; i++) {
            String search = isClose
                ? "</" + prefixes[i] + tagName
                : "<" + prefixes[i] + tagName;
            idx = xml.indexOf(search, from);
            if (idx >= 0) return idx;
        }
        return -1;
    }

    String extractTag(String block, String tagName) {
        // try bare and common prefixes
        String[] tries = { tagName, "D:" + tagName, "d:" + tagName, "DAV:" + tagName,
            "lp1:" + tagName, "lp2:" + tagName };
        for (int i = 0; i < tries.length; i++) {
            String open = "<" + tries[i] + ">";
            String close = "</" + tries[i] + ">";
            int start = block.indexOf(open);
            if (start >= 0) {
                int end = block.indexOf(close, start);
                if (end >= 0) return block.substring(start + open.length(), end);
            }
            // also try with attributes: <tag ...>
            open = "<" + tries[i] + " ";
            start = block.indexOf(open);
            if (start >= 0) {
                int gt = block.indexOf('>', start);
                if (gt >= 0) {
                    int end = block.indexOf(close, gt);
                    if (end >= 0) return block.substring(gt + 1, end);
                }
            }
        }
        return null;
    }

    // --- TLS stream wrappers ---

    static class TlsInputStream extends InputStream {
        MiniTls tls;
        byte[] buf;
        int pos, len;

        TlsInputStream(MiniTls tls) { this.tls = tls; }

        public int read() throws IOException {
            if (buf == null || pos >= len) {
                try { buf = tls.recvRecord(); } catch (Exception e) { throw new IOException(e.getMessage()); }
                if (buf == null || buf.length == 0) return -1;
                pos = 0; len = buf.length;
            }
            return buf[pos++] & 0xFF;
        }

        public int read(byte[] b, int off, int length) throws IOException {
            if (buf == null || pos >= len) {
                try { buf = tls.recvRecord(); } catch (Exception e) { throw new IOException(e.getMessage()); }
                if (buf == null || buf.length == 0) return -1;
                pos = 0; len = buf.length;
            }
            int avail = len - pos;
            int n = Math.min(avail, length);
            System.arraycopy(buf, pos, b, off, n);
            pos += n;
            return n;
        }
    }

    static class TlsOutputStream extends OutputStream {
        MiniTls tls;
        TlsOutputStream(MiniTls tls) { this.tls = tls; }

        public void write(int b) throws IOException {
            write(new byte[] { (byte) b }, 0, 1);
        }

        public void write(byte[] b, int off, int len) throws IOException {
            byte[] chunk = new byte[len];
            System.arraycopy(b, off, chunk, 0, len);
            try { tls.send(chunk); } catch (Exception e) { throw new IOException(e.getMessage()); }
        }

        public void flush() {}
    }

    static class Tls13InputStream extends InputStream {
        MiniTls13 tls;
        byte[] buf;
        int pos, len;

        Tls13InputStream(MiniTls13 tls) { this.tls = tls; }

        public int read() throws IOException {
            if (buf == null || pos >= len) {
                try { buf = tls.recvRecord(); } catch (Exception e) { throw new IOException(e.getMessage()); }
                if (buf == null || buf.length == 0) return -1;
                pos = 0; len = buf.length;
            }
            return buf[pos++] & 0xFF;
        }

        public int read(byte[] b, int off, int length) throws IOException {
            if (buf == null || pos >= len) {
                try { buf = tls.recvRecord(); } catch (Exception e) { throw new IOException(e.getMessage()); }
                if (buf == null || buf.length == 0) return -1;
                pos = 0; len = buf.length;
            }
            int avail = len - pos;
            int n = Math.min(avail, length);
            System.arraycopy(buf, pos, b, off, n);
            pos += n;
            return n;
        }
    }

    static class Tls13OutputStream extends OutputStream {
        MiniTls13 tls;
        Tls13OutputStream(MiniTls13 tls) { this.tls = tls; }

        public void write(int b) throws IOException {
            write(new byte[] { (byte) b }, 0, 1);
        }

        public void write(byte[] b, int off, int len) throws IOException {
            byte[] chunk = new byte[len];
            System.arraycopy(b, off, chunk, 0, len);
            try { tls.send(chunk); } catch (Exception e) { throw new IOException(e.getMessage()); }
        }

        public void flush() {}
    }

    // --- Utility ---

    static class DavEntry {
        String href, name;
        long size;
        boolean isDir;
    }

    static String base64(byte[] data) {
        String chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        StringBuffer sb = new StringBuffer();
        for (int i = 0; i < data.length; i += 3) {
            int b = (data[i] & 0xFF) << 16;
            if (i + 1 < data.length) b |= (data[i+1] & 0xFF) << 8;
            if (i + 2 < data.length) b |= (data[i+2] & 0xFF);
            sb.append(chars.charAt((b >> 18) & 0x3F));
            sb.append(chars.charAt((b >> 12) & 0x3F));
            sb.append(i + 1 < data.length ? chars.charAt((b >> 6) & 0x3F) : '=');
            sb.append(i + 2 < data.length ? chars.charAt(b & 0x3F) : '=');
        }
        return sb.toString();
    }

    static String friendlySize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1048576) return (bytes / 1024) + " KB";
        return (bytes / 1048576) + " MB";
    }

    static String[] split(String s, char delim) {
        Vector v = new Vector();
        int start = 0;
        for (int i = 0; i <= s.length(); i++) {
            if (i == s.length() || s.charAt(i) == delim) {
                v.addElement(s.substring(start, i));
                start = i + 1;
            }
        }
        String[] r = new String[v.size()];
        v.copyInto(r);
        return r;
    }
}
