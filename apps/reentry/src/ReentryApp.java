import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.EventLogger;
import net.rim.device.api.system.Clipboard;
import javax.microedition.io.*;
import java.io.*;
import java.util.*;

/**
 * On-device /reentry server for BB 9900 (OS 7.1.0.342).
 *
 * Starts a localhost HTTP server (127.0.0.1:8080) that serves the same six
 * stage pages and state machine as reentry/web/dyn_server_v2.py, then opens
 * the BlackBerry Browser at http://127.0.0.1:8080/reentry?force=1.
 * No computer or Wi-Fi host is needed after installing this app.
 */
public class ReentryApp extends UiApplication {
    static final long LOG_GUID = 0x52454E5452590001L;
    static ReentryApp inst;
    RichTextField statusField;
    static Object statusLock = new Object();
    static String statusText = "Starting on-device reentry server...";
    static String forceUrl = "";
    static String plainUrl = "";
    static Server server;

    static void elog(String s) {
        try {
            EventLogger.logEvent(LOG_GUID, ("REENTRY: " + s).getBytes("UTF-8"), EventLogger.ALWAYS_LOG);
        } catch (Throwable t) {}
    }

    public static void main(String[] args) {
        new ReentryApp().enterEventDispatcher();
    }

    public ReentryApp() {
        inst = this;
        MainScreen scr = new MainScreen();
        scr.setTitle("Reentry (on-device)");
        statusField = new RichTextField(statusText);
        scr.add(statusField);
        scr.add(new RichTextField("Instructions: 1) Tap Copy URL. 2) Open BlackBerry Browser. 3) Paste/type the URL in the address bar. Keep Reentry running in the background; if Browser closes, use the plain URL without force=1."));
        ButtonField copyBtn = new ButtonField("Copy URL to clipboard", ButtonField.CONSUME_CLICK);
        copyBtn.setRunnable(new Runnable() {
            public void run() { copyUrl(); }
        });
        scr.add(copyBtn);
        pushScreen(scr);
        try {
            elog("APP START v1.0.4");
            try { EventLogger.register(LOG_GUID, "Reentry", EventLogger.VIEWER_STRING); } catch (Throwable t) {}
            if (server == null) {
                server = new Server();
                server.start();
            }
        } catch (Throwable t) {
            elog("SERVER CTOR ERROR: " + t);
            setStatus("Server error: " + t);
            return;
        }
        // NOTE: do NOT statically reference net.rim.blackberry.api.browser.*:
        // BrowserSession is a secure API and the unsigned module fails at
        // launch with "attempts to access a secure API".  The app therefore
        // shows the bound URL and has a Copy URL button; the user opens
        // the Browser manually and pastes/types it.
        setStatus("Starting local server...");
    }

    static void copyUrl() {
        String url = forceUrl.length() > 0 ? forceUrl : plainUrl;
        if (url.length() == 0) {
            setStatus("Server not bound yet; wait a second and tap again.");
            return;
        }
        try {
            Clipboard.getClipboard().put(url);
            elog("COPY URL " + url);
            setStatus("URL copied to clipboard:\n" + url + "\nOpen Browser and paste (Menu > Paste) or type it.");
        } catch (Throwable t) {
            elog("COPY FAIL " + t);
            setStatus("Clipboard failed (" + t + "). Type this URL in Browser:\n" + url);
        }
    }

    static void setStatus(String s) {
        statusText = s;
        elog("STATUS: " + s.replace('\n', ' '));
        try {
            UiApplication.getUiApplication().invokeLater(new Runnable() {
                public void run() {
                    if (inst != null && inst.statusField != null) inst.statusField.setText(statusText);
                }
            });
        } catch (Throwable t) {}
    }

    // ------------------------------------------------------------------
    static class Server extends Thread {
        static final String WAIT_HTML = "<html><head><meta http-equiv=\"refresh\" content=\"1;url=/reentry?go=1\"></head><body>waiting for next stage<br><a href=\"/reentry\">reload</a></body></html>";
        static final String DONE_HTML = "<html><head><meta charset=\"utf-8\"><title>reentry</title></head><body><h3>Reentry complete</h3><p>TLS 1.2 patch is active until the Browser process is closed or the phone reboots.</p><p>Tap the Reentry app again after a reboot.</p></body></html>";
        static final String[] STAGE_KINDS = {"scan", "baseline", "encdec", "snitrust", "cipher", "verify"};
        static final String[] STAGE_PREFIX = {"S286", "S287", "S288", "S289", "S292", "S290"};
        static final String[] STAGE_LETTER = {"S", "A", "B", "C", "D", "V"};
        static final String[] NEED_MARKERS = {"P2","P5","P6","P8","P7","D1","D6","CH","VSC","SD"};

        Hashtable markers = new Hashtable();
        Hashtable bases = null;
        Hashtable retries = new Hashtable();
        String phase = "idle";
        String runId = "";
        int runCounter = 0;
        String kind = null;
        String pendingHtml = null;
        String pendingSid = null;
        String pendingKind = null;
        String currentSid = "";
        boolean statusOk = false;
        long lastReq = 0;

        public void run() {
            // BBOS protocol handlers differ from standard MIDP: the
            // "serversocket" scheme is absent on 342 (ConnectionNotFoundException:
            // net.rim.device.cldc.io.serversocket.protocol), and a client-style
            // socket URL without interface params falls back to cellular
            // ("APN is not specified").  Try the plausible server forms and
            // log every attempt to the device event log (read via USB
            // jl_eventlog.py) as well as the status field.
            String[] urls = new String[] {
                "socket://:8080;interface=wifi;deviceside=true",
                "socket://:8080;interface=wifi",
                "socket://:8080;deviceside=true",
                "socket://:8080",
                "socket://127.0.0.1:8080;interface=wifi;deviceside=true",
                "socket://127.0.0.1:8080;interface=wifi",
                "socket://127.0.0.1:8080;deviceside=true",
                "socket://127.0.0.1:8080",
                "socket://0.0.0.0:8080;interface=wifi;deviceside=true",
                "socket://0.0.0.0:8080",
                "serversocket://:8080",
                "socket://:8080;deviceside=false",
                "socket://:8080;deviceside=false;ConnectionType=mds-public",
                "socket://:8080;interface=net"
            };
            StreamConnectionNotifier ss = null;
            String err = "";
            for (int i = 0; i < urls.length && ss == null; i++) {
                try {
                    elog("BIND TRY " + urls[i]);
                    ss = (StreamConnectionNotifier) Connector.open(urls[i]);
                    String info = "";
                    String host = "";
                    int port = 8080;
                    try {
                        ServerSocketConnection ssc = (ServerSocketConnection) ss;
                        host = ssc.getLocalAddress();
                        port = ssc.getLocalPort();
                        info = " local=" + host + ":" + port;
                    } catch (Throwable t) {}
                    if (host == null || host.length() == 0) host = "127.0.0.1";
                    ReentryApp.forceUrl = "http://" + host + ":" + port + "/reentry?force=1";
                    ReentryApp.plainUrl = "http://" + host + ":" + port + "/reentry";
                    elog("BIND OK " + urls[i] + info + " url=" + ReentryApp.forceUrl);
                    ReentryApp.setStatus("Server listening:\n" + ReentryApp.forceUrl + "\nTap Copy URL, then open Browser and paste.");
                } catch (Throwable t) {
                    elog("BIND FAIL " + urls[i] + " -> " + t);
                    err = urls[i] + ": " + t;
                }
            }
            if (ss == null) {
                elog("BIND ALL FAILED");
                ReentryApp.setStatus("Bind failed: " + err);
                return;
            }
            while (true) {
                StreamConnection c = null;
                try {
                    c = ss.acceptAndOpen();
                    handleConn(c);
                } catch (Throwable t) {
                    // ignore per-connection errors
                } finally {
                    try { if (c != null) c.close(); } catch (Throwable t) {}
                }
            }
        }

        void handleConn(StreamConnection c) {
            try {
                InputStream in = c.openInputStream();
                OutputStream out = c.openOutputStream();
                byte[] buf = new byte[4096];
                int n = 0;
                while (n < buf.length) {
                    int r = in.read();
                    if (r < 0) break;
                    buf[n++] = (byte) r;
                    if (n >= 4 && buf[n-4] == '\r' && buf[n-3] == '\n' && buf[n-2] == '\r' && buf[n-1] == '\n') break;
                }
                String req = new String(buf, 0, n, "UTF-8");
                int eol = req.indexOf('\r');
                if (eol < 0) eol = req.indexOf('\n');
                String line = (eol >= 0) ? req.substring(0, eol) : req;
                int sp1 = line.indexOf(' ');
                int sp2 = (sp1 >= 0) ? line.indexOf(' ', sp1 + 1) : -1;
                if (sp1 < 0 || sp2 < 0) { send(out, "400 Bad Request", "text/plain", "bad"); return; }
                String target = line.substring(sp1 + 1, sp2);
                String path = target;
                String query = "";
                int q = target.indexOf('?');
                if (q >= 0) { path = target.substring(0, q); query = target.substring(q + 1); }
                if (path.equals("/f")) { path = "/reentry"; query = "force=1"; }
                else if (path.equals("/r")) { path = "/reentry"; query = ""; }
                if (path.equals("/b")) {
                    String e = getParam(query, "e");
                    handleBeacon(e);
                    send(out, "200 OK", "text/plain", "OK");
                } else if (path.equals("/reentry") || path.equals("/") || path.equals("/reentry.html")) {
                    String html = handleReentry(path, query);
                    send(out, "200 OK", "text/html; charset=utf-8", html);
                } else if (path.equals("/wait")) {
                    send(out, "200 OK", "text/html; charset=utf-8", WAIT_HTML);
                } else if (path.equals("/stage.js")) {
                    String js = "";
                    send(out, "200 OK", "application/javascript; charset=utf-8", js);
                } else {
                    send(out, "404 Not Found", "text/plain", "not found");
                }
            } catch (Throwable t) {
                // ignore
            }
        }

        void send(OutputStream out, String status, String ctype, String body) throws IOException {
            byte[] b = body.getBytes("UTF-8");
            String h = "HTTP/1.1 " + status + "\r\nContent-Type: " + ctype +
                "\r\nContent-Length: " + b.length + "\r\nCache-Control: no-store, no-cache, must-revalidate\r\nConnection: close\r\n\r\n";
            out.write(h.getBytes("UTF-8"));
            out.write(b);
            out.flush();
        }

        static String getParam(String query, String key) {
            if (query.length() == 0) return "";
            int i = 0;
            while (i < query.length()) {
                int amp = query.indexOf('&', i);
                if (amp < 0) amp = query.length();
                String part = query.substring(i, amp);
                int eq = part.indexOf('=');
                String k = (eq >= 0) ? part.substring(0, eq) : part;
                String v = (eq >= 0) ? part.substring(eq + 1) : "";
                if (k.equals(key)) return urlDecode(v);
                i = amp + 1;
            }
            return "";
        }

        static boolean hasParam(String query, String key) {
            if (query.length() == 0) return false;
            int i = 0;
            while (i < query.length()) {
                int amp = query.indexOf('&', i);
                if (amp < 0) amp = query.length();
                String part = query.substring(i, amp);
                int eq = part.indexOf('=');
                String k = (eq >= 0) ? part.substring(0, eq) : part;
                if (k.equals(key)) return true;
                i = amp + 1;
            }
            return false;
        }

        static int hexVal(char c) {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        static String urlDecode(String s) {
            StringBuffer sb = new StringBuffer();
            int i = 0;
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == '%' && i + 2 < s.length()) {
                    int h = hexVal(s.charAt(i + 1));
                    int l = hexVal(s.charAt(i + 2));
                    if (h >= 0 && l >= 0) {
                        sb.append((char) ((h << 4) | l));
                        i += 3;
                        continue;
                    }
                } else if (c == '+') {
                    sb.append(' ');
                    i++;
                    continue;
                }
                sb.append(c);
                i++;
            }
            return sb.toString();
        }

        static String replaceAll(String s, String from, String to) {
            int idx = s.indexOf(from);
            if (idx < 0) return s;
            StringBuffer sb = new StringBuffer();
            int start = 0;
            while (idx >= 0) {
                sb.append(s.substring(start, idx));
                sb.append(to);
                start = idx + from.length();
                idx = s.indexOf(from, start);
            }
            sb.append(s.substring(start));
            return sb.toString();
        }

        static long parseHex(String s) {
            s = s.trim();
            if (s.startsWith("0x") || s.startsWith("0X")) s = s.substring(2);
            long v = 0;
            for (int i = 0; i < s.length(); i++) {
                int d = hexVal(s.charAt(i));
                if (d < 0) break;
                v = (v << 4) | (long) d;
            }
            return v & 0xffffffffL;
        }

        static String hx(long v) {
            char[] d = {'0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'};
            long x = v & 0xffffffffL;
            if (x == 0) return "0";
            StringBuffer sb = new StringBuffer();
            while (x != 0) { sb.append(d[(int)(x & 15L)]); x >>>= 4; }
            return sb.toString();
        }
        static String hex(long v) { return "0x" + hx(v); }

        static long descOff(long base) { return (((base >> 20) & 0xfffL) * 4L) & 0xffffffffL; }

        static int stageIndex(String k) {
            for (int i = 0; i < STAGE_KINDS.length; i++) if (STAGE_KINDS[i].equals(k)) return i;
            return -1;
        }

        static String two(int v) {
            String s = Integer.toString(v);
            return s.length() < 2 ? "0" + s : s;
        }

        static String nowHHMMSS() {
            Calendar cal = Calendar.getInstance();
            return two(cal.get(Calendar.HOUR_OF_DAY)) + two(cal.get(Calendar.MINUTE)) + two(cal.get(Calendar.SECOND));
        }

        // ---------------- state machine (mirrors reentry/web/dyn_server_v2.py) ----------------
        synchronized void startRun() {
            runCounter++;
            runId = nowHHMMSS() + runCounter;
            phase = "active";
            kind = "scan";
            pendingHtml = null;
            pendingSid = null;
            pendingKind = null;
            markers = new Hashtable();
            bases = null;
            statusOk = false;
            currentSid = "";
            retries = new Hashtable();
            setPending("scan");
        }

        synchronized void setPending(String k) {
            String sid = "R" + runId + STAGE_LETTER[stageIndex(k)];
            String html = renderStage(k, ("scan".equals(k) ? null : bases), runId);
            pendingHtml = html;
            pendingSid = sid;
            pendingKind = k;
        }

        synchronized void retryStage(String k) {
            int n = 0;
            Integer rv = (Integer) retries.get(k);
            if (rv != null) n = rv.intValue();
            if (n < 20) {
                retries.put(k, new Integer(n + 1));
                statusOk = false;
                setPending(k);
            } else {
                phase = "done";
                kind = null;
            }
        }

        synchronized String handleReentry(String path, String query) {
            long now = System.currentTimeMillis();
            boolean bare = query.length() == 0;
            boolean forced = hasParam(query, "force") || hasParam(query, "start") || hasParam(query, "r");
            boolean haveGo = hasParam(query, "go");
            boolean started = false;
            if (forced || "idle".equals(phase) || ("done".equals(phase) && (now - lastReq) > 10000L)) {
                startRun();
                started = true;
            }
            lastReq = now;
            if (haveGo && "active".equals(phase) && pendingHtml == null && stageIndex(kind) >= 0) {
                retryStage(kind);
            }
            if (!started && !forced && "done".equals(phase) && pendingHtml == null) {
                return DONE_HTML;
            }
            if (pendingHtml != null && (started || haveGo)) {
                String html = pendingHtml;
                String sid = pendingSid;
                String pk = pendingKind;
                pendingHtml = null;
                pendingSid = null;
                pendingKind = null;
                currentSid = sid;
                kind = pk;
                statusOk = false;
                ReentryApp.setStatus("Stage " + pk + " (" + sid + ")");
                return html;
            }
            return WAIT_HTML;
        }

        synchronized void handleBeacon(String e) {
            if (!"active".equals(phase)) return;
            if (e != null) elog("BEACON " + (e.length() > 180 ? e.substring(0, 180) : e));
            // scan markers S286_<NAME> 0x...
            if (e.startsWith("S286_")) {
                int sp = e.indexOf(' ');
                if (sp > 5) {
                    String nm = e.substring(5, sp);
                    if (nm.equals("P2") || nm.equals("P5") || nm.equals("P6") || nm.equals("P8") ||
                        nm.equals("P7") || nm.equals("D1") || nm.equals("D6") || nm.equals("CH") ||
                        nm.equals("VSC") || nm.equals("SD")) {
                        long v = parseHex(e.substring(sp + 1));
                        markers.put(nm, hx(v));
                        if (markers.size() >= NEED_MARKERS.length) ReentryApp.setStatus("Scan markers collected");
                        return;
                    }
                }
            }
            int si = stageIndex(kind);
            if (si >= 0) {
                String pref = STAGE_PREFIX[si];
                if (e.startsWith(pref + "_STATUS")) {
                    int st = e.indexOf("st=");
                    if (st >= 0 && st + 11 <= e.length()) {
                        statusOk = e.substring(st + 3, st + 11).equalsIgnoreCase("600d0001");
                    }
                    return;
                }
            }
            if (e.startsWith("S286_REOPEN") && "scan".equals(kind)) {
                boolean ok = true;
                for (int i = 0; i < NEED_MARKERS.length; i++) if (!markers.containsKey(NEED_MARKERS[i])) ok = false;
                if (ok) {
                    try {
                        bases = computeBases(markers);
                        kind = "baseline";
                        statusOk = false;
                        setPending("baseline");
                    } catch (Throwable t) {
                        elog("MARKERS " + markers.toString());
                        ReentryApp.setStatus("Base compute error: " + t);
                        phase = "done";
                    }
                } else phase = "done";
                return;
            }
            if (e.startsWith("S287_REOPEN") && "baseline".equals(kind)) { advance("encdec"); return; }
            if (e.startsWith("S288_REOPEN") && "encdec".equals(kind)) { advance("snitrust"); return; }
            if (e.startsWith("S289_REOPEN") && "snitrust".equals(kind)) { advance("cipher"); return; }
            if (e.startsWith("S292_REOPEN") && "cipher".equals(kind)) { advance("verify"); return; }
            if (e.startsWith("S290_DONE") && "verify".equals(kind)) {
                phase = "done";
                kind = null;
                ReentryApp.setStatus("Reentry complete. You can close the Browser and use HTTPS.\nTap the app again after any reboot.");
                return;
            }
        }

        void advance(String nextKind) {
            if (statusOk) {
                kind = nextKind;
                statusOk = false;
                setPending(nextKind);
            } else {
                phase = "done";
            }
        }

        // ---------------- bases / tokens / rendering ----------------
        static Hashtable computeBases(Hashtable m) throws Exception {
            long P2 = parseHex((String) m.get("P2")) - 0xbafL;
            long P5 = parseHex((String) m.get("P5")) - 0xbafL;
            long P6 = parseHex((String) m.get("P6")) - 0xbafL;
            long P8 = parseHex((String) m.get("P8")) - 0xbafL;
            long D1 = parseHex((String) m.get("D1")) - 0x300L;
            long D6 = parseHex((String) m.get("D6")) - 0x100L;
            long VSC = parseHex((String) m.get("VSC"));
            long CH;
            if (VSC != 0L) {
                CH = VSC + 0xbbL;
            } else {
                CH = parseHex((String) m.get("CH")) - 0x1c2L;
                VSC = CH - 0xbbL;
            }
            long P7 = parseHex((String) m.get("P7")) - 0x134L;
            long SD = parseHex((String) m.get("SD"));
            if ((P7 & 0xfffL) != 0L || (CH & 0xfffL) != 0L) throw new Exception("misaligned base");
            if (P2 < 0x40000000L || P2 >= 0x48000000L || P6 < 0x40000000L || P6 >= 0x48000000L ||
                CH < 0x40000000L || CH >= 0x48000000L) throw new Exception("implausible scan base");
            Hashtable b = new Hashtable();
            b.put("P2", new Long(P2 & 0xffffffffL));
            b.put("P5", new Long(P5 & 0xffffffffL));
            b.put("P6", new Long(P6 & 0xffffffffL));
            b.put("P8", new Long(P8 & 0xffffffffL));
            b.put("P7", new Long(P7 & 0xffffffffL));
            b.put("D1", new Long(D1 & 0xffffffffL));
            b.put("D6", new Long(D6 & 0xffffffffL));
            b.put("CH", new Long(CH & 0xffffffffL));
            b.put("VSC", new Long(VSC & 0xffffffffL));
            b.put("SD", new Long(SD & 0xffffffffL));
            return b;
        }

        static void putTok(Hashtable t, String k, long v) { t.put(k, hex(v)); }

        static Hashtable makeTokens(Hashtable b) {
            Hashtable t = new Hashtable();
            long P2 = ((Long) b.get("P2")).longValue();
            long P5 = ((Long) b.get("P5")).longValue();
            long P6 = ((Long) b.get("P6")).longValue();
            long P8 = ((Long) b.get("P8")).longValue();
            long P7 = ((Long) b.get("P7")).longValue();
            long D1 = ((Long) b.get("D1")).longValue();
            long D6 = ((Long) b.get("D6")).longValue();
            long CH = ((Long) b.get("CH")).longValue();
            long VSC = ((Long) b.get("VSC")).longValue();
            long SD = ((Long) b.get("SD")).longValue();
            putTok(t, "@@P2@@", P2);
            putTok(t, "@@P5@@", P5);
            putTok(t, "@@P6@@", P6);
            putTok(t, "@@P8@@", P8);
            putTok(t, "@@P7@@", P7);
            putTok(t, "@@D1@@", D1);
            putTok(t, "@@D6@@", D6);
            putTok(t, "@@CH@@", CH);
            putTok(t, "@@VSC@@", VSC);
            putTok(t, "@@SD@@", SD);
            putTok(t, "@@D_P8@@", descOff(P8));
            putTok(t, "@@D_P5@@", descOff(P5));
            putTok(t, "@@D_P2@@", descOff(P2));
            putTok(t, "@@D_P6@@", descOff(P6));
            putTok(t, "@@D_P7@@", descOff(P7));
            putTok(t, "@@D_CH@@", descOff(CH));
            putTok(t, "@@D_VSC@@", descOff(VSC));
            putTok(t, "@@D_D1@@", descOff(D1));
            putTok(t, "@@D_D6@@", descOff(D6));
            putTok(t, "@@D_SD@@", descOff(SD));
            putTok(t, "@@ENC@@", P6 + 0x537L);
            putTok(t, "@@DEC@@", P2 + 0x1efL);
            putTok(t, "@@P6_500@@", P6 + 0x500L);
            putTok(t, "@@P6_520@@", P6 + 0x520L);
            putTok(t, "@@P6_540@@", P6 + 0x540L);
            putTok(t, "@@P6_560@@", P6 + 0x560L);
            putTok(t, "@@P6_580@@", P6 + 0x580L);
            putTok(t, "@@P2_1E0@@", P2 + 0x1e0L);
            putTok(t, "@@P2_200@@", P2 + 0x200L);
            putTok(t, "@@P2_220@@", P2 + 0x220L);
            putTok(t, "@@P2_240@@", P2 + 0x240L);
            putTok(t, "@@P2_260@@", P2 + 0x260L);
            putTok(t, "@@CH_1C2@@", CH + 0x1c2L);
            putTok(t, "@@CH_1C3@@", CH + 0x1c3L);
            putTok(t, "@@CH_2EB@@", CH + 0x2ebL);
            putTok(t, "@@CH_2EC@@", CH + 0x2ecL);
            putTok(t, "@@CH_2E0@@", CH + 0x2e0L);
            putTok(t, "@@CH_300@@", CH + 0x300L);
            putTok(t, "@@CH_320@@", CH + 0x320L);
            putTok(t, "@@CH_340@@", CH + 0x340L);
            putTok(t, "@@CH_346@@", CH + 0x346L);
            putTok(t, "@@CH_347@@", CH + 0x347L);
            putTok(t, "@@VSC1@@", VSC + 1L);
            putTok(t, "@@VSC_LINE@@", VSC & ~0x1fL);
            putTok(t, "@@P8_100@@", P8 + 0x100L);
            putTok(t, "@@P8_9CA@@", P8 + 0x9caL);
            putTok(t, "@@D1_300@@", D1 + 0x300L);
            putTok(t, "@@D6_100@@", D6 + 0x100L);
            putTok(t, "@@D1_AA1@@", D1 + 0xaa1L);
            return t;
        }

        static String renderStage(String k, Hashtable b, String runId) {
            String js = Templates.get(k);
            // on-device: the scan stage first triggers an HTTPS request to load the
            // TLS/crypto module into the browser process; a closed 127.0.0.1 port
            // never loads it (scan markers all zero -> misaligned base), so use a
            // reachable public HTTPS host for that trigger. Other early-stage dev
            // host probes are rewritten to closed local ports and ignored.
            if ("scan".equals(k)) {
                js = replaceAll(js, "https://192.168.1.75:8445/probe", "https://example.com/");
            }
            js = replaceAll(js, "192.168.1.75", "127.0.0.1");
            if (b != null) {
                Hashtable t = makeTokens(b);
                Enumeration en = t.keys();
                while (en.hasMoreElements()) {
                    String tok = (String) en.nextElement();
                    js = replaceAll(js, tok, (String) t.get(tok));
                }
            }
            int si = stageIndex(k);
            String sid = "R" + runId + STAGE_LETTER[si];
            js = replaceAll(js, "var STAGE_ID=\"S292\";", "var STAGE_ID=\"" + sid + "\";");
            js = replaceAll(js, "var STAGE_ID=\"S290\";", "var STAGE_ID=\"" + sid + "\";");
            // generic STAGE_ID rewrite for all stage templates
            int p = js.indexOf("var STAGE_ID=\"");
            if (p >= 0) {
                int q1 = js.indexOf('"', p + 13);
                int q2 = (q1 >= 0) ? js.indexOf('"', q1 + 1) : -1;
                if (q1 >= 0 && q2 > q1) {
                    js = js.substring(0, q1 + 1) + sid + js.substring(q2);
                }
            }
            String cleanup = "\n;try{if(typeof strings!=='undefined')strings=null;if(typeof safety!=='undefined')safety=null;if(typeof A!=='undefined')A=null;if(typeof B!=='undefined')B=null;if(typeof C!=='undefined')C=null;if(typeof D!=='undefined')D=null;if(typeof M!=='undefined')M=null;if(typeof leakLens!=='undefined')leakLens=null;if(typeof leakTmpls!=='undefined')leakTmpls=null;if(typeof spr!=='undefined')spr=null;if(typeof mapLens!=='undefined')mapLens=null;if(typeof mapTmpls!=='undefined')mapTmpls=null;if(typeof mapSpray!=='undefined')mapSpray=null;if(typeof bits!=='undefined')bits=null;if(typeof chars!=='undefined')chars=null;if(typeof code!=='undefined')code=null;if(typeof st!=='undefined')st=null;if(typeof arr!=='undefined')arr=null;if(typeof by!=='undefined')by=null;}catch(e){}\n";
            String head;
            if ("verify".equals(k)) {
                head = "<!doctype html><html><head><meta charset=\"utf-8\"><title>reentry</title></head>";
            } else {
                head = "<!doctype html><html><head><meta charset=\"utf-8\"><title>reentry</title><meta http-equiv=\"refresh\" content=\"2;url=/reentry?go=1\"></head>";
            }
            return head + "<body><pre id=\"out\">reentry loading...</pre><script>\n" + js + cleanup + "\n</script></body></html>";
        }
    }
}
