import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;
import javax.microedition.io.*;
import java.io.*;
import java.lang.reflect.*;

public class BbRemote extends UiApplication {
    static final long GUID = 0xABCD000077730000L;
    static final int LISTEN_PORT = 9090;

    volatile boolean running = true;
    RichTextField statusField;
    StringBuffer logBuf = new StringBuffer();
    StreamConnectionNotifier server;

    public static void main(String[] a) {
        new BbRemote().enterEventDispatcher();
    }

    BbRemote() {
        try { EventLogger.register(GUID, "BbRemote", EventLogger.VIEWER_STRING); } catch (Throwable t) {}
        pushScreen(new RemoteScreen());
        log("BbRemote v3 starting, port " + LISTEN_PORT);
        new Thread(new Runnable() {
            public void run() { acceptLoop(); }
        }).start();
    }

    class RemoteScreen extends MainScreen {
        RemoteScreen() {
            setTitle("BbRemote");
            statusField = new RichTextField("starting...");
            add(statusField);
            add(new SeparatorField());
            add(new RichTextField("TCP " + LISTEN_PORT + ": PING | OPEN <url> | STATUS"));
        }
    }

    void log(final String s) {
        try { EventLogger.logEvent(GUID, s.getBytes(), EventLogger.ALWAYS_LOG); } catch (Throwable t) {}
        synchronized (logBuf) {
            if (logBuf.length() > 1500) logBuf.delete(0, logBuf.length() - 800);
            logBuf.append(s);
            logBuf.append('\n');
        }
        try {
            invokeLater(new Runnable() {
                public void run() {
                    try {
                        if (statusField != null) statusField.setText((running ? "RUNNING :" + LISTEN_PORT + " " : "STOPPED ") + s);
                    } catch (Throwable t) {}
                }
            });
        } catch (Throwable t) {}
    }

    void acceptLoop() {
        String[] urls = new String[] {
            "serversocket://:" + LISTEN_PORT + ";interface=wifi;deviceside=true",
            "serversocket://:" + LISTEN_PORT + ";interface=wifi",
            "serversocket://:" + LISTEN_PORT
        };
        for (int i = 0; i < urls.length && server == null; i++) {
            try {
                server = (StreamConnectionNotifier) Connector.open(urls[i]);
                log("Listening " + urls[i]);
            } catch (Throwable e) {
                log("bind fail " + e);
            }
        }
        if (server == null) { running = false; log("No listener"); return; }
        while (running) {
            try {
                final StreamConnection client = server.acceptAndOpen();
                new Thread(new Runnable() {
                    public void run() { handleClient(client); }
                }).start();
            } catch (Throwable e) {
                log("accept err: " + e);
                try { Thread.sleep(200); } catch (Throwable t) {}
            }
        }
    }

    String readLine(InputStream in) throws IOException {
        StringBuffer sb = new StringBuffer();
        int c;
        while ((c = in.read()) != -1) {
            if (c == '\n') break;
            if (c != '\r' && sb.length() < 2048) sb.append((char) c);
        }
        if (c == -1 && sb.length() == 0) return null;
        return sb.toString();
    }

    void openReflective(final String url) {
        invokeLater(new Runnable() {
            public void run() {
                try {
                    Class bc = Class.forName("net.rim.blackberry.api.browser.Browser");
                    Method gds = bc.getMethod("getDefaultSession", new Class[0]);
                    Object session = gds.invoke(null, new Object[0]);
                    log("session=" + session);
                    Class sc = Class.forName("net.rim.blackberry.api.browser.BrowserSession");
                    Method show = sc.getMethod("showBrowser", new Class[0]);
                    Method disp = sc.getMethod("displayPage", new Class[] { String.class });
                    show.invoke(session, new Object[0]);
                    disp.invoke(session, new Object[] { url });
                    log("opened: " + url);
                } catch (Throwable t) {
                    log("open err: " + t);
                    if (t instanceof InvocationTargetException) {
                        Throwable c = ((InvocationTargetException)t).getTargetException();
                        log("cause: " + c);
                    }
                }
            }
        });
    }

    void handleClient(StreamConnection client) {
        InputStream in = null;
        OutputStream out = null;
        try {
            in = client.openInputStream();
            out = client.openOutputStream();
            String line = readLine(in);
            if (line == null) return;
            line = line.trim();
            log("cmd: " + line);
            if (line.equals("PING")) {
                send(out, "PONG\n");
            } else if (line.equals("STATUS")) {
                send(out, "RUNNING\n");
            } else if (line.startsWith("OPEN ")) {
                final String url = line.substring(5).trim();
                send(out, "OK\n");
                openReflective(url);
            } else {
                send(out, "ERR unknown\n");
            }
        } catch (Throwable e) {
            log("client err: " + e);
        } finally {
            try { if (in != null) in.close(); } catch (Throwable t) {}
            try { if (out != null) out.close(); } catch (Throwable t) {}
            try { client.close(); } catch (Throwable t) {}
        }
    }

    void send(OutputStream out, String s) throws IOException {
        out.write(s.getBytes());
        out.flush();
    }
}
