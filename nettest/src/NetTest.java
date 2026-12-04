import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;
import javax.microedition.io.Connector;
import javax.microedition.io.Connection;

// Probes whether an UNSIGNED app may open network connections on this device.
// The point is to tell a PERMISSION/signing block from a mere connectivity failure:
//   - open() throwing ControlledAccessException/SecurityException  => BLOCKED by signing
//   - open() OK, then I/O throwing IOException/timeout             => ALLOWED, just no network
// Results go to the event log so they can be read over USB (bjavaloader eventlog).
public class NetTest extends UiApplication {
    static final long GUID = 0xABCD000013370000L;

    public static void main(String[] a) {
        new NetTest().enterEventDispatcher();
    }

    NetTest() {
        StringBuffer r = new StringBuffer();
        try { EventLogger.register(GUID, "NetTest", EventLogger.VIEWER_STRING); } catch (Throwable t) {}

        // Rigorous raw-socket test on port 443: open, send a real HTTP request,
        // and read actual bytes back. This proves data flows on 443 (not just open()).
        String sockUrl = "socket://example.com:443;interface=wifi;deviceside=true";
        r.append(sockUrl).append("\n  ");
        javax.microedition.io.StreamConnection sc = null;
        try {
            sc = (javax.microedition.io.StreamConnection) Connector.open(sockUrl);
            r.append("OPEN-OK");
            java.io.OutputStream os = sc.openOutputStream();
            os.write("GET / HTTP/1.0\r\nHost: example.com\r\n\r\n".getBytes());
            os.flush();
            java.io.InputStream is = sc.openInputStream();
            byte[] buf = new byte[64];
            int n = is.read(buf);   // blocking read — real bytes over 443
            r.append(" READ=").append(n).append("bytes");
            if (n > 0) {
                String head = new String(buf, 0, Math.min(n, 20));
                r.append(" [").append(head.trim()).append("]");
            }
            is.close(); os.close();
        } catch (Throwable t) {
            r.append("ERR=").append(t.getClass().getName());
            String m = t.getMessage(); if (m != null) r.append(":").append(m);
        } finally {
            if (sc != null) try { sc.close(); } catch (Throwable t) {}
        }
        r.append("\n");

        // Also re-check native HTTPS and plain HTTP for the record.
        String[] urls = {
            "https://example.com/;interface=wifi;deviceside=true",
            "http://example.com/;interface=wifi;deviceside=true"
        };
        for (int i = 0; i < urls.length; i++) {
            r.append(urls[i]).append("\n  ");
            Connection c = null;
            try {
                c = Connector.open(urls[i]);
                r.append("OPEN-OK");
                try {
                    if (c instanceof javax.microedition.io.HttpConnection) {
                        int code = ((javax.microedition.io.HttpConnection) c).getResponseCode();
                        r.append(" IO-OK code=").append(code);
                    }
                } catch (Throwable io) {
                    r.append(" IO-ERR=").append(io.getClass().getName());
                    String m = io.getMessage(); if (m != null) r.append(":").append(m);
                }
            } catch (Throwable t) {
                r.append("OPEN-ERR=").append(t.getClass().getName());
                String m = t.getMessage(); if (m != null) r.append(":").append(m);
            } finally {
                if (c != null) try { c.close(); } catch (Throwable t) {}
            }
            r.append("\n");
        }

        final String txt = r.toString();
        try { EventLogger.logEvent(GUID, ("NETTEST:\n" + txt).getBytes(), EventLogger.ALWAYS_LOG); } catch (Throwable t) {}
        pushScreen(new MainScreen() {{
            setTitle("NetTest v2");
            add(new RichTextField(txt));
        }});
    }
}
