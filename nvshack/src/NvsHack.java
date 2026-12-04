import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;
import javax.microedition.io.*;
import javax.microedition.io.file.*;
import java.io.*;
import java.util.*;

public class NvsHack extends UiApplication {
    static final long GUID = 0xBB99DEAD00010000L;
    StringBuffer all = new StringBuffer();

    public static void main(String[] args) {
        new NvsHack().enterEventDispatcher();
    }

    void log(String tag, String data) {
        String msg = tag + ":" + data;
        all.append(msg).append('\n');
        try { EventLogger.logEvent(GUID, msg.getBytes("UTF-8"), EventLogger.ALWAYS_LOG); } catch (Throwable t) {}
    }

    NvsHack() {
        try { EventLogger.register(GUID, "NvsHack", EventLogger.VIEWER_STRING); } catch (Throwable t) {}
        log("START", "v24-deep");

        // 1. Test previously-gated APIs (fewer to save space)
        String[] gatedClasses = {
            "net.rim.device.api.system.CodeModuleManager",
            "net.rim.device.api.system.PersistentStore",
            "net.rim.device.api.system.ApplicationManager",
            "net.rim.device.api.system.Backlight",
            "net.rim.device.api.crypto.SHA1Digest",
            "net.rim.device.api.servicebook.ServiceBook",
        };
        for (int i = 0; i < gatedClasses.length; i++) {
            try {
                Class c = Class.forName(gatedClasses[i]);
                String sname = gatedClasses[i].substring(gatedClasses[i].lastIndexOf('.') + 1);
                log("CLS", sname + " OK!!");
            } catch (Throwable t) {
                String sname = gatedClasses[i].substring(gatedClasses[i].lastIndexOf('.') + 1);
                log("CLS", sname + " " + t.getClass().getName());
            }
        }

        // 2. ApplicationDescriptor info about our module
        try {
            ApplicationDescriptor ad = ApplicationDescriptor.currentApplicationDescriptor();
            log("AD", "name=" + ad.getName());
            log("AD", "mod=" + ad.getModuleName());
            log("AD", "flags=0x" + Integer.toHexString(ad.getFlags()));
            log("AD", "ver=" + ad.getVersion());
        } catch (Throwable t) {
            log("AD", "ERR:" + t.getClass().getName());
        }

        // 3. Try getting module handle via string-based invocation
        // (can't call CodeModuleManager directly - bytecode ref causes VerifyError)
        log("CMM", "skipped-directref-causes-verifyerr");

        // 4. Test CodeSigningKey.get with int signer IDs
        try {
            CodeSigningKey k = CodeSigningKey.get(0x424242, "net_rim_os");
            log("CSK", "getRBB_os=" + (k != null ? "GOT" : "null"));
        } catch (Throwable t) {
            log("CSK", "getRBB_os:" + t.getClass().getName());
        }

        // 5. Try CodeSigningKey.get with int overload (signerID, moduleHandle)
        try {
            CodeSigningKey k = CodeSigningKey.get(0x424242, 0);
            log("CSK", "getRBB_0=" + (k != null ? "GOT" : "null"));
        } catch (Throwable t) {
            log("CSK", "getRBB_0:" + t.getClass().getName());
        }

        // 6. Enumerate signing key constants
        try {
            log("KEY", "RBB=" + CodeSigningKey.RBB_SIGNER_ID);
            log("KEY", "RRT=" + CodeSigningKey.RRT_SIGNER_ID);
            log("KEY", "RCR=" + CodeSigningKey.RCR_SIGNER_ID);
            log("KEY", "RCC=" + CodeSigningKey.RCC_SIGNER_ID);
        } catch (Throwable t) {
            log("KEY", "ERR:" + t.getClass().getName());
        }

        // 7. Try ControlledAccess - check if our module is signed
        try {
            CodeSigningKey fakeRBB = new CodeSigningKey(0x424242, new byte[64], "fakeRBB");
            ApplicationDescriptor ad = ApplicationDescriptor.currentApplicationDescriptor();
            log("CA", "fakeKey created ok, checking verify...");
        } catch (Throwable t) {
            log("CA", "fakeKey:" + t.getClass().getName());
        }

        // 8. Try socket and serversocket connectors
        try {
            javax.microedition.io.Connection c = Connector.open("serversocket://:9999");
            log("CONN", "serversocket OK");
            c.close();
        } catch (Throwable t) {
            log("CONN", "serversocket:" + t.getClass().getName() + ":" + t.getMessage());
        }

        try {
            javax.microedition.io.Connection c = Connector.open("socket://127.0.0.1:80");
            log("CONN", "socket OK");
            c.close();
        } catch (Throwable t) {
            log("CONN", "socket:" + t.getClass().getName());
        }

        // 9. Try HTTP via wifi
        try {
            javax.microedition.io.Connection c = Connector.open("http://127.0.0.1/test;interface=wifi");
            log("HTTP", "OK opened");
            c.close();
        } catch (Throwable t) {
            log("HTTP", t.getClass().getName() + ":" + t.getMessage());
        }

        // 10. Try alternative approach: access gated API via system property or file
        try {
            FileConnection fc = (FileConnection) Connector.open("file:///store/home/user/");
            Enumeration e = fc.list();
            int count = 0;
            while (e.hasMoreElements()) { e.nextElement(); count++; }
            fc.close();
            log("FS", "home=" + count);
        } catch (Throwable t) {
            log("FS", "ERR:" + t.getMessage());
        }

        // 11. Device info
        try {
            log("DI", "bat=" + DeviceInfo.getBatteryLevel());
            log("DI", "sw=" + DeviceInfo.getSoftwareVersion());
            log("DI", "pid=0x" + Integer.toHexString(DeviceInfo.getDeviceId()));
        } catch (Throwable t) {}

        log("DONE", "v24");

        final String txt = all.toString();
        pushScreen(new MainScreen() {{
            setTitle("NvsHack v24");
            add(new RichTextField(txt));
        }});
    }
}
