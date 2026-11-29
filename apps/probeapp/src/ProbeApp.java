import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;

public class ProbeApp extends UiApplication {
    public static void main(String[] args) {
        ProbeApp app = new ProbeApp();
        app.enterEventDispatcher();
    }

    private static long GUID = 0xABCD123456789L;

    static void log(String s) {
        try {
            EventLogger.logEvent(GUID, s.getBytes(), EventLogger.ALWAYS_LOG);
        } catch (Throwable t) {}
    }

    ProbeApp() {
        try {
            EventLogger.register(GUID, "ProbeApp", EventLogger.VIEWER_STRING);
        } catch (Throwable t) {}

        final StringBuffer sb = new StringBuffer();
        sb.append("ProbeApp v6\n");

        // Device info
        try {
            sb.append("PIN=0x" + Integer.toHexString(DeviceInfo.getDeviceId()) + "\n");
            sb.append("Bat=" + DeviceInfo.getBatteryLevel() + "%\n");
            sb.append("SW=" + DeviceInfo.getSoftwareVersion() + "\n");
        } catch (Throwable t) { sb.append("DevInfo:ERR\n"); }

        // Scan for internal classes that might give native access
        String[] classes = {
            // NVS / persistent store internals
            "net.rim.device.api.system.PersistentStore",
            "net.rim.device.api.system.PersistentObject",
            "net.rim.device.api.system.RuntimeStore",
            "net.rim.device.api.system.CodeModuleManager",
            "net.rim.device.api.system.CodeSigningKey",
            "net.rim.device.api.system.ControlledAccess",
            "net.rim.device.api.system.ApplicationManager",
            "net.rim.device.api.system.ApplicationDescriptor",
            // Low-level / internal
            "net.rim.device.api.system.Memory",
            "net.rim.device.api.system.ObjectGroup",
            "net.rim.device.api.system.USBPort",
            "net.rim.device.api.system.Backlight",
            "net.rim.device.api.system.Radio",
            "net.rim.device.api.system.RadioInfo",
            "net.rim.device.api.system.NativeUtil",
            "net.rim.device.api.system.RealtimeClockListener",
            "net.rim.device.api.system.SystemListener2",
            // Internal packages
            "net.rim.device.internal.system.NVStore",
            "net.rim.device.internal.system.NativeStore",
            "net.rim.device.internal.system.FlashMemory",
            "net.rim.device.internal.system.DeviceConfig",
            "net.rim.device.internal.system.Security",
            "net.rim.device.cldc.system.NVStore",
            "net.rim.device.cldc.system.NativeStore",
            "net.rim.device.cldc.io.NativeIO",
            "net.rim.device.cldc.io.NativeStream",
            "com.rim.device.system.NVStore",
            "com.rim.device.system.internal.NVStore",
            "com.rim.bes.system.NVStore",
            // IT policy (might expose config)
            "net.rim.device.api.itpolicy.ITPolicy",
            "net.rim.device.api.system.ITPolicy",
            "net.rim.device.internal.itpolicy.ITPolicy",
            // CodeModuleManager internals
            "net.rim.device.internal.system.CodeModuleManager",
            "net.rim.device.internal.system.CodeSigning",
            "net.rim.device.internal.system.ModuleManager",
            // Flash / storage
            "net.rim.device.api.io.file.FileSystemJournal",
            "net.rim.device.api.io.NativeIOManager",
            "net.rim.device.internal.io.FlashStore",
            "net.rim.device.internal.io.NativeFlash",
            // USB
            "net.rim.device.api.system.USBPortListener",
            "net.rim.device.internal.system.USBDriver",
            "net.rim.device.internal.usb.USBNative",
            // Crypto that might use native keys
            "net.rim.device.api.crypto.CryptoSmartCardSession",
            "net.rim.device.api.crypto.keystore.DeviceKeyStore",
            "net.rim.device.internal.crypto.NativeCrypto",
        };

        int found = 0;
        int notfound = 0;
        for (int i = 0; i < classes.length; i++) {
            try {
                Class c = Class.forName(classes[i]);
                sb.append("Y " + classes[i] + "\n");
                log("FOUND: " + classes[i]);
                found++;
            } catch (ClassNotFoundException e) {
                notfound++;
            } catch (Throwable t) {
                sb.append("E " + classes[i] + ":" + t.getClass().getName() + "\n");
                log("ERR: " + classes[i] + ":" + t.getClass().getName());
            }
        }
        sb.append("\n" + found + " found, " + notfound + " not\n");
        log("SCAN: " + found + " found, " + notfound + " not");

        // Try PersistentStore
        try {
            long key = 0xDEADBEEF12345L;
            PersistentObject po = PersistentStore.getPersistentObject(key);
            sb.append("\nPersistentStore=OK obj=" + (po != null) + "\n");
            Object contents = po.getContents();
            sb.append("contents=" + (contents == null ? "null" : contents.getClass().getName()) + "\n");
        } catch (Throwable t) {
            sb.append("\nPersistentStore:ERR:" + t.getClass().getName() + "\n");
        }

        // Try RuntimeStore
        try {
            RuntimeStore rs = RuntimeStore.getRuntimeStore();
            sb.append("RuntimeStore=OK\n");
        } catch (Throwable t) {
            sb.append("RuntimeStore:ERR:" + t.getClass().getName() + "\n");
        }

        // Try CodeModuleManager
        try {
            int h = CodeModuleManager.getModuleHandle("probeapp");
            sb.append("CMM probeapp=" + h + "\n");
            if (h != 0) {
                sb.append("  ver=" + CodeModuleManager.getModuleVersion(h) + "\n");
                sb.append("  size=" + CodeModuleManager.getModuleCodeSize(h) + "\n");
            }
            int netH = CodeModuleManager.getModuleHandle("net_rim_cldc");
            sb.append("CMM net_rim_cldc=" + netH + "\n");
        } catch (Throwable t) {
            sb.append("CMM:ERR:" + t.getClass().getName() + "\n");
        }

        // Try ApplicationManager
        try {
            ApplicationManager am = ApplicationManager.getApplicationManager();
            sb.append("AppMgr=OK\n");
        } catch (Throwable t) {
            sb.append("AppMgr:ERR:" + t.getClass().getName() + "\n");
        }

        log("PROBE_DONE");

        final String txt = sb.toString();
        pushScreen(new MainScreen() {{
            setTitle("ProbeApp v6");
            add(new RichTextField(txt));
        }});
    }
}
