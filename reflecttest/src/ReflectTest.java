import javax.microedition.midlet.MIDlet;
import javax.microedition.lcdui.*;
import java.lang.reflect.*;

/**
 * Unsigned test app that probes API access via reflection.
 * Only imports basic MIDP/CLDC classes — no BB protected APIs in the import table.
 * At runtime, uses Class.forName + Method.invoke to access protected APIs.
 */
public class ReflectTest extends MIDlet implements CommandListener {
    private Form form;
    private Command exitCmd;

    public void startApp() {
        form = new Form("Reflect");
        exitCmd = new Command("Exit", Command.EXIT, 1);
        form.addCommand(exitCmd);
        form.setCommandListener(this);
        Display.getDisplay(this).setCurrent(form);

        log("=== ReflectTest ===");
        log("Module loaded OK");

        // Test 1: Can we load a protected class?
        testClassLoad("net.rim.device.api.system.DeviceInfo", "DeviceInfo");
        testClassLoad("net.rim.device.api.system.PersistentStore", "PersistentStore");
        testClassLoad("net.rim.device.api.system.CodeModuleManager", "CMM");
        testClassLoad("net.rim.device.api.io.FileConnection", "FileConn");
        testClassLoad("net.rim.device.api.system.RuntimeStore", "RuntimeStore");
        testClassLoad("javax.microedition.io.Connector", "Connector");

        // Test 2: Can we call a static method via reflection?
        testStaticCall();

        // Test 3: Can we read system properties?
        testSysProps();

        log("=== DONE ===");
    }

    void testClassLoad(String name, String label) {
        try {
            Class c = Class.forName(name);
            log(label + ": LOADED (" + c.getName() + ")");
            // List methods
            try {
                Method[] ms = c.getMethods();
                log("  methods: " + ms.length);
                for (int i = 0; i < Math.min(ms.length, 5); i++) {
                    log("  " + ms[i].getName());
                }
            } catch (Throwable t) {
                log("  getMethods: " + t);
            }
        } catch (Throwable t) {
            log(label + ": FAILED " + t.getClass().getName());
        }
    }

    void testStaticCall() {
        log("--- Static calls ---");
        // Try DeviceInfo.getDeviceName()
        try {
            Class c = Class.forName("net.rim.device.api.system.DeviceInfo");
            Method m = c.getMethod("getDeviceName", null);
            Object result = m.invoke(null, null);
            log("DeviceName: " + result);
        } catch (Throwable t) {
            log("DeviceName: FAIL " + t);
        }

        // Try DeviceInfo.getSoftwareVersion()
        try {
            Class c = Class.forName("net.rim.device.api.system.DeviceInfo");
            Method m = c.getMethod("getSoftwareVersion", null);
            Object result = m.invoke(null, null);
            log("SwVer: " + result);
        } catch (Throwable t) {
            log("SwVer: FAIL " + t);
        }

        // Try DeviceInfo.getDeviceId() — returns int (PIN)
        try {
            Class c = Class.forName("net.rim.device.api.system.DeviceInfo");
            Method m = c.getMethod("getDeviceId", null);
            Object result = m.invoke(null, null);
            log("PIN: " + Integer.toHexString(((Integer)result).intValue()));
        } catch (Throwable t) {
            log("PIN: FAIL " + t);
        }

        // Try CodeModuleManager.getModuleHandleCount()
        try {
            Class c = Class.forName("net.rim.device.api.system.CodeModuleManager");
            Method m = c.getMethod("getModuleHandleCount", null);
            Object result = m.invoke(null, null);
            log("ModHandles: " + result);
        } catch (Throwable t) {
            log("ModHandles: FAIL " + t);
        }
    }

    void testSysProps() {
        log("--- Sys props ---");
        String[] props = {
            "microedition.platform",
            "microedition.encoding",
            "microedition.profiles",
            "microedition.configuration"
        };
        for (int i = 0; i < props.length; i++) {
            try {
                String v = System.getProperty(props[i]);
                log(props[i] + "=" + v);
            } catch (Throwable t) {
                log(props[i] + ": FAIL");
            }
        }
    }

    void log(String msg) {
        form.append(new StringItem(null, msg + "\n"));
        System.out.println(msg);
    }

    public void pauseApp() {}
    public void destroyApp(boolean u) {}

    public void commandAction(Command c, Displayable d) {
        if (c == exitCmd) {
            destroyApp(true);
            notifyDestroyed();
        }
    }
}
