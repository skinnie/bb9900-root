import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;

public class NvsHack extends UiApplication {
    static final long GUID = 0xBB99DEAD00010000L;

    public static void main(String[] args) {
        new NvsHack().enterEventDispatcher();
    }

    NvsHack() {
        try { EventLogger.register(GUID, "NvsHack", EventLogger.VIEWER_STRING); } catch (Throwable t) {}
        StringBuffer sb = new StringBuffer();

        String[] classes = {
            "net.rim.device.api.system.NVStore",
            "net.rim.device.internal.system.NVStore",
            "net.rim.device.internal.NVStore",
            "net.rim.device.api.system.NativeStore",
            "net.rim.device.internal.system.NativeStore",
            "com.rim.resources.NVStore",
            "net.rim.device.api.system.NonVolatileStore",
            "net.rim.device.internal.system.NonVolatileStore",
            "net.rim.device.api.system.CodeSigningKey",
            "net.rim.device.internal.system.CodeSigningKey",
            "net.rim.device.api.system.CodeModuleManager",
            "net.rim.device.api.system.CodeModuleGroup",
            "net.rim.device.api.system.CodeModuleGroupManager",
            "net.rim.device.internal.system.CodeModuleGroupManager",
            "net.rim.device.api.applicationcontrol.ApplicationPermissions",
            "net.rim.device.api.applicationcontrol.ApplicationPermissionsManager",
            "net.rim.device.api.system.ApplicationDescriptor",
            "net.rim.device.api.system.TrustedApplication",
            "net.rim.device.internal.system.TrustedApplication",
            "net.rim.device.api.system.PersistentStore",
            "net.rim.device.api.system.PersistentObject",
            "net.rim.device.api.system.RuntimeStore",
            "net.rim.device.api.system.Memory",
            "net.rim.device.internal.system.Memory",
            "net.rim.device.api.system.Flash",
            "net.rim.device.internal.system.Flash",
            "net.rim.device.api.system.NativeUtils",
            "net.rim.device.internal.system.NativeUtils",
            "net.rim.device.api.system.DeviceConfiguration",
            "net.rim.device.internal.system.DeviceConfiguration",
            "net.rim.device.api.system.BootROM",
            "net.rim.device.internal.system.BootROM",
            "javax.microedition.io.file.FileConnection",
            "net.rim.device.api.io.file.FileConnectionFactory",
            "javax.microedition.io.Connector",
            "net.rim.device.api.crypto.RSAKeyPair",
            "net.rim.device.api.crypto.SHA1Digest",
            "net.rim.device.api.system.DeviceInfo",
            "net.rim.device.api.system.SystemProperties",
            "net.rim.device.internal.system.SystemProperties",
            "com.rim.bes.BESConnection",
            "net.rim.device.api.system.USBPort",
            "net.rim.device.api.system.ControlledAccess",
            "net.rim.device.api.system.ControlledAccessException",
        };

        sb.append("=CLS=\n");
        for (int i = 0; i < classes.length; i++) {
            try {
                Class c = Class.forName(classes[i]);
                sb.append("+").append(classes[i]);
                try {
                    sb.append(" n=").append(c.getName());
                } catch (Throwable t2) {}
                sb.append('\n');
            } catch (ClassNotFoundException e) {
                sb.append("-").append(classes[i]).append('\n');
            } catch (Throwable t) {
                sb.append("!").append(classes[i]).append(':').append(t.getClass().getName()).append('\n');
            }
        }

        sb.append("\n=PROP=\n");
        String[] props = {
            "microedition.platform", "device.software.version",
            "device.hardware.id", "com.rim.os.version",
            "com.rim.device.type", "com.rim.device.build",
            "java.fullversion", "java.vendor",
        };
        for (int i = 0; i < props.length; i++) {
            try {
                String v = System.getProperty(props[i]);
                sb.append(props[i]).append('=').append(v).append('\n');
            } catch (Throwable t) {
                sb.append(props[i]).append("=ERR:").append(t.getClass().getName()).append('\n');
            }
        }

        sb.append("\n=DEV=\n");
        try {
            sb.append("PIN=").append(Integer.toHexString(DeviceInfo.getDeviceId())).append('\n');
            sb.append("SW=").append(DeviceInfo.getSoftwareVersion()).append('\n');
            sb.append("PW=").append(DeviceInfo.getDeviceName()).append('\n');
        } catch (Throwable t) {
            sb.append("ERR:").append(t.getClass().getName()).append('\n');
        }

        String result = sb.toString();
        try { EventLogger.logEvent(GUID, result.getBytes(), EventLogger.ALWAYS_LOG); } catch (Throwable t) {}
        final String txt = result;
        try {
            pushScreen(new MainScreen() {{
                setTitle("NvsHack v3");
                add(new RichTextField(txt));
            }});
        } catch (Throwable t) {
            try { EventLogger.logEvent(GUID, ("UI:" + t.getClass().getName()).getBytes(), EventLogger.ALWAYS_LOG); } catch (Throwable t2) {}
        }
    }
}
