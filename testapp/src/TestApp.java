import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;

public class TestApp extends UiApplication {
    public static void main(String[] args) {
        TestApp app = new TestApp();
        app.enterEventDispatcher();
    }

    TestApp() {
        String r = "";
        try {
            r += "PIN=0x" + Integer.toHexString(DeviceInfo.getDeviceId()) + "\n";
            r += "Bat=" + DeviceInfo.getBatteryLevel() + "%\n";
        } catch (Throwable t) { r += "DevInfo:" + t + "\n"; }
        try {
            Clipboard cb = Clipboard.getClipboard();
            cb.put("probe-data");
            r += "Clipboard=OK\n";
        } catch (Throwable t) { r += "Clip:" + t + "\n"; }
        try {
            long guid = 0xDEADBEEF12345678L;
            EventLogger.register(guid, "TestProbe", EventLogger.VIEWER_STRING);
            EventLogger.logEvent(guid, "PROBE_OK".getBytes(), EventLogger.ALWAYS_LOG);
            r += "EventLog=OK\n";
        } catch (Throwable t) { r += "EvLog:" + t + "\n"; }
        try {
            Class.forName("net.rim.device.api.system.USBPort");
            r += "USBPort=found\n";
        } catch (Throwable t) { r += "USBPort=no\n"; }
        final String txt = r;
        pushScreen(new MainScreen() {{
            setTitle("Probe v3e");
            add(new RichTextField(txt));
        }});
    }
}
