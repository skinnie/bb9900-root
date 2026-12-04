import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;
import javax.microedition.io.Connector;

public class SigTest extends UiApplication {
    public static void main(String[] args) {
        SigTest app = new SigTest();
        app.enterEventDispatcher();
    }
    SigTest() {
        String r = "";
        long guid = 0xABCD000012340000L;
        try {
            EventLogger.register(guid, "SigTest", EventLogger.VIEWER_STRING);
        } catch (Throwable t) {}
        try {
            r += "PIN=0x" + Integer.toHexString(DeviceInfo.getDeviceId()) + "\n";
        } catch (Throwable t) { r += "DevInfo:" + t + "\n"; }
        try {
            javax.microedition.io.Connection fc = Connector.open("file:///SDCard/");
            r += "FileConn=OK!\n";
            fc.close();
        } catch (Throwable t) {
            r += "FileConn:" + t.getClass().getName() + ":" + t.getMessage() + "\n";
        }
        try {
            EventLogger.logEvent(guid, ("SIGTEST:" + r).getBytes(), EventLogger.ALWAYS_LOG);
        } catch (Throwable t) {}
        final String txt = r;
        pushScreen(new MainScreen() {{
            setTitle("SigTest v1");
            add(new RichTextField(txt));
        }});
    }
}
