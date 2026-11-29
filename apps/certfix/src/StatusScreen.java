import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;

public class StatusScreen extends MainScreen {
    private static RichTextField statusField;

    StatusScreen() {
        setTitle("CertFix — Root CA Installer");
        statusField = new RichTextField("Loading certificates from SD card...");
        add(statusField);
    }

    static void setStatus(final String text) {
        if (statusField == null) return;
        net.rim.device.api.system.Application.getApplication()
            .invokeLater(new Runnable() {
                public void run() {
                    statusField.setText(text);
                }
            });
    }
}
