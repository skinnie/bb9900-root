import net.rim.device.api.system.*;
import net.rim.device.api.crypto.certificate.*;
import net.rim.device.api.crypto.certificate.x509.*;
import net.rim.device.api.crypto.keystore.*;
import javax.microedition.io.*;
import javax.microedition.io.file.*;
import java.io.*;
import java.util.*;

/**
 * CertFix — installs modern root CA certificates from SD card into DeviceKeyStore.
 * Place DER .cer files in /SDCard/certs/, then run this app.
 * Certs persist across reboots in DeviceKeyStore.
 */
public class CertFix extends net.rim.device.api.ui.UiApplication
        implements SystemListener {

    private static final long GUID = 0xCE47F10BBA900L;
    private static final String CERT_DIR = "file:///SDCard/certs/";

    static void log(String s) {
        try {
            EventLogger.logEvent(GUID, s.getBytes(), EventLogger.ALWAYS_LOG);
        } catch (Throwable t) {}
    }

    public static void main(String[] args) {
        try {
            EventLogger.register(GUID, "CertFix", EventLogger.VIEWER_STRING);
        } catch (Throwable t) {}

        log("CertFix v1 starting");

        CertFix app = new CertFix();

        if (ApplicationManager.getApplicationManager().inStartup()) {
            app.addSystemListener(app);
        } else {
            app.invokeLater(new Runnable() {
                public void run() { install(); }
            });
        }

        app.enterEventDispatcher();
    }

    CertFix() {
        pushScreen(new StatusScreen());
    }

    public void powerUp() {
        removeSystemListener(this);
        invokeLater(new Runnable() {
            public void run() { install(); }
        });
    }

    static void install() {
        int installed = 0, skipped = 0, errors = 0;

        try {
            KeyStore ks = DeviceKeyStore.getInstance();
            log("DeviceKeyStore: " + ks.size() + " entries");

            FileConnection dir = null;
            Enumeration files;
            try {
                dir = (FileConnection) Connector.open(CERT_DIR, Connector.READ);
                if (!dir.exists() || !dir.isDirectory()) {
                    log("No /SDCard/certs/ — push certs first");
                    StatusScreen.setStatus("No /SDCard/certs/ folder found.\n"
                        + "Push cert files to the SD card first.");
                    return;
                }
                files = dir.list("*.cer", false);
            } catch (IOException e) {
                log("SD card error: " + e.getMessage());
                StatusScreen.setStatus("Cannot read SD card: " + e.getMessage());
                return;
            } finally {
                if (dir != null) try { dir.close(); } catch (IOException e) {}
            }

            StringBuffer status = new StringBuffer();

            while (files.hasMoreElements()) {
                String name = (String) files.nextElement();
                FileConnection fc = null;
                InputStream is = null;
                try {
                    fc = (FileConnection) Connector.open(
                        CERT_DIR + name, Connector.READ);
                    int sz = (int) fc.fileSize();
                    if (sz <= 0 || sz > 10000) {
                        skipped++;
                        continue;
                    }

                    byte[] der = new byte[sz];
                    is = fc.openInputStream();
                    int off = 0;
                    while (off < sz) {
                        int n = is.read(der, off, sz - off);
                        if (n < 0) break;
                        off += n;
                    }

                    X509Certificate cert = new X509Certificate(der);

                    String cn = "";
                    try {
                        cn = cert.getSubject().getCommonName();
                    } catch (Throwable t) { cn = name; }

                    if (ks.isMember(cert)) {
                        log("Skip (exists): " + cn);
                        status.append("= " + cn + "\n");
                        skipped++;
                        continue;
                    }

                    CertificateStatus st = new CertificateStatus(
                        CertificateStatus.GOOD,
                        System.currentTimeMillis(),
                        System.currentTimeMillis(),
                        System.currentTimeMillis() + 315360000000L,
                        0, 0);

                    KeyStoreTicket ticket = ks.getTicket("CertFix");
                    AssociatedData ad = new AssociatedData(
                        AssociatedData.NAME, cn.getBytes());

                    ks.set(new AssociatedData[] { ad },
                        "CertFix:" + cn, cert, st, ticket);

                    log("Installed: " + cn);
                    status.append("+ " + cn + "\n");
                    installed++;

                } catch (CertificateParsingException e) {
                    log("Parse error " + name + ": " + e.getMessage());
                    status.append("! " + name + " (parse error)\n");
                    errors++;
                } catch (Throwable t) {
                    log("Error " + name + ": " + t.toString());
                    status.append("! " + name + " (" + t.getMessage() + ")\n");
                    errors++;
                } finally {
                    if (is != null) try { is.close(); } catch (IOException e) {}
                    if (fc != null) try { fc.close(); } catch (IOException e) {}
                }
            }

            String summary = installed + " installed, "
                + skipped + " already present, " + errors + " errors";
            log(summary);
            StatusScreen.setStatus(summary + "\n\n" + status.toString());

        } catch (Throwable t) {
            log("Fatal: " + t.toString());
            StatusScreen.setStatus("Fatal error: " + t.toString());
        }
    }

    public void powerOff() {}
    public void batteryLow() {}
    public void batteryGood() {}
    public void batteryStatusChange(int s) {}
}
