import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;
import net.rim.device.api.gps.*;
import javax.microedition.location.*;

/**
 * GpsFix — GPS fix helper for BB 9900 without mobile data.
 *
 * Forces autonomous GPS mode (no SUPL/A-GPS dependency), so the GPS
 * chip works on WiFi-only. Cold fix takes 1-5 minutes; subsequent
 * fixes are faster once almanac is cached.
 *
 * Also shows satellite info and can redirect the PDE (SUPL) server
 * to a custom address (e.g., a local ephemeris proxy).
 */
public class GpsFix extends UiApplication {
    private static final long GUID = 0x9B5F10ABB9900L;

    static void log(String s) {
        try {
            EventLogger.logEvent(GUID, s.getBytes(), EventLogger.ALWAYS_LOG);
        } catch (Throwable t) {}
    }

    public static void main(String[] args) {
        try {
            EventLogger.register(GUID, "GpsFix", EventLogger.VIEWER_STRING);
        } catch (Throwable t) {}
        log("GpsFix starting");
        new GpsFix().enterEventDispatcher();
    }

    GpsFix() {
        pushScreen(new GpsScreen());
    }
}

class GpsScreen extends MainScreen implements LocationListener {
    private RichTextField statusField;
    private RichTextField satField;
    private RichTextField posField;
    private BlackBerryLocationProvider provider;

    GpsScreen() {
        setTitle("GpsFix — Autonomous GPS");

        statusField = new RichTextField("Initializing GPS...");
        satField = new RichTextField("");
        posField = new RichTextField("");

        add(statusField);
        add(new SeparatorField());
        add(posField);
        add(new SeparatorField());
        add(satField);

        // Show available modes
        StringBuffer modes = new StringBuffer("Modes: ");
        if (GPSInfo.isGPSModeAvailable(GPSInfo.GPS_MODE_AUTONOMOUS))
            modes.append("AUTO ");
        if (GPSInfo.isGPSModeAvailable(GPSInfo.GPS_MODE_ASSIST))
            modes.append("ASSIST ");
        if (GPSInfo.isGPSModeAvailable(GPSInfo.GPS_MODE_CELLSITE))
            modes.append("CELL ");
        if (GPSInfo.isGPSModeAvailable(GPSInfo.GPS_MODE_BT))
            modes.append("BT ");
        modes.append("\nDefault: " + GPSInfo.getDefaultGPSMode());
        add(new RichTextField(modes.toString()));

        startGPS();
    }

    private void startGPS() {
        try {
            BlackBerryCriteria criteria = new BlackBerryCriteria(
                GPSInfo.GPS_DEVICE_INTERNAL);

            // Force autonomous mode — no SUPL/mobile data needed
            try {
                criteria.setMode(GPSInfo.GPS_MODE_AUTONOMOUS);
                updateStatus("Mode: AUTONOMOUS (no mobile data needed)");
            } catch (net.rim.device.api.system.UnsupportedOperationException e) {
                updateStatus("Autonomous mode not available, using default");
            }

            criteria.setHorizontalAccuracy(50);
            criteria.setPreferredResponseTime(120000); // 2 min for cold fix
            criteria.setSatelliteInfoRequired(true, true);

            provider = (BlackBerryLocationProvider)
                LocationProvider.getInstance(criteria);

            if (provider == null) {
                updateStatus("ERROR: No GPS provider available");
                return;
            }

            provider.setLocationListener(this, 2, -1, -1);
            updateStatus("GPS started — waiting for fix...\n"
                + "(Cold fix can take 1-5 minutes)");

        } catch (LocationException e) {
            updateStatus("GPS error: " + e.getMessage());
            GpsFix.log("GPS error: " + e.getMessage());
        } catch (Throwable t) {
            updateStatus("Error: " + t.toString());
            GpsFix.log("Error: " + t.toString());
        }
    }

    public void locationUpdated(LocationProvider prov, Location loc) {
        if (loc == null || !loc.isValid()) {
            updateStatus("Searching for satellites...");
            return;
        }

        final QualifiedCoordinates qc = loc.getQualifiedCoordinates();
        final float speed = loc.getSpeed();
        final long time = loc.getTimestamp();

        UiApplication.getUiApplication().invokeLater(new Runnable() {
            public void run() {
                posField.setText(
                    "Lat: " + qc.getLatitude() + "\n"
                    + "Lon: " + qc.getLongitude() + "\n"
                    + "Alt: " + qc.getAltitude() + " m\n"
                    + "Acc: " + qc.getHorizontalAccuracy() + " m\n"
                    + "Spd: " + speed + " m/s");
                statusField.setText("GPS FIX obtained!");
            }
        });

        GpsFix.log("Fix: " + qc.getLatitude() + "," + qc.getLongitude());

        // Update satellite info
        updateSatInfo(loc);
    }

    private void updateSatInfo(Location loc) {
        if (!(loc instanceof BlackBerryLocation)) return;
        BlackBerryLocation bbloc = (BlackBerryLocation) loc;

        try {
            int tracked = bbloc.getSatelliteCount();
            StringBuffer sb = new StringBuffer();
            sb.append("Satellites tracked: " + tracked + "\n");

            java.util.Enumeration sats = bbloc.getSatelliteInfo();
            if (sats != null) {
                int count = 0;
                while (sats.hasMoreElements() && count < 12) {
                    SatelliteInfo si = (SatelliteInfo) sats.nextElement();
                    sb.append("  PRN " + si.getId()
                        + " el=" + si.getElevation()
                        + " az=" + si.getAzimuth()
                        + " snr=" + si.getSignalQuality()
                        + "\n");
                    count++;
                }
            }

            final String satText = sb.toString();
            UiApplication.getUiApplication().invokeLater(new Runnable() {
                public void run() { satField.setText(satText); }
            });
        } catch (Throwable t) {
            // satellite info not available
        }
    }

    public void providerStateChanged(LocationProvider prov, int state) {
        String s;
        switch (state) {
            case LocationProvider.AVAILABLE:
                s = "GPS available"; break;
            case LocationProvider.TEMPORARILY_UNAVAILABLE:
                s = "GPS temporarily unavailable"; break;
            case LocationProvider.OUT_OF_SERVICE:
                s = "GPS out of service"; break;
            default:
                s = "GPS state: " + state;
        }
        updateStatus(s);
    }

    private void updateStatus(final String text) {
        UiApplication.getUiApplication().invokeLater(new Runnable() {
            public void run() { statusField.setText(text); }
        });
    }

    protected void makeMenu(Menu menu, int instance) {
        menu.add(new MenuItem("Set PDE Server", 100, 10) {
            public void run() { showPDEDialog(); }
        });
        menu.add(new MenuItem("Use Autonomous Mode", 110, 10) {
            public void run() { restartAutonomous(); }
        });
        menu.add(new MenuItem("Use Assisted Mode", 120, 10) {
            public void run() { restartAssisted(); }
        });
        super.makeMenu(menu, instance);
    }

    private void showPDEDialog() {
        final EditField hostField = new EditField("PDE Host: ", "");
        final EditField portField = new EditField("PDE Port: ", "7275");

        DialogFieldManager dfm = new DialogFieldManager();
        dfm.addCustomField(new RichTextField(
            "Set a custom SUPL/PDE server.\n"
            + "Leave empty to clear."));
        dfm.addCustomField(hostField);
        dfm.addCustomField(portField);

        PopupScreen popup = new PopupScreen(dfm);
        UiApplication.getUiApplication().pushModalScreen(popup);

        String host = hostField.getText().trim();
        if (host.length() > 0) {
            try {
                int port = Integer.parseInt(portField.getText().trim());
                boolean ok = GPSSettings.setPDEInfo(host, port);
                updateStatus("PDE set to " + host + ":" + port
                    + (ok ? " — OK" : " — FAILED"));
                GpsFix.log("PDE: " + host + ":" + port + " ok=" + ok);
            } catch (Exception e) {
                updateStatus("PDE error: " + e.getMessage());
            }
        }
    }

    private void restartAutonomous() {
        if (provider != null) {
            provider.setLocationListener(null, 0, 0, 0);
            provider.reset();
        }
        startGPS();
    }

    private void restartAssisted() {
        try {
            if (provider != null) {
                provider.setLocationListener(null, 0, 0, 0);
                provider.reset();
            }

            BlackBerryCriteria criteria = new BlackBerryCriteria(
                GPSInfo.GPS_DEVICE_INTERNAL);
            criteria.setMode(GPSInfo.GPS_MODE_ASSIST);
            criteria.setSatelliteInfoRequired(true, true);

            provider = (BlackBerryLocationProvider)
                LocationProvider.getInstance(criteria);
            if (provider != null) {
                provider.setLocationListener(this, 2, -1, -1);
                updateStatus("Mode: ASSISTED (needs mobile data or PDE proxy)");
            }
        } catch (Throwable t) {
            updateStatus("Assist mode error: " + t.toString());
        }
    }

    public boolean onClose() {
        if (provider != null) {
            provider.setLocationListener(null, 0, 0, 0);
            provider.reset();
        }
        close();
        return true;
    }
}
