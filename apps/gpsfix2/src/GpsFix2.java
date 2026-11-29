import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import javax.microedition.location.*;

public class GpsFix2 extends UiApplication {
    public static void main(String[] args) {
        new GpsFix2().enterEventDispatcher();
    }
    GpsFix2() {
        pushScreen(new GpsScreen2());
    }
}

class GpsScreen2 extends MainScreen implements LocationListener {
    private RichTextField statusField;
    private RichTextField posField;
    private RichTextField debugField;
    private LocationProvider provider;
    private int updateCount;
    private long startTime;

    GpsScreen2() {
        setTitle("GPS Fix — WiFi-only");

        statusField = new RichTextField("Initializing GPS...");
        posField = new RichTextField("");
        debugField = new RichTextField("");

        add(statusField);
        add(new SeparatorField());
        add(posField);
        add(new SeparatorField());
        add(debugField);

        startTime = System.currentTimeMillis();
        startGPS();
    }

    private void startGPS() {
        try {
            Criteria criteria = new Criteria();
            criteria.setHorizontalAccuracy(50);
            criteria.setPreferredResponseTime(120000);
            criteria.setCostAllowed(false);

            provider = LocationProvider.getInstance(criteria);

            if (provider == null) {
                updateStatus("ERROR: No GPS provider available");
                appendDebug("LocationProvider.getInstance() returned null");
                appendDebug("This device may not support costAllowed=false");

                // Retry without cost restriction
                criteria.setCostAllowed(true);
                provider = LocationProvider.getInstance(criteria);
                if (provider == null) {
                    appendDebug("Still null with costAllowed=true");
                    return;
                }
                appendDebug("Got provider with costAllowed=true");
            }

            provider.setLocationListener(this, 2, -1, -1);
            updateStatus("GPS started — waiting for fix...\n"
                + "(Cold fix can take 2-6 minutes outdoors)");
            appendDebug("Provider class: " + provider.getClass().getName());
            appendDebug("State: " + stateStr(provider.getState()));

        } catch (LocationException e) {
            updateStatus("GPS error: " + e.getMessage());
            appendDebug("LocationException: " + e.toString());
        } catch (SecurityException e) {
            updateStatus("GPS BLOCKED: " + e.getMessage());
            appendDebug("SecurityException — GPS needs app permissions");
            appendDebug("Options > Security > Application Permissions");
            appendDebug("Find gpsfix2 > Connections > Location(GPS) > Allow");
        } catch (Throwable t) {
            updateStatus("Error: " + t.toString());
            appendDebug("Exception: " + t.getClass().getName() + ": " + t.getMessage());
        }
    }

    private String stateStr(int state) {
        switch (state) {
            case LocationProvider.AVAILABLE: return "AVAILABLE";
            case LocationProvider.TEMPORARILY_UNAVAILABLE: return "TEMPORARILY_UNAVAILABLE";
            case LocationProvider.OUT_OF_SERVICE: return "OUT_OF_SERVICE";
            default: return "UNKNOWN(" + state + ")";
        }
    }

    public void locationUpdated(LocationProvider prov, Location loc) {
        updateCount++;
        long elapsed = (System.currentTimeMillis() - startTime) / 1000;

        if (loc == null || !loc.isValid()) {
            updateStatus("Searching... (" + elapsed + "s, " + updateCount + " updates)");
            return;
        }

        final QualifiedCoordinates qc = loc.getQualifiedCoordinates();
        final float speed = loc.getSpeed();
        final float course = loc.getCourse();
        final long ts = loc.getTimestamp();
        final String method;
        int m = loc.getLocationMethod();
        if ((m & Location.MTE_SATELLITE) != 0) method = "SATELLITE";
        else if ((m & Location.MTE_ANGLEOFARRIVAL) != 0) method = "CELL_AOA";
        else if ((m & Location.MTE_TIMEOFARRIVAL) != 0) method = "CELL_TOA";
        else if ((m & Location.MTE_TIMEDIFFERENCE) != 0) method = "CELL_TDOA";
        else if ((m & Location.MTE_SHORTRANGE) != 0) method = "SHORT_RANGE";
        else method = "UNKNOWN(0x" + Integer.toHexString(m) + ")";

        final long elapsedF = elapsed;
        UiApplication.getUiApplication().invokeLater(new Runnable() {
            public void run() {
                posField.setText(
                    "Lat: " + qc.getLatitude() + "\n"
                    + "Lon: " + qc.getLongitude() + "\n"
                    + "Alt: " + qc.getAltitude() + " m\n"
                    + "Acc: " + qc.getHorizontalAccuracy() + " m\n"
                    + "Spd: " + speed + " m/s\n"
                    + "Crs: " + course + "\n"
                    + "Method: " + method + "\n"
                    + "Time to fix: " + elapsedF + "s");
                statusField.setText("GPS FIX! (" + updateCount + " updates)");
            }
        });
    }

    public void providerStateChanged(LocationProvider prov, int state) {
        long elapsed = (System.currentTimeMillis() - startTime) / 1000;
        updateStatus(stateStr(state) + " (" + elapsed + "s)");
        appendDebug("State → " + stateStr(state) + " at " + elapsed + "s");
    }

    private void updateStatus(final String text) {
        UiApplication.getUiApplication().invokeLater(new Runnable() {
            public void run() { statusField.setText(text); }
        });
    }

    private void appendDebug(final String line) {
        UiApplication.getUiApplication().invokeLater(new Runnable() {
            public void run() {
                String cur = debugField.getText();
                if (cur.length() > 1500) {
                    cur = cur.substring(cur.length() - 1000);
                }
                debugField.setText(cur + line + "\n");
            }
        });
    }

    protected void makeMenu(Menu menu, int instance) {
        menu.add(new MenuItem("Restart GPS", 100, 10) {
            public void run() {
                if (provider != null) {
                    provider.setLocationListener(null, 0, 0, 0);
                    provider.reset();
                }
                updateCount = 0;
                startTime = System.currentTimeMillis();
                posField.setText("");
                appendDebug("--- Restart ---");
                startGPS();
            }
        });
        menu.add(new MenuItem("No-cost mode (WiFi-only)", 110, 10) {
            public void run() {
                if (provider != null) {
                    provider.setLocationListener(null, 0, 0, 0);
                    provider.reset();
                }
                try {
                    Criteria c = new Criteria();
                    c.setCostAllowed(false);
                    c.setHorizontalAccuracy(100);
                    c.setPreferredResponseTime(300000);
                    provider = LocationProvider.getInstance(c);
                    if (provider != null) {
                        provider.setLocationListener(GpsScreen2.this, 2, -1, -1);
                        updateStatus("No-cost mode (WiFi-only GPS)");
                        appendDebug("Switched to costAllowed=false");
                    } else {
                        updateStatus("No provider for no-cost mode");
                    }
                } catch (Throwable t) {
                    updateStatus("Error: " + t.toString());
                }
            }
        });
        super.makeMenu(menu, instance);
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
