import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;
import net.rim.device.api.system.*;
import javax.microedition.location.*;
import javax.microedition.lcdui.Graphics;
import javax.microedition.lcdui.Canvas;
import javax.microedition.lcdui.Font;
import java.util.Vector;

public class GpsFix3 extends UiApplication {
    public static void main(String[] args) {
        new GpsFix3().enterEventDispatcher();
    }
    GpsFix3() {
        pushScreen(new GpsMainScreen());
    }
}

class Sat {
    int prn, elev, azim, snr;
    boolean used;
    Sat(int p, int e, int a, int s) {
        prn = p; elev = e; azim = a; snr = s; used = false;
    }
}

class GpsMainScreen extends MainScreen implements LocationListener {
    private LocationProvider provider;
    private SkyCanvas skyCanvas;
    private RichTextField statusField;
    private RichTextField posField;
    private long startTime;
    private int updates;
    private boolean hasFix;
    private Vector sats = new Vector();
    private String lastNmea = "";
    private boolean wifiOnly = false;
    private RichTextField modeField;

    GpsMainScreen() {
        setTitle("GPS Status");
        modeField = new RichTextField("Mode: GPS + 3G ASSIST");
        statusField = new RichTextField("Starting GPS...");
        posField = new RichTextField("");
        skyCanvas = new SkyCanvas();

        add(modeField);
        add(statusField);
        add(new SeparatorField());
        add(new BitmapFieldProxy(skyCanvas));
        add(new SeparatorField());
        add(posField);

        startTime = System.currentTimeMillis();
        startGPS();
    }

    private void startGPS() {
        try {
            Criteria criteria = new Criteria();
            criteria.setHorizontalAccuracy(100);
            criteria.setPreferredResponseTime(300000);
            if (wifiOnly) {
                criteria.setCostAllowed(false);
                modeField.setText("Mode: GPS ONLY (no 3G assist)");
            } else {
                modeField.setText("Mode: GPS + 3G ASSIST");
            }
            provider = LocationProvider.getInstance(criteria);
            if (provider == null && wifiOnly) {
                modeField.setText("Mode: GPS + 3G (no-cost N/A)");
                wifiOnly = false;
                criteria.setCostAllowed(true);
                provider = LocationProvider.getInstance(criteria);
            }
            if (provider == null) {
                statusField.setText("No GPS provider");
                return;
            }
            provider.setLocationListener(this, 1, -1, -1);
            statusField.setText("Searching for satellites...");
        } catch (SecurityException e) {
            statusField.setText("GPS blocked — check app permissions:\n"
                + "Options > Device > Application Management\n"
                + "> gpsfix3 > Edit Permissions > Connections > Location(GPS) > Allow");
        } catch (Throwable t) {
            statusField.setText("Error: " + t.toString());
        }
    }

    public void locationUpdated(LocationProvider prov, final Location loc) {
        updates++;
        final long elapsed = (System.currentTimeMillis() - startTime) / 1000;

        // Try to get NMEA for satellite data
        if (loc != null) {
            try {
                String nmea = loc.getExtraInfo("application/X-jsr179-location-nmea");
                if (nmea != null && nmea.length() > 0) {
                    lastNmea = nmea;
                    parseNmea(nmea);
                }
            } catch (Throwable t) {}

            try {
                String nmea2 = loc.getExtraInfo("text/plain");
                if (nmea2 != null && nmea2.length() > 0 && lastNmea.length() == 0) {
                    lastNmea = nmea2;
                    parseNmea(nmea2);
                }
            } catch (Throwable t) {}
        }

        UiApplication.getUiApplication().invokeLater(new Runnable() {
            public void run() {
                if (loc == null || !loc.isValid()) {
                    statusField.setText("Searching... " + elapsed + "s  #" + updates
                        + "  Sats: " + sats.size());
                    skyCanvas.setSats(sats, false);
                    skyCanvas.repaint();
                    return;
                }
                hasFix = true;
                QualifiedCoordinates qc = loc.getQualifiedCoordinates();
                String method = methodStr(loc.getLocationMethod());
                statusField.setText("FIX via " + method + "  " + elapsed + "s  Sats: " + usedCount() + "/" + sats.size());

                StringBuffer sb = new StringBuffer();
                sb.append(fmt(qc.getLatitude(), 6));
                sb.append(qc.getLatitude() >= 0 ? "N" : "S");
                sb.append("  ");
                sb.append(fmt(Math.abs(qc.getLongitude()), 6));
                sb.append(qc.getLongitude() >= 0 ? "E" : "W");
                sb.append("\nAlt: "); sb.append((int)qc.getAltitude()); sb.append("m");
                sb.append("  Acc: "); sb.append((int)qc.getHorizontalAccuracy()); sb.append("m");
                float spd = loc.getSpeed();
                if (spd >= 0) {
                    sb.append("\nSpd: "); sb.append(fmt(spd * 3.6, 1)); sb.append(" km/h");
                }
                posField.setText(sb.toString());

                skyCanvas.setSats(sats, true);
                skyCanvas.repaint();
            }
        });
    }

    private int usedCount() {
        int c = 0;
        for (int i = 0; i < sats.size(); i++) {
            if (((Sat)sats.elementAt(i)).snr > 0) c++;
        }
        return c;
    }

    private String fmt(double v, int dec) {
        long mul = 1;
        for (int i = 0; i < dec; i++) mul *= 10;
        long val = (long)(v * mul + (v >= 0 ? 0.5 : -0.5));
        String s = Long.toString(Math.abs(val));
        while (s.length() <= dec) s = "0" + s;
        return (v < 0 ? "-" : "") + s.substring(0, s.length()-dec) + "." + s.substring(s.length()-dec);
    }

    private String methodStr(int m) {
        if ((m & Location.MTE_SATELLITE) != 0) return "SAT";
        if ((m & Location.MTE_TIMEDIFFERENCE) != 0) return "CELL";
        if ((m & Location.MTE_SHORTRANGE) != 0) return "WIFI";
        return "?";
    }

    private void parseNmea(String nmea) {
        // Parse $GPGSV sentences
        Vector newSats = new Vector();
        int idx = 0;
        while (idx < nmea.length()) {
            int nl = nmea.indexOf('\n', idx);
            if (nl < 0) nl = nmea.length();
            String line = nmea.substring(idx, nl).trim();
            idx = nl + 1;

            if (line.startsWith("$GPGSV") || line.startsWith("$GLGSV") || line.startsWith("$GNGSV")) {
                parseGSV(line, newSats);
            } else if (line.startsWith("$GPGSA") || line.startsWith("$GNGSA")) {
                markUsed(line, newSats);
            }
        }
        if (newSats.size() > 0) {
            sats = newSats;
        }
    }

    private void parseGSV(String line, Vector out) {
        // $GPGSV,3,1,12,01,40,083,42,03,26,249,44,...*XX
        int star = line.indexOf('*');
        if (star > 0) line = line.substring(0, star);
        String[] f = split(line, ',');
        if (f.length < 4) return;

        for (int i = 4; i + 3 < f.length; i += 4) {
            try {
                int prn = Integer.parseInt(f[i].trim());
                int elev = f[i+1].length() > 0 ? Integer.parseInt(f[i+1].trim()) : 0;
                int azim = f[i+2].length() > 0 ? Integer.parseInt(f[i+2].trim()) : 0;
                int snr = (i+3 < f.length && f[i+3].length() > 0) ?
                    Integer.parseInt(f[i+3].trim()) : 0;
                out.addElement(new Sat(prn, elev, azim, snr));
            } catch (NumberFormatException e) {}
        }
    }

    private void markUsed(String line, Vector sats) {
        int star = line.indexOf('*');
        if (star > 0) line = line.substring(0, star);
        String[] f = split(line, ',');
        // Fields 3-14 are PRNs of used satellites
        for (int i = 3; i < f.length && i < 15; i++) {
            if (f[i].length() > 0) {
                try {
                    int prn = Integer.parseInt(f[i].trim());
                    for (int j = 0; j < sats.size(); j++) {
                        Sat s = (Sat)sats.elementAt(j);
                        if (s.prn == prn) s.used = true;
                    }
                } catch (NumberFormatException e) {}
            }
        }
    }

    private String[] split(String s, char c) {
        Vector v = new Vector();
        int start = 0;
        for (int i = 0; i <= s.length(); i++) {
            if (i == s.length() || s.charAt(i) == c) {
                v.addElement(s.substring(start, i));
                start = i + 1;
            }
        }
        String[] r = new String[v.size()];
        v.copyInto(r);
        return r;
    }

    public void providerStateChanged(LocationProvider prov, final int state) {
        UiApplication.getUiApplication().invokeLater(new Runnable() {
            public void run() {
                String s;
                switch (state) {
                    case LocationProvider.AVAILABLE: s = "Available"; break;
                    case LocationProvider.TEMPORARILY_UNAVAILABLE: s = "Searching..."; break;
                    case LocationProvider.OUT_OF_SERVICE: s = "Out of service"; break;
                    default: s = "State " + state;
                }
                statusField.setText(s);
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
                sats = new Vector();
                updates = 0;
                hasFix = false;
                startTime = System.currentTimeMillis();
                posField.setText("");
                startGPS();
            }
        });
        menu.add(new MenuItem(wifiOnly ? "Switch to 3G+GPS" : "Switch to GPS only (no 3G)", 110, 10) {
            public void run() {
                if (provider != null) {
                    provider.setLocationListener(null, 0, 0, 0);
                    provider.reset();
                }
                wifiOnly = !wifiOnly;
                sats = new Vector();
                updates = 0;
                hasFix = false;
                startTime = System.currentTimeMillis();
                posField.setText("");
                startGPS();
            }
        });
        menu.add(new MenuItem("Show NMEA", 120, 10) {
            public void run() {
                Dialog.alert(lastNmea.length() > 0 ? lastNmea : "(no NMEA data)");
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

/**
 * Sky view canvas — draws satellite positions on a polar plot
 * and signal strength bars below.
 */
class SkyCanvas {
    private Vector sats = new Vector();
    private boolean hasFix;
    private Bitmap bmp;
    private int w, h;

    SkyCanvas() {
        w = Display.getWidth();
        h = 300;
        bmp = new Bitmap(w, h);
    }

    void setSats(Vector s, boolean fix) {
        this.sats = s;
        this.hasFix = fix;
    }

    Bitmap getBitmap() { return bmp; }

    void repaint() {
        net.rim.device.api.ui.Graphics g = new net.rim.device.api.ui.Graphics(bmp);
        g.setColor(0x000000);
        g.fillRect(0, 0, w, h);

        int skySize = Math.min(w - 20, h - 80);
        int cx = w / 2;
        int cy = 10 + skySize / 2;
        int radius = skySize / 2 - 5;

        // Sky circle
        g.setColor(0x1a1a2e);
        g.fillArc(cx - radius, cy - radius, radius * 2, radius * 2, 0, 360);

        // Grid circles (30, 60, 90 deg elevation)
        g.setColor(0x333355);
        for (int el = 30; el <= 60; el += 30) {
            int r = radius * (90 - el) / 90;
            g.drawArc(cx - r, cy - r, r * 2, r * 2, 0, 360);
        }
        g.drawArc(cx - radius, cy - radius, radius * 2, radius * 2, 0, 360);

        // Cross lines
        g.drawLine(cx - radius, cy, cx + radius, cy);
        g.drawLine(cx, cy - radius, cx, cy + radius);

        // NESW labels
        g.setColor(0x888899);
        net.rim.device.api.ui.Font f = net.rim.device.api.ui.Font.getDefault().derive(
            net.rim.device.api.ui.Font.PLAIN, 14);
        g.setFont(f);
        g.drawText("N", cx - 4, cy - radius - 14, 0);
        g.drawText("S", cx - 4, cy + radius + 2, 0);
        g.drawText("E", cx + radius + 4, cy - 7, 0);
        g.drawText("W", cx - radius - 14, cy - 7, 0);

        // Draw satellites on sky
        for (int i = 0; i < sats.size(); i++) {
            Sat sat = (Sat)sats.elementAt(i);
            double azRad = sat.azim * Math.PI / 180.0;
            int r = radius * (90 - sat.elev) / 90;
            int sx = cx + (int)(r * Math.sin(azRad));
            int sy = cy - (int)(r * Math.cos(azRad));

            if (sat.snr > 0) {
                if (sat.snr >= 30) g.setColor(0x00cc00); // strong = green
                else if (sat.snr >= 20) g.setColor(0xcccc00); // medium = yellow
                else g.setColor(0xcc6600); // weak = orange
            } else {
                g.setColor(0x666666); // no signal = grey
            }

            g.fillArc(sx - 6, sy - 6, 12, 12, 0, 360);
            g.setColor(0xffffff);
            String prn = Integer.toString(sat.prn);
            g.drawText(prn, sx - 6, sy - 14, 0);
        }

        // Signal bars at the bottom
        int barY = cy + radius + 20;
        int barH = h - barY - 5;
        if (barH < 20) barH = 20;
        int barW = sats.size() > 0 ? Math.min(20, (w - 10) / sats.size()) : 20;
        int barX = 5;

        for (int i = 0; i < sats.size() && barX + barW < w; i++) {
            Sat sat = (Sat)sats.elementAt(i);
            int barFill = sat.snr > 0 ? Math.min(barH, barH * sat.snr / 50) : 0;

            // Bar background
            g.setColor(0x222233);
            g.fillRect(barX, barY, barW - 2, barH);

            // Bar fill
            if (barFill > 0) {
                if (sat.snr >= 30) g.setColor(0x00cc00);
                else if (sat.snr >= 20) g.setColor(0xcccc00);
                else g.setColor(0xcc6600);
                g.fillRect(barX, barY + barH - barFill, barW - 2, barFill);
            }

            // PRN label
            g.setColor(0x888899);
            net.rim.device.api.ui.Font small = net.rim.device.api.ui.Font.getDefault().derive(
                net.rim.device.api.ui.Font.PLAIN, 10);
            g.setFont(small);
            String prn = Integer.toString(sat.prn);
            g.drawText(prn, barX, barY + barH + 1, 0);

            barX += barW;
        }

        // "No sats" message
        if (sats.size() == 0) {
            g.setColor(0x888899);
            g.setFont(f);
            g.drawText("Waiting for satellites...", cx - 70, cy - 7, 0);
        }
    }
}

/**
 * Bridge: wraps a bitmap-based canvas as a BB Field.
 */
class BitmapFieldProxy extends net.rim.device.api.ui.Field {
    private SkyCanvas canvas;

    BitmapFieldProxy(SkyCanvas c) {
        super(Field.NON_FOCUSABLE);
        this.canvas = c;
    }

    protected void layout(int w, int h) {
        setExtent(canvas.getBitmap().getWidth(),
                  canvas.getBitmap().getHeight());
    }

    protected void paint(net.rim.device.api.ui.Graphics g) {
        canvas.repaint();
        g.drawBitmap(0, 0, canvas.getBitmap().getWidth(),
                     canvas.getBitmap().getHeight(),
                     canvas.getBitmap(), 0, 0);
    }

    void repaint() {
        invalidate();
    }
}
