import net.rim.device.api.system.*;

public class GatedProbe implements Runnable {
    public void run() {
        long GUID = 0xBB99DEAD00010000L;
        try {
            ApplicationDescriptor[] apps = ApplicationManager.getApplicationManager()
                .getVisibleApplications();
            String msg = "GP:APPS=" + apps.length;
            EventLogger.logEvent(GUID, msg.getBytes("UTF-8"), EventLogger.ALWAYS_LOG);
        } catch (Throwable t) {
            try {
                String msg = "GP:APPS_ERR:" + t.getClass().getName();
                EventLogger.logEvent(GUID, msg.getBytes("UTF-8"), EventLogger.ALWAYS_LOG);
            } catch (Throwable t2) {}
        }

        try {
            int handle = CodeModuleManager.getModuleHandle("NvsHack");
            String msg = "GP:CMM_HANDLE=" + handle;
            EventLogger.logEvent(GUID, msg.getBytes("UTF-8"), EventLogger.ALWAYS_LOG);
        } catch (Throwable t) {
            try {
                String msg = "GP:CMM_ERR:" + t.getClass().getName();
                EventLogger.logEvent(GUID, msg.getBytes("UTF-8"), EventLogger.ALWAYS_LOG);
            } catch (Throwable t2) {}
        }

        try {
            PersistentObject po = PersistentStore.getPersistentObject(GUID);
            String msg = "GP:PS_OK:" + (po != null ? "got" : "null");
            EventLogger.logEvent(GUID, msg.getBytes("UTF-8"), EventLogger.ALWAYS_LOG);
        } catch (Throwable t) {
            try {
                String msg = "GP:PS_ERR:" + t.getClass().getName();
                EventLogger.logEvent(GUID, msg.getBytes("UTF-8"), EventLogger.ALWAYS_LOG);
            } catch (Throwable t2) {}
        }

        try {
            RuntimeStore rs = RuntimeStore.getRuntimeStore();
            String msg = "GP:RS_OK:" + (rs != null ? "got" : "null");
            EventLogger.logEvent(GUID, msg.getBytes("UTF-8"), EventLogger.ALWAYS_LOG);
        } catch (Throwable t) {
            try {
                String msg = "GP:RS_ERR:" + t.getClass().getName();
                EventLogger.logEvent(GUID, msg.getBytes("UTF-8"), EventLogger.ALWAYS_LOG);
            } catch (Throwable t2) {}
        }
    }
}
