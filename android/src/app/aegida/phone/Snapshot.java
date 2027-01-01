package app.aegida.phone;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;

/** Raw state read from the phone (Phone fills it, Rules judges it). It stays on the phone: only findings are sent. */
final class Snapshot {
    static final class App {
        final String pkg, label, installer;       // installer: package that installed it, null if unknown
        final boolean system, installerIsSystem;

        App(String pkg, String label, boolean system, String installer, boolean installerIsSystem) {
            this.pkg = pkg;
            this.label = label;
            this.system = system;
            this.installer = installer;
            this.installerIsSystem = installerIsSystem;
        }
    }

    String model = "", androidVersion = "", patch = "";
    // null = the phone wouldn't say
    Boolean screenLock, encrypted, devOptions, usbDebugging, wifiDebugging, playProtect, tailscaleUp;
    final List<App> apps = new ArrayList<App>();
    final Set<String> accessibility = new LinkedHashSet<String>();
    final Set<String> notificationReaders = new LinkedHashSet<String>();
    final Set<String> deviceAdmins = new LinkedHashSet<String>();
    String keyboard, smsApp;
    final List<String> userCertificates = new ArrayList<String>();
    final List<String> rootSigns = new ArrayList<String>();
    /** check name -> error; shown on the console's agent card */
    final TreeMap<String, String> failed = new TreeMap<String, String>();
}
