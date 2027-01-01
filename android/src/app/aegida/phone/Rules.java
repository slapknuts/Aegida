package app.aegida.phone;

import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;

/** Turns a Snapshot into findings. No Android calls, so it runs in plain Java tests. */
final class Rules {
    static final String SELF = "app.aegida.phone";
    static final String TAILSCALE = "com.tailscale.ipn";
    /** App stores and phone-to-phone transfer tools: apps they install are not reported. */
    static final Set<String> STORES = new HashSet<String>(Arrays.asList(
        "com.android.vending", "com.sec.android.app.samsungapps", "com.sec.android.easyMover", "com.amazon.venezia"));
    /** Remote-control apps. All legitimate, and all used in "tech support" phone scams. */
    static final Map<String, String> REMOTE = new HashMap<String, String>();
    static {
        REMOTE.put("com.anydesk.anydeskandroid", "AnyDesk");
        REMOTE.put("com.teamviewer.quicksupport.market", "TeamViewer QuickSupport");
        REMOTE.put("com.teamviewer.host.market", "TeamViewer Host");
        REMOTE.put("com.carriez.flutter_hbb", "RustDesk");
        REMOTE.put("com.sand.airdroid", "AirDroid");
        REMOTE.put("com.sand.airmirror", "AirMirror");
        REMOTE.put("com.splashtop.sos", "Splashtop SOS");
        REMOTE.put("com.logmein.rescuemobile", "LogMeIn Rescue");
        REMOTE.put("com.zoho.assist.agent", "Zoho Assist");
        REMOTE.put("com.koushikdutta.vysor", "Vysor");
        REMOTE.put("net.christianbeier.droidvnc_ng", "droidVNC-NG");
    }

    private Rules() {}

    static List<Finding> evaluate(Snapshot s, long nowMs) {
        List<Finding> out = new ArrayList<Finding>();
        Map<String, Snapshot.App> byPkg = new HashMap<String, Snapshot.App>();
        for (Snapshot.App a : s.apps) byPkg.put(a.pkg, a);

        long days = patchAgeDays(s.patch, nowMs);
        if (days > 180)
            out.add(new Finding("patch_age", "Android security update is " + days / 30 + " months old",
                days > 365 ? "high" : "medium", "confirmed").with("security_patch", s.patch).with("android", s.androidVersion)
                .with("fix", "Settings > Software update > Download and install. If it says the phone is up to date, Samsung may "
                    + "have stopped updating this model; plan a replacement, especially if it's used for banking."));
        if (Boolean.FALSE.equals(s.screenLock))
            out.add(new Finding("screen_lock", "No screen lock is set", "high", "confirmed")
                .with("fix", "Settings > Lock screen > Screen lock type: choose PIN, pattern or password, then add a fingerprint."));
        if (Boolean.FALSE.equals(s.encrypted))
            out.add(new Finding("encryption", "Phone storage isn't encrypted", "high", "likely")
                .with("fix", "Set a screen lock. If this stays, back up the phone and factory reset it."));
        if (Boolean.FALSE.equals(s.playProtect))
            out.add(new Finding("play_protect", "Google Play Protect looks turned off", "high", "heuristic")
                .with("fix", "Play Store > profile picture > Play Protect > settings: turn on 'Scan apps with Play Protect'."));
        if (Boolean.TRUE.equals(s.wifiDebugging))
            out.add(new Finding("wifi_debugging", "Wireless debugging is on", "high", "confirmed")
                .with("fix", "Settings > Developer options > Wireless debugging: off."));
        if (Boolean.TRUE.equals(s.usbDebugging))
            out.add(new Finding("usb_debugging", "USB debugging is on", "medium", "confirmed")
                .with("fix", "Settings > Developer options > USB debugging: off."));
        else if (Boolean.TRUE.equals(s.devOptions))
            out.add(new Finding("developer_options", "Developer options are on", "low", "confirmed")
                .with("fix", "Settings > Developer options: turn off the switch at the top."));
        if (!s.rootSigns.isEmpty())
            out.add(new Finding("root", "The phone shows signs of being rooted", "high", "heuristic").with("reasons", s.rootSigns)
                .with("fix", "If nobody rooted it on purpose, back up photos and contacts, then factory reset."));
        if (!s.userCertificates.isEmpty())
            out.add(new Finding("user_certificates", "Extra trusted certificate installed (it could let someone read web traffic)",
                "high", "confirmed").with("certificates", s.userCertificates)
                .with("fix", "Settings > Security and privacy > More security settings > View security certificates > User: remove "
                    + "any you don't recognize."));
        if (Boolean.FALSE.equals(s.tailscaleUp))
            out.add(new Finding("tailscale_off", byPkg.containsKey(TAILSCALE) ? "Tailscale is off on this phone"
                : "Tailscale isn't installed on this phone", "low", "likely")
                .with("fix", "Open Tailscale and switch it on. Without it, this phone can't report to Aegida away from home."));

        for (Snapshot.App a : s.apps) {
            if (a.system || a.pkg.equals(SELF)) continue;
            if (REMOTE.containsKey(a.pkg))
                out.add(app(new Finding("remote_control:" + a.pkg, "Remote-control app installed: " + REMOTE.get(a.pkg),
                    "medium", "confirmed"), a).with("fix", "Ask who installed it and why. Phone scammers often ask people to install "
                    + "this kind of app. If nobody in the family uses it, uninstall it."));
            if (sideloaded(a))
                out.add(app(new Finding("sideload:" + a.pkg, "App from outside an app store: " + a.label, "medium", "likely"), a)
                    .with("fix", "If nobody knows what it is, uninstall it: Settings > Apps > " + a.label + " > Uninstall."));
            else if (!STORES.contains(a.installer))
                out.add(app(new Finding("other_installer:" + a.pkg, "App added by the phone or carrier, not a store: " + a.label,
                    "info", "likely"), a));
        }
        access(out, byPkg, s.accessibility, "accessibility:", "can see and control the screen", "medium",
            "Settings > Accessibility > Installed apps: turn it off unless someone needs it.");
        access(out, byPkg, s.deviceAdmins, "device_admin:", "is a device administrator", "medium",
            "Settings > Security and privacy > More security settings > Device admin apps: turn it off, then uninstall it if unknown.");
        access(out, byPkg, s.notificationReaders, "notification_access:", "can read all notifications, including sign-in codes", "low",
            "Settings > Security and privacy > More security settings > Notification access: turn it off if it isn't needed.");
        if (s.keyboard != null) access(out, byPkg, Arrays.asList(s.keyboard), "keyboard:",
            "is the keyboard and sees everything typed", "low", "Settings > General management > Keyboard list and default.");
        if (s.smsApp != null) access(out, byPkg, Arrays.asList(s.smsApp), "sms_app:", "is the default messaging app", "low",
            "Settings > Apps > Choose default apps > SMS app: pick Messages.");
        return out;
    }

    /** Apps that came with the phone are skipped; an app from outside a store holding this power is always high. */
    private static void access(List<Finding> out, Map<String, Snapshot.App> byPkg, Iterable<String> pkgs, String key,
                               String what, String severity, String fix) {
        for (String p : pkgs) {
            Snapshot.App a = byPkg.get(p);
            if (p.equals(SELF) || (a != null && a.system)) continue;
            boolean side = a != null && sideloaded(a);
            Finding f = new Finding(key + p, (a == null ? p : a.label) + " " + what + (side ? " and isn't from an app store" : ""),
                side ? "high" : severity, "confirmed");
            if (a != null) app(f, a);
            else f.with("package", p);
            out.add(f.with("fix", fix));
        }
    }

    private static Finding app(Finding f, Snapshot.App a) {
        return f.with("app", a.label).with("package", a.pkg).with("installed_by", a.installer == null ? "unknown" : a.installer);
    }

    /** Installed by hand: no installer on record, the system's package-installer screen, adb, or another ordinary app. */
    static boolean sideloaded(Snapshot.App a) {
        if (a.system || STORES.contains(a.installer)) return false;
        return a.installer == null || !a.installerIsSystem || a.installer.contains("packageinstaller")
            || a.installer.equals("com.android.shell");
    }

    static long patchAgeDays(String patch, long nowMs) {
        if (patch == null) return -1;
        try {
            SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
            f.setTimeZone(TimeZone.getTimeZone("UTC"));
            return (nowMs - f.parse(patch).getTime()) / 86400000L;
        } catch (ParseException e) {
            return -1;
        }
    }
}
