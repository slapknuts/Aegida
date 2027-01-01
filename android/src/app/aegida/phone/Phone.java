package app.aegida.phone;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;
import android.provider.Telephony;
import android.view.accessibility.AccessibilityManager;
import java.io.File;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

/** The Android side: private storage, and reading the phone's security settings. Reads only; changes nothing. */
final class Phone implements Agent.Store, Agent.Source {
    private static Agent agent;
    private final Context ctx;
    private final SharedPreferences prefs;

    private Phone(Context c) {
        ctx = c.getApplicationContext();
        prefs = ctx.getSharedPreferences("aegida", Context.MODE_PRIVATE);
    }

    /** One per process, so the screen and the background job never sync at the same time. */
    static synchronized Agent agent(Context c) {
        if (agent == null) {
            Phone p = new Phone(c);
            agent = new Agent(p, p);
        }
        return agent;
    }

    static String defaultName(Context c) {
        String n = null;
        try {
            n = Settings.Global.getString(c.getContentResolver(), Settings.Global.DEVICE_NAME);
        } catch (RuntimeException ignored) {
            // fall back to the model
        }
        return n == null || n.trim().isEmpty() ? Build.MODEL : n.trim();
    }

    @Override public String get(String k) {
        return prefs.getString(k, null);
    }

    @Override public void put(String k, String v) {
        prefs.edit().putString(k, v).commit();      // null removes it
    }

    @Override public void clear() {
        prefs.edit().clear().commit();
    }

    private interface Check {
        void run() throws Exception;
    }

    /** One unreadable setting must not stop the rest; it's reported as a failed check instead. */
    private static void check(Snapshot s, String name, Check c) {
        try {
            c.run();
        } catch (Exception e) {
            s.failed.put(name, e.getClass().getSimpleName());
        }
    }

    private static Boolean flag(String v) {
        if (v == null) return null;
        return Boolean.valueOf(v.equals("1"));
    }

    @Override public Snapshot read() {
        final Snapshot s = new Snapshot();
        final ContentResolver cr = ctx.getContentResolver();
        final PackageManager pm = ctx.getPackageManager();
        s.model = Build.MANUFACTURER + " " + Build.MODEL;
        s.androidVersion = Build.VERSION.RELEASE;
        s.patch = Build.VERSION.SECURITY_PATCH;

        check(s, "screen_lock", new Check() {
            @Override public void run() {
                s.screenLock = ctx.getSystemService(KeyguardManager.class).isDeviceSecure();
            }
        });
        final DevicePolicyManager dpm = ctx.getSystemService(DevicePolicyManager.class);
        check(s, "encryption", new Check() {
            @Override public void run() {
                int st = dpm.getStorageEncryptionStatus();
                // "default key" only means no screen lock is set, which has its own finding
                s.encrypted = st != DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE
                    && st != DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED;
            }
        });
        check(s, "developer_options", new Check() {
            @Override public void run() {
                s.devOptions = flag(Settings.Global.getString(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED));
                s.usbDebugging = flag(Settings.Global.getString(cr, Settings.Global.ADB_ENABLED));
            }
        });
        check(s, "wireless_debugging", new Check() {
            @Override public void run() {
                s.wifiDebugging = flag(Settings.Global.getString(cr, "adb_wifi_enabled"));
            }
        });
        check(s, "play_protect", new Check() {
            @Override public void run() {
                // not a documented setting: 1 = on, -1 = turned off, missing = never asked
                String v = Settings.Global.getString(cr, "package_verifier_user_consent");
                if (v == null) v = Settings.Secure.getString(cr, "package_verifier_user_consent");
                if (v != null) s.playProtect = !v.equals("-1");
            }
        });
        check(s, "apps", new Check() {
            @Override public void run() {
                for (ApplicationInfo a : pm.getInstalledApplications(0)) {
                    String by = null;
                    try {
                        by = pm.getInstallSourceInfo(a.packageName).getInstallingPackageName();
                    } catch (PackageManager.NameNotFoundException ignored) {
                        // no install record: treated as an unknown installer
                    }
                    s.apps.add(new Snapshot.App(a.packageName, String.valueOf(pm.getApplicationLabel(a)), system(a), by,
                        by != null && systemPkg(pm, by)));
                }
            }
        });
        check(s, "accessibility", new Check() {
            @Override public void run() {
                for (AccessibilityServiceInfo i : ctx.getSystemService(AccessibilityManager.class)
                    .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK))
                    s.accessibility.add(i.getResolveInfo().serviceInfo.packageName);
            }
        });
        check(s, "notification_access", new Check() {
            @Override public void run() {
                String v = Settings.Secure.getString(cr, "enabled_notification_listeners");
                if (v == null) return;
                for (String x : v.split(":")) {
                    ComponentName c = ComponentName.unflattenFromString(x);
                    if (c != null) s.notificationReaders.add(c.getPackageName());
                }
            }
        });
        check(s, "device_admins", new Check() {
            @Override public void run() {
                List<ComponentName> l = dpm.getActiveAdmins();
                if (l != null) for (ComponentName c : l) s.deviceAdmins.add(c.getPackageName());
            }
        });
        check(s, "default_apps", new Check() {
            @Override public void run() {
                String k = Settings.Secure.getString(cr, Settings.Secure.DEFAULT_INPUT_METHOD);
                ComponentName c = k == null ? null : ComponentName.unflattenFromString(k);
                if (c != null) s.keyboard = c.getPackageName();
                s.smsApp = Telephony.Sms.getDefaultSmsPackage(ctx);
            }
        });
        check(s, "certificates", new Check() {
            @Override public void run() throws Exception {
                KeyStore ks = KeyStore.getInstance("AndroidCAStore");
                ks.load(null, null);
                for (Enumeration<String> e = ks.aliases(); e.hasMoreElements(); ) {
                    String a = e.nextElement();
                    if (!a.startsWith("user:")) continue;
                    Certificate c = ks.getCertificate(a);
                    s.userCertificates.add(c instanceof X509Certificate ? ((X509Certificate) c).getSubjectX500Principal().getName() : a);
                }
            }
        });
        check(s, "root", new Check() {
            @Override public void run() {
                if (Build.TAGS != null && Build.TAGS.contains("test-keys")) s.rootSigns.add("system built with test keys");
                for (String p : new String[] {"/system/bin/su", "/system/xbin/su", "/sbin/su", "/product/bin/su", "/data/local/xbin/su"})
                    if (new File(p).exists()) s.rootSigns.add(p + " exists");
            }
        });
        check(s, "tailscale", new Check() {
            @Override public void run() throws Exception {
                boolean up = false;
                for (NetworkInterface n : Collections.list(NetworkInterface.getNetworkInterfaces()))
                    for (InetAddress a : Collections.list(n.getInetAddresses()))
                        if (n.getName().startsWith("tun") && a instanceof Inet4Address
                            && (a.getAddress()[0] & 255) == 100 && (a.getAddress()[1] & 192) == 64) up = true;
                s.tailscaleUp = up;
            }
        });
        return s;
    }

    private static boolean system(ApplicationInfo a) {
        return (a.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
    }

    private static boolean systemPkg(PackageManager pm, String p) {
        try {
            return system(pm.getApplicationInfo(p, 0));
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }
}
