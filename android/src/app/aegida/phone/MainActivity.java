package app.aegida.phone;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.format.DateUtils;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.IOException;
import java.util.List;
import org.json.JSONException;
import org.json.JSONObject;

/** The whole app: what was found, what was sent, and the switches to pause or disconnect. */
public final class MainActivity extends Activity {
    private static final String LOOKS_AT =
        "• Whether Android updates and Play Protect are current\n"
        + "• Whether a screen lock is set\n"
        + "• Apps that didn't come from an app store, and remote-control apps\n"
        + "• Apps allowed to control the screen or read notifications\n"
        + "• Which keyboard and messaging app are in use\n"
        + "• Risky settings, extra certificates and signs of tampering\n"
        + "• Whether Tailscale is on\n"
        + "• The phone's name and model\n"
        + "It sends the problems it finds, not a list of your apps.";
    private static final String NEVER =
        "Messages, calls, contacts, photos, location, web browsing, passwords, or what you do in your apps. "
        + "It has no permission to read them.";

    private Agent agent;
    private LinearLayout page;
    private String link = "", name, problem;
    private boolean busy;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        agent = Phone.agent(this);
        ScrollView sv = new ScrollView(this);
        page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(22), dp(22), dp(22), dp(32));
        sv.addView(page);
        sv.setFitsSystemWindows(true);
        setContentView(sv);
        if (b != null) link = b.getString("link", "");
        else take(getIntent());
    }

    @Override protected void onSaveInstanceState(Bundle b) {
        super.onSaveInstanceState(b);
        b.putString("link", link);
    }

    @Override protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        take(i);
    }

    private void take(Intent i) {
        if (i != null && Intent.ACTION_VIEW.equals(i.getAction()) && i.getData() != null) link = i.getData().toString();
    }

    @Override protected void onResume() {
        super.onResume();
        if (agent.enrolled() && !agent.paused() && !agent.removedByConsole()) SyncJob.schedule(this);
        draw();
    }

    // ------------------------------------------------------------------ screens
    private void draw() {
        page.removeAllViews();
        text("Aegida", 30, true, 0);
        if (!agent.enrolled()) drawSetup();
        else drawHome();
        text("What it looks at", 20, true, 26);
        text(LOOKS_AT, 17, false, 6);
        text("What it never looks at", 20, true, 20);
        text(NEVER, 17, false, 6);
    }

    private void drawSetup() {
        text("Aegida checks this phone's security settings and tells the person who looks after Aegida if something looks "
            + "unsafe. It can't change anything on this phone.", 18, false, 8);
        text("Setup link", 17, true, 22);
        final EditText l = field(link, "Paste the setup link here");
        text("Name for this phone", 17, true, 14);
        final EditText n = field(name == null ? Phone.defaultName(this) : name, "");
        n.setSingleLine(true);
        if (problem != null) color(text(problem, 17, true, 14), R.color.bad);
        Button go = button(busy ? "Connecting…" : "Agree and connect", new Runnable() {
            @Override public void run() {
                connect(l.getText().toString(), n.getText().toString().trim());
            }
        });
        go.setEnabled(!busy);
    }

    private void connect(String l, String n) {
        link = l;
        name = n;
        final SetupLink s;
        try {
            s = SetupLink.parse(l);
            if (n.isEmpty() || n.length() > 60) throw new IllegalArgumentException("Give this phone a short name.");
        } catch (IllegalArgumentException e) {
            problem = e.getMessage();
            draw();
            return;
        }
        work(new Runnable() {
            @Override public void run() {
                try {
                    agent.enroll(s, name);
                    link = "";
                    SyncJob.schedule(MainActivity.this);
                    agent.sync(true, System.currentTimeMillis());
                } catch (ConsoleClient.HttpError e) {
                    problem = e.status == 403 ? "This setup link was already used or is older than 15 minutes. Make a new one."
                        : "Aegida's computer answered: " + e.getMessage();
                } catch (javax.net.ssl.SSLException e) {
                    problem = "Stopped: that computer isn't the one that made this link. Nothing was sent.";
                } catch (IOException e) {
                    problem = "Couldn't reach Aegida's computer. Turn on Tailscale here, make sure the computer is awake, and try again.";
                }
            }
        });
    }

    private void drawHome() {
        if (agent.removedByConsole()) {
            color(text("Disconnected by Aegida's computer", 20, true, 10), R.color.warn);
            text("Nothing is being checked or sent. To connect again, tap Disconnect, then use a new setup link.", 17, false, 6);
            disconnectButton();
            return;
        }
        if (agent.paused()) {
            color(text("Paused", 22, true, 10), R.color.warn);
            text("Nothing is being checked or sent.", 17, false, 6);
            button("Turn back on", new Runnable() {
                @Override public void run() {
                    agent.resume();
                    SyncJob.schedule(MainActivity.this);
                    check();
                }
            }).setEnabled(!busy);
            disconnectButton();
            return;
        }
        List<String[]> fs = agent.lastFindings();
        int n = 0;
        for (String[] f : fs) if (!f[0].equals("info")) n++;
        if (agent.lastReport() == null) text("Not checked yet", 22, true, 10);
        else if (n == 0) color(text("✓ Everything looks fine", 22, true, 10), R.color.good);
        else color(text(n == 1 ? "1 thing to look at" : n + " things to look at", 22, true, 10), R.color.warn);
        long c = agent.lastContact();
        text(agent.host() + " · last check-in: " + (c == 0 ? "not yet" : DateUtils.getRelativeTimeSpanString(c,
            System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS).toString()), 16, false, 4);
        if (agent.lastError() != null) color(text(agent.lastError() + " It will try again by itself.", 16, false, 8), R.color.warn);
        for (String[] f : fs) if (!f[0].equals("info")) card(f);

        if (!getSystemService(PowerManager.class).isIgnoringBatteryOptimizations(getPackageName()))
            button("Let it run in the background", new Runnable() {
                @Override public void run() {
                    open(new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:" + getPackageName())));
                }
            });
        if (!getPackageManager().isAutoRevokeWhitelisted())
            button("Keep it on when unused (turn off the “unused app” switch)", new Runnable() {
                @Override public void run() {
                    open(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + getPackageName())));
                }
            });
        button(busy ? "Checking…" : "Check now", new Runnable() {
            @Override public void run() {
                check();
            }
        }).setEnabled(!busy);
        button("See exactly what was sent", new Runnable() {
            @Override public void run() {
                showReport();
            }
        });
        button("Pause", new Runnable() {
            @Override public void run() {
                SyncJob.cancel(MainActivity.this);
                work(new Runnable() {
                    @Override public void run() {
                        agent.pause(System.currentTimeMillis());
                    }
                });
            }
        }).setEnabled(!busy);
        disconnectButton();
    }

    private void disconnectButton() {
        button("Disconnect", new Runnable() {
            @Override public void run() {
                new AlertDialog.Builder(MainActivity.this).setTitle("Disconnect this phone?")
                    .setMessage("Aegida stops checking this phone. To connect again you'll need a new setup link.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Disconnect", new DialogInterface.OnClickListener() {
                        @Override public void onClick(DialogInterface d, int w) {
                            SyncJob.cancel(MainActivity.this);
                            work(new Runnable() {
                                @Override public void run() {
                                    agent.disconnect();
                                }
                            });
                        }
                    }).show();
            }
        }).setEnabled(!busy);
    }

    private void showReport() {
        String t = agent.lastReport();
        try {
            t = t == null ? "Nothing has been sent yet." : new JSONObject(t).toString(2);
        } catch (JSONException ignored) {
            // show it as it is
        }
        TextView v = new TextView(this);
        v.setText(t);
        v.setTextSize(13);
        v.setTypeface(Typeface.MONOSPACE);
        v.setTextIsSelectable(true);
        v.setPadding(dp(20), dp(12), dp(20), dp(12));
        ScrollView sv = new ScrollView(this);
        sv.addView(v);
        new AlertDialog.Builder(this).setTitle("Last report").setView(sv).setPositiveButton("Close", null).show();
    }

    // ------------------------------------------------------------------ helpers
    private void check() {
        work(new Runnable() {
            @Override public void run() {
                agent.sync(true, System.currentTimeMillis());
            }
        });
    }

    /** Network and scanning off the main thread, then redraw. */
    private void work(final Runnable r) {
        busy = true;
        problem = null;
        draw();
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    r.run();
                } finally {
                    runOnUiThread(new Runnable() {
                        @Override public void run() {
                            busy = false;
                            draw();
                        }
                    });
                }
            }
        }, "aegida-ui").start();
    }

    private void open(Intent i) {
        try {
            startActivity(i);
        } catch (android.content.ActivityNotFoundException e) {
            startActivity(new Intent(Settings.ACTION_SETTINGS));
        }
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private LinearLayout.LayoutParams below(int top) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(top);
        return p;
    }

    private TextView text(String s, int sp, boolean bold, int top) {
        TextView v = new TextView(this);
        v.setText(s);
        v.setTextSize(sp);
        v.setLineSpacing(0, 1.15f);
        v.setTextColor(ink());
        if (bold) v.setTypeface(Typeface.DEFAULT_BOLD);
        page.addView(v, below(top));
        return v;
    }

    /** The theme's main text color: the default for plain text is a harder-to-read grey. */
    private int ink() {
        TypedValue v = new TypedValue();
        getTheme().resolveAttribute(android.R.attr.textColorPrimary, v, true);
        return v.resourceId != 0 ? getColor(v.resourceId) : v.data;
    }

    private void color(TextView v, int res) {
        v.setTextColor(getColor(res));
    }

    private EditText field(String value, String hint) {
        EditText e = new EditText(this);
        e.setText(value);
        e.setHint(hint);
        e.setTextSize(17);
        e.setMaxLines(4);
        page.addView(e, below(2));
        return e;
    }

    private Button button(String s, final Runnable r) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(18);
        b.setMinHeight(dp(54));
        b.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                r.run();
            }
        });
        page.addView(b, below(12));
        return b;
    }

    private void card(String[] f) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(16), dp(14), dp(16), dp(14));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(getColor(R.color.card));
        bg.setCornerRadius(dp(14));
        c.setBackground(bg);
        TextView t = new TextView(this);
        t.setText(f[1]);
        t.setTextSize(18);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        color(t, f[0].equals("high") ? R.color.bad : R.color.warn);
        c.addView(t);
        if (!f[2].isEmpty()) {
            TextView x = new TextView(this);
            x.setText(f[2]);
            x.setTextSize(16);
            x.setPadding(0, dp(6), 0, 0);
            x.setTextColor(ink());
            c.addView(x);
        }
        page.addView(c, below(12));
    }
}
