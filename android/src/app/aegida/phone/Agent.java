package app.aegida.phone;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * The agent: enroll, scan, report, obey signed commands. The console can ask this phone for exactly two things,
 * "scan" and "rebaseline"; anything else is refused, whoever signs it. No Android calls, so it is tested against
 * the real console in plain Java.
 */
final class Agent {
    static final String VERSION = "0.1.0";
    static final long SCAN_EVERY_MS = 6 * 3600 * 1000L;
    private static final double MAX_AGE_S = 3600;

    interface Store {
        String get(String key);

        /** null removes the key */
        void put(String key, String value);

        void clear();
    }

    interface Source {
        Snapshot read();
    }

    private final Store store;
    private final Source source;

    Agent(Store store, Source source) {
        this.store = store;
        this.source = source;
    }

    boolean enrolled() {
        return store.get("token") != null;
    }

    boolean paused() {
        return store.get("paused") != null;
    }

    boolean removedByConsole() {
        return store.get("removed") != null;
    }

    String host() {
        return store.get("host");
    }

    String lastError() {
        return store.get("error");
    }

    long lastContact() {
        return num("contact");
    }

    /** The last report, exactly as sent (or waiting to be sent). */
    String lastReport() {
        return store.get("report");
    }

    private long num(String k) {
        String v = store.get(k);
        return v == null ? 0 : Long.parseLong(v);
    }

    synchronized void enroll(SetupLink link, String name) throws IOException {
        if (enrolled()) throw new IOException("This phone is already connected. Disconnect it first.");
        try {
            JSONObject r = new ConsoleClient(link.console, link.fingerprint, null).call("POST", "/api/agent/enroll",
                new JSONObject().put("code", link.code).put("hostname", name).put("os", "Android").put("version", VERSION));
            String id = r.getString("agent_id"), token = r.getString("token"), key = r.getString("sign_key");
            store.clear();
            store.put("console", link.console);
            store.put("fingerprint", link.fingerprint);
            store.put("host", name);
            store.put("agent_id", id);
            store.put("sign_key", key);
            store.put("token", token);      // last: enrolled() looks at this one
        } catch (JSONException e) {
            throw new IOException("the console sent something unreadable");
        }
    }

    /** Forget everything. The console keeps past findings until its owner deletes them. */
    synchronized void disconnect() {
        store.clear();
    }

    synchronized void pause(long now) {
        store.put("paused", "1");
        try {       // tell the console why it goes quiet; empty "categories" leaves its findings as they are
            JSONObject meta = meta(now, null).put("paused", true).put("categories", new JSONArray());
            client().call("POST", "/api/agent/report", new JSONObject().put("meta", meta).put("findings", new JSONArray()));
        } catch (IOException ignored) {
            // still paused; the console shows when it was last seen
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    synchronized void resume() {
        store.put("paused", null);
        store.put("scanned", null);
    }

    /** Scan if it's due (or forced), send what's waiting, then do what the console asked. False if it didn't get through. */
    synchronized boolean sync(boolean force, long now) {
        if (!enrolled() || paused() || removedByConsole()) return false;
        try {
            long last = num("scanned");
            if (force || now - last >= SCAN_EVERY_MS || last > now) scan(now);
            send();
            poll(now);
            store.put("contact", Long.toString(now));
            store.put("error", null);
            return true;
        } catch (ConsoleClient.HttpError e) {
            if (e.status == 401) store.put("removed", "1");
            store.put("error", "Aegida's computer answered: " + e.getMessage() + ".");
        } catch (IOException e) {
            store.put("error", "Couldn't reach Aegida's computer. It may be asleep, or Tailscale may be off.");
        }
        return false;
    }

    /** Only the newest unsent report is kept: it would replace older ones on the console anyway. */
    private void scan(long now) {
        Snapshot s = source.read();
        Map<String, String> bl = baseline();
        try {
            JSONArray arr = new JSONArray();
            for (Finding f : Rules.evaluate(s, now)) arr.put(f.toJson(host(), now, bl));
            store.put("report", new JSONObject().put("meta", meta(now, s)).put("findings", arr).toString());
            store.put("unsent", "1");
            store.put("scanned", Long.toString(now));
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    private void send() throws IOException {
        if (store.get("unsent") == null) return;
        try {
            client().call("POST", "/api/agent/report", new JSONObject(lastReport()));
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
        store.put("unsent", null);
    }

    private JSONObject meta(long now, Snapshot s) throws JSONException {
        JSONObject m = new JSONObject().put("host", host()).put("os", "Android").put("agent_version", VERSION)
            .put("started", now / 1000.0).put("finished", now / 1000.0).put("baseline_exists", baseline() != null)
            .put("categories", new JSONArray(Arrays.asList(Finding.CATEGORY)));
        if (s == null) return m;
        m.put("phone", new JSONObject().put("model", s.model).put("android", s.androidVersion).put("security_patch", s.patch));
        JSONObject c = new JSONObject();
        for (Map.Entry<String, String> e : s.failed.entrySet())
            c.put(e.getKey(), new JSONObject().put("ok", false).put("error", e.getValue()));
        return m.put("collectors", c);
    }

    private ConsoleClient client() {
        return new ConsoleClient(store.get("console"), store.get("fingerprint"), store.get("token"));
    }

    // ------------------------------------------------------------------ commands
    private void poll(long now) throws IOException {
        JSONArray cmds = client().call("GET", "/api/agent/poll", null).optJSONArray("commands");
        for (int i = 0; cmds != null && i < cmds.length(); i++) {
            JSONObject c = cmds.optJSONObject(i);
            JSONObject res = c == null ? null : handle(c, now);
            if (res != null) client().call("POST", "/api/agent/result", res);
        }
    }

    /** Returns the result to send, or null for a command that isn't validly signed for this phone. */
    JSONObject handle(JSONObject cmd, long now) throws IOException {
        // The signature is checked over the exact text the console signed, and only that text is parsed.
        String text = cmd.optString("signed", "");
        if (!validSignature(text, cmd.optString("sig", ""))) return null;
        try {
            JSONObject p = new JSONObject(text);
            String id = p.getString("command_id"), type = p.getString("type");
            if (!p.getString("agent_id").equals(store.get("agent_id"))) return null;
            JSONObject res = new JSONObject().put("command_id", id).put("ok", false);
            double age = now / 1000.0 - p.getDouble("issued_at");
            if (age > MAX_AGE_S || age < -300) return res.put("message", "expired before the phone checked in; send it again");
            String done = store.get("done") == null ? "" : store.get("done");
            if ((" " + done + " ").contains(" " + id + " ")) return res.put("message", "rejected: replayed command");
            String keep = (done + " " + id).trim();
            store.put("done", keep.length() > 6600 ? keep.substring(keep.length() - 6600) : keep);   // ~200 ids
            if (type.equals("rebaseline")) {
                scan(now);
                JSONObject b = new JSONObject();
                JSONArray fs = new JSONObject(lastReport()).getJSONArray("findings");
                for (int i = 0; i < fs.length(); i++)
                    b.put(fs.getJSONObject(i).getString("id"), fs.getJSONObject(i).getString("fingerprint"));
                store.put("baseline", b.toString());
            } else if (!type.equals("scan") && !type.equals("deep_scan")) {
                return res.put("message", "refused: this phone only accepts scan and rebaseline");
            }
            scan(now);
            send();
            return res.put("ok", true).put("message", type.equals("rebaseline") ? "baseline rebuilt" : "scan complete: "
                + new JSONObject(lastReport()).getJSONArray("findings").length() + " findings");
        } catch (JSONException e) {
            return null;
        }
    }

    private boolean validSignature(String text, String sig) {
        String key = store.get("sign_key");
        if (key == null || text.isEmpty()) return false;
        try {
            byte[] k = new byte[key.length() / 2];
            for (int i = 0; i < k.length; i++) k[i] = (byte) Integer.parseInt(key.substring(2 * i, 2 * i + 2), 16);
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(k, "HmacSHA256"));
            String want = Finding.hex(m.doFinal(text.getBytes(StandardCharsets.UTF_8)));
            return MessageDigest.isEqual(want.getBytes(StandardCharsets.UTF_8), sig.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private Map<String, String> baseline() {
        String t = store.get("baseline");
        if (t == null) return null;
        Map<String, String> m = new HashMap<String, String>();
        try {
            JSONObject o = new JSONObject(t);
            for (Iterator<String> i = o.keys(); i.hasNext(); ) {
                String k = i.next();
                m.put(k, o.getString(k));
            }
        } catch (JSONException e) {
            return null;
        }
        return m;
    }

    /** {severity, title, fix} of each finding in the last report, worst first. For the phone's own screen. */
    List<String[]> lastFindings() {
        List<String[]> out = new ArrayList<String[]>();
        if (lastReport() == null) return out;
        try {
            JSONArray fs = new JSONObject(lastReport()).getJSONArray("findings");
            for (String sev : new String[] {"high", "medium", "low", "info"})
                for (int i = 0; i < fs.length(); i++) {
                    JSONObject f = fs.getJSONObject(i);
                    if (sev.equals(f.getString("severity")))
                        out.add(new String[] {sev, f.getString("title"), f.getJSONObject("evidence").optString("fix", "")});
                }
        } catch (JSONException e) {
            out.clear();
        }
        return out;
    }
}
