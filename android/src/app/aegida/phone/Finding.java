package app.aegida.phone;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** One finding, in the shape the console's /api/agent/report expects (aegida_agent/model.py). */
final class Finding {
    static final String CATEGORY = "phone";
    final String key, title, severity, confidence;
    final TreeMap<String, Object> evidence = new TreeMap<String, Object>();   // String, Boolean, Number or List<String>

    Finding(String key, String title, String severity, String confidence) {
        this.key = key;
        this.title = title;
        this.severity = severity;
        this.confidence = confidence;
    }

    Finding with(String k, Object v) {
        if (v != null) evidence.put(k, v);
        return this;
    }

    /** Same item on the same phone gets the same id at every scan. */
    String id(String host) {
        return sha256(host + "|" + CATEGORY + "|" + key).substring(0, 16);
    }

    /** Changes when the evidence changes; compared with the baseline. */
    String fingerprint() {
        return sha256(evidence.toString()).substring(0, 16);
    }

    JSONObject toJson(String host, long nowMs, Map<String, String> baseline) throws JSONException {
        JSONObject ev = new JSONObject();
        for (Map.Entry<String, Object> e : evidence.entrySet()) {
            Object v = e.getValue();
            ev.put(e.getKey(), v instanceof List ? new JSONArray((List<?>) v) : v);
        }
        String id = id(host);
        Object isNew = JSONObject.NULL;     // no baseline yet: null, like the other agents
        if (baseline != null) isNew = Boolean.valueOf(!fingerprint().equals(baseline.get(id)));
        return new JSONObject().put("id", id).put("category", CATEGORY).put("key", key).put("title", title)
            .put("severity", severity).put("confidence", confidence).put("evidence", ev).put("host", host)
            .put("observed_at", nowMs / 1000.0).put("fingerprint", fingerprint()).put("mitre", new JSONArray())
            .put("new_since_baseline", isNew);
    }

    static String sha256(String s) {
        return hex(digest(s.getBytes(StandardCharsets.UTF_8)));
    }

    static byte[] digest(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
        return s.toString();
    }
}
