package app.aegida.phone;

import java.net.URI;
import java.net.URLDecoder;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/** Parses aegida://enroll?c=https://100.x.y.z:8766&k=CODE&f=SHA256 (made by the console's "Add agent" window). */
final class SetupLink {
    private static final String DAMAGED = "The setup link is incomplete or damaged. Copy all of it, or make a new one.";
    final String console, code, fingerprint;

    private SetupLink(String console, String code, String fingerprint) {
        this.console = console;
        this.code = code;
        this.fingerprint = fingerprint;
    }

    static SetupLink parse(String text) {
        String t = text == null ? "" : text.trim();
        if (!t.startsWith("aegida://enroll?")) throw new IllegalArgumentException("That isn't an Aegida setup link.");
        Map<String, String> q = new HashMap<String, String>();
        URI u;
        try {
            for (String kv : t.substring(t.indexOf('?') + 1).split("&")) {
                int i = kv.indexOf('=');
                if (i > 0) q.put(kv.substring(0, i), URLDecoder.decode(kv.substring(i + 1), "UTF-8"));
            }
            u = new URI(String.valueOf(q.get("c")));
        } catch (Exception e) {
            throw new IllegalArgumentException(DAMAGED);
        }
        String k = String.valueOf(q.get("k")), f = String.valueOf(q.get("f")).replace(":", "").toLowerCase(Locale.ROOT);
        if (q.get("k") == null || !k.matches("[A-Za-z0-9_-]{6,64}") || !f.matches("[0-9a-f]{64}")
            || !"https".equals(u.getScheme()) || u.getHost() == null || u.getPort() < 1 || u.getUserInfo() != null)
            throw new IllegalArgumentException(DAMAGED);
        // a link can come from any web page or message: never connect to a computer out on the internet
        if (!isPrivateHost(u.getHost()))
            throw new IllegalArgumentException("Refused: this link points to a computer outside your home and Tailscale networks.");
        return new SetupLink("https://" + u.getHost() + ":" + u.getPort(), k, f);
    }

    static boolean isPrivateHost(String h) {
        if (h.toLowerCase(Locale.ROOT).matches("[a-z0-9-]+(\\.[a-z0-9-]+)*\\.(ts\\.net|local)")) return true;
        if (!h.matches("\\d{1,3}(\\.\\d{1,3}){3}")) return false;
        String[] p = h.split("\\.");
        int a = Integer.parseInt(p[0]), b = Integer.parseInt(p[1]);
        return a == 10 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b < 128);
    }
}
