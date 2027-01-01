package app.aegida.phone;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.HashMap;
import org.json.JSONObject;

/** Drives the real Agent from tests/phone_e2e.py, one command per line on stdin, one JSON reply per line. */
public final class Harness {
    public static void main(String[] args) throws Exception {
        final HashMap<String, String> mem = new HashMap<String, String>();
        final Snapshot s = new Snapshot();
        s.model = "samsung SM-S901U";
        s.androidVersion = "16";
        s.screenLock = s.encrypted = s.playProtect = s.tailscaleUp = true;
        Agent agent = new Agent(new Agent.Store() {
            @Override public String get(String k) {
                return mem.get(k);
            }

            @Override public void put(String k, String v) {
                if (v == null) mem.remove(k);
                else mem.put(k, v);
            }

            @Override public void clear() {
                mem.clear();
            }
        }, new Agent.Source() {
            @Override public Snapshot read() {
                return s;
            }
        });
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, "UTF-8"));
        for (String line; (line = in.readLine()) != null; ) {
            String[] a = line.split("\t", -1);
            long now = System.currentTimeMillis();
            JSONObject r = new JSONObject();
            try {
                if (a[0].equals("enroll")) agent.enroll(SetupLink.parse(a[1]), a[2]);
                else if (a[0].equals("sync")) r.put("synced", agent.sync(a[1].equals("force"), now + 1000L * Long.parseLong(a[2])));
                else if (a[0].equals("handle")) r.put("result", agent.handle(new JSONObject(a[1]), now + 1000L * Long.parseLong(a[2])));
                else if (a[0].equals("pause")) agent.pause(now);
                else if (a[0].equals("resume")) agent.resume();
                else if (a[0].equals("disconnect")) agent.disconnect();
                else if (a[0].equals("patch")) s.patch = a[1];
                else if (a[0].equals("lock")) s.screenLock = a[1].equals("on");
                else if (a[0].equals("failed")) s.failed.put(a[1], a[2]);
                else if (a[0].equals("app")) s.apps.add(new Snapshot.App(a[1], a[2], a[3].equals("system"), a[4].isEmpty() ? null : a[4], a[5].equals("system")));
                else if (a[0].equals("accessibility")) s.accessibility.add(a[1]);
                else if (a[0].equals("sms")) s.smsApp = a[1];
                else if (a[0].equals("console")) mem.put("console", a[1]);
                else throw new IllegalArgumentException("unknown command " + a[0]);
            } catch (Exception e) {
                r.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
            }
            r.put("enrolled", agent.enrolled()).put("paused", agent.paused()).put("removed", agent.removedByConsole())
                .put("last_error", agent.lastError()).put("findings", agent.lastFindings().size()).put("report", agent.lastReport());
            System.out.println(r);
        }
    }
}
