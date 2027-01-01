package app.aegida.phone;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.json.JSONException;
import org.json.JSONObject;

/** HTTPS to the console. Trusts exactly one certificate: the one whose SHA-256 was in the setup link. */
final class ConsoleClient {
    static final class HttpError extends IOException {
        final int status;

        HttpError(int status, String message) {
            super(message);
            this.status = status;
        }
    }

    private static final int MAX_REPLY = 1 << 20;
    private final String base, token;
    private final SSLContext tls;

    ConsoleClient(String base, String fingerprint, String token) {
        this.base = base;
        this.token = token;
        try {
            tls = SSLContext.getInstance("TLS");
            tls.init(null, new TrustManager[] {new Pin(fingerprint)}, new SecureRandom());
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Fails the TLS handshake, before anything is sent, unless the certificate is the pinned one. */
    private static final class Pin implements X509TrustManager {
        private final String want;

        Pin(String want) {
            this.want = want;
        }

        @Override public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException {
            throw new CertificateException("not a server");
        }

        @Override public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {
            if (want == null || want.length() != 64 || c == null || c.length == 0
                || !want.equals(Finding.hex(Finding.digest(c[0].getEncoded()))))
                throw new CertificateException("certificate fingerprint mismatch");
        }

        @Override public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    JSONObject call(String method, String path, JSONObject body) throws IOException {
        HttpsURLConnection c = (HttpsURLConnection) new URL(base + path).openConnection(Proxy.NO_PROXY);
        try {
            c.setSSLSocketFactory(tls.getSocketFactory());
            // the pin identifies the console; its certificate has no address in it to compare
            c.setHostnameVerifier(new HostnameVerifier() {
                @Override public boolean verify(String host, SSLSession s) {
                    return true;
                }
            });
            c.setInstanceFollowRedirects(false);
            c.setConnectTimeout(8000);
            c.setReadTimeout(15000);
            c.setRequestMethod(method);
            c.setRequestProperty("Content-Type", "application/json");
            if (token != null) c.setRequestProperty("Authorization", "Bearer " + token);
            if (body != null) {
                byte[] b = body.toString().getBytes(StandardCharsets.UTF_8);
                c.setDoOutput(true);
                c.setFixedLengthStreamingMode(b.length);
                c.getOutputStream().write(b);
            }
            int st = c.getResponseCode();
            String text = read(st >= 400 ? c.getErrorStream() : c.getInputStream());
            if (st != 200) {
                String msg = "HTTP " + st;
                try {
                    msg = new JSONObject(text).optString("error", msg);
                } catch (JSONException ignored) {
                    // keep the status text
                }
                throw new HttpError(st, msg);
            }
            return new JSONObject(text);
        } catch (JSONException e) {
            throw new IOException("the console sent something unreadable");
        } finally {
            c.disconnect();
        }
    }

    private static String read(InputStream in) throws IOException {
        if (in == null) return "";
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        for (int n; (n = in.read(buf)) > 0; ) {
            o.write(buf, 0, n);
            if (o.size() > MAX_REPLY) throw new IOException("reply too large");
        }
        return new String(o.toByteArray(), StandardCharsets.UTF_8);
    }
}
