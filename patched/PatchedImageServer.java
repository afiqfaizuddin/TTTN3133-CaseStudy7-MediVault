import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

/** Flaw 5 (PATCHED): authentication + input validation + object-level authorization + audit log. */
public class PatchedImageServer {
    static final Map<String, Integer> SESSIONS = Map.of("tok-dr-aisha", 1, "tok-dr-ben", 2);
    static final Map<String, String> IMAGES = Map.of(
        "S-1001", "DICOM-IMAGE-BYTES for S-1001 -> Patient A (routine chest X-ray)",
        "S-2002", "DICOM-IMAGE-BYTES for S-2002 -> Patient B (CONFIDENTIAL oncology CT)");
    static final StudyAccessPolicy POLICY = new StudyAccessPolicy(Map.of(
        "S-1001", Set.of(1), "S-2002", Set.of(2)));
    static final Pattern STUDY_UID = Pattern.compile("^S-[0-9]{4,10}$");   // whitelist

    public static void main(String[] a) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 8082), 0);
        s.createContext("/pacs/image/download", PatchedImageServer::handle);
        s.start();
        System.out.println("PATCHED server on http://127.0.0.1:8082");
    }

    static void handle(HttpExchange ex) throws IOException {
        // 1. Authentication
        Integer doctor = sessionDoctor(ex);
        if (doctor == null) { send(ex, 401, "{\"error\":\"Authentication required\"}"); return; }

        // 2. Input validation (whitelist)
        String uid = param(ex.getRequestURI().getRawQuery(), "study_uid");
        if (uid == null || !STUDY_UID.matcher(uid).matches()) {
            send(ex, 400, "{\"error\":\"Invalid request\"}"); return;
        }

        // 3. Authorization on EVERY request, using the identity from the server-side session
        if (!POLICY.canView(doctor, uid) || !IMAGES.containsKey(uid)) {
            audit("DENIED", doctor, uid, ex);
            // Same response for "forbidden" and "does not exist": stops study_uid enumeration
            send(ex, 404, "{\"error\":\"Study not found\"}"); return;
        }

        audit("ALLOWED", doctor, uid, ex);
        ex.getResponseHeaders().add("Cache-Control", "no-store");
        send(ex, 200, IMAGES.get(uid));
    }

    static void audit(String result, int doctor, String uid, HttpExchange ex) {
        String safe = uid == null ? "-" : uid.replaceAll("[\\r\\n]", "_");   // prevent log forging
        System.out.println("AUDIT result=" + result + " doctor=" + doctor + " study=" + safe
            + " ip=" + ex.getRemoteAddress().getAddress().getHostAddress());
    }
    static Integer sessionDoctor(HttpExchange ex) {
        String c = ex.getRequestHeaders().getFirst("Cookie");
        if (c == null) return null;
        for (String p : c.split(";")) {
            String[] kv = p.trim().split("=", 2);
            if (kv.length == 2 && kv[0].equals("SESSION")) return SESSIONS.get(kv[1]);
        }
        return null;
    }
    static String param(String q, String name) {
        if (q == null) return null;
        for (String p : q.split("&")) {
            String[] kv = p.split("=", 2);
            if (kv[0].equals(name) && kv.length == 2) return URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
        }
        return null;
    }
    static void send(HttpExchange ex, int code, String body) throws IOException {
        byte[] b = (body + "\n").getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream o = ex.getResponseBody()) { o.write(b); }
    }
}
