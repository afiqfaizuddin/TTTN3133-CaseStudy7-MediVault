import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Flaw 5 (VULNERABLE): GET /pacs/image/download?study_uid=...
 *  Authenticates the user but never checks that the doctor is assigned to the study. */
public class VulnerableImageServer {
    // session token -> doctor id (stands in for the server-side HTTP session)
    static final Map<String, Integer> SESSIONS = Map.of("tok-dr-aisha", 1, "tok-dr-ben", 2);
    // study_uid -> {assigned doctor id, patient, image payload}
    static final Map<String, String[]> STUDIES = Map.of(
        "S-1001", new String[]{"1", "Patient A (routine chest X-ray)"},
        "S-2002", new String[]{"2", "Patient B (CONFIDENTIAL oncology CT)"});

    public static void main(String[] a) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 8081), 0);
        s.createContext("/pacs/image/download", VulnerableImageServer::handle);
        s.start();
        System.out.println("VULNERABLE server on http://127.0.0.1:8081");
    }

    static void handle(HttpExchange ex) throws IOException {
        Integer doctor = sessionDoctor(ex);
        if (doctor == null) { send(ex, 401, "Not logged in"); return; }   // authentication only

        String uid = param(ex.getRequestURI().getRawQuery(), "study_uid");
        String[] study = STUDIES.get(uid);
        if (study == null) { send(ex, 404, "Study not found"); return; }

        // VULNERABLE: no authorization check - assigned doctor (study[0]) is never compared with 'doctor'
        send(ex, 200, "DICOM-IMAGE-BYTES for " + uid + " -> " + study[1]);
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
