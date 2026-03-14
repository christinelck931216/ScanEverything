// CloudVirusChecker.java
// 簡單的雲端查詢工具：呼叫你本機的 vt-proxy，並做 24h 快取。
import java.net.URI;
import java.net.http.*;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class CloudVirusChecker {

    // 可用 JVM 參數覆寫：-DVT_PROXY_URL=http://127.0.0.1:8080
    private static final String BASE =
            System.getProperty("VT_PROXY_URL", "http://localhost:8080");

    private static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    // 24 小時 TTL 的記憶體快取
    private static final long TTL = 24L * 60 * 60 * 1000;
    private static final Map<String, CacheItem> CACHE = new ConcurrentHashMap<>();

    private static class CacheItem {
        final long ts; final Verdict v;
        CacheItem(long ts, Verdict v){ this.ts = ts; this.v = v; }
    }

    public static class Verdict {
        public final boolean malicious;
        public final int engines;
        public final String source; // "vt" | "cache"
        public Verdict(boolean m, int e, String s){
            this.malicious = m; this.engines = e; this.source = s;
        }
    }

    /** 查詢前先看 cache；MISS 才真正打 vt-proxy。 */
    public static Verdict queryWithCache(String sha256) {
        long now = System.currentTimeMillis();
        CacheItem c = CACHE.get(sha256);
        if (c != null && now - c.ts < TTL) {
            System.out.println("[CLOUD] 使用快取（" + sha256 + "）→ malicious=" +
                    c.v.malicious + ", engines=" + c.v.engines + ", source=cache");
            return c.v;
        }

        Verdict v = callProxy(sha256);
        if (v != null) {
            CACHE.put(sha256, new CacheItem(now, v));
        }
        return v;
    }

    /** 實際呼叫 vt-proxy。 */
    private static Verdict callProxy(String sha256) {
        try {
            String url = BASE + "/api/reputation/" + sha256;
            System.out.println("[CLOUD] → 查詢雲端：" + url);

            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(10))
                    .GET().build();

            HttpResponse<String> resp = HTTP.send(req, HttpResponse.BodyHandlers.ofString());

            System.out.println("[CLOUD] ← 回應 " + resp.statusCode());

            if (resp.statusCode() != 200) {
                // 429 (rate limit) / 502 (upstream error) / 500 (server_not_configured)…
                System.out.println("[CLOUD] 非 200 回應，略過雲端判斷。body=" + resp.body());
                return new Verdict(false, 0, "error");
            }

            // vt-proxy 回傳：{"malicious":true/false,"engines":N,"source":"vt|cache"}
            String json = resp.body();
            boolean mal = parseBoolean(json, "\"malicious\":");
            int engines = parseInt(json, "\"engines\":");
            String source = parseString(json, "\"source\":\"");

            System.out.println("[CLOUD] 解析結果 → malicious=" + mal + ", engines=" + engines + ", source=" + source);
            return new Verdict(mal, engines, source == null ? "vt" : source);

        } catch (Exception e) {
            System.out.println("[CLOUD] 呼叫 vt-proxy 失敗：" + e.getMessage());
            return new Verdict(false, 0, "error");
        }
    }

    // ====== 超輕量 JSON 解析（避免額外相依） ======
    private static boolean parseBoolean(String json, String key) {
        int i = json.indexOf(key);
        if (i < 0) return false;
        i += key.length();
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        if (json.startsWith("true", i)) return true;
        if (json.startsWith("false", i)) return false;
        return false;
    }

    private static int parseInt(String json, String key) {
        int i = json.indexOf(key);
        if (i < 0) return 0;
        i += key.length();
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        int s = i;
        while (i < json.length() && Character.isDigit(json.charAt(i))) i++;
        try { return Integer.parseInt(json.substring(s, i)); } catch (Exception e) { return 0; }
    }

    private static String parseString(String json, String keyPrefix) {
        int i = json.indexOf(keyPrefix);
        if (i < 0) return null;
        i += keyPrefix.length();
        int j = json.indexOf('"', i);
        if (j < 0) return null;
        return json.substring(i, j);
    }
}
