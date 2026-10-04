package com.tong.passwordvault;

import java.net.URI;
import java.util.Locale;

/** Pure policy code shared by the bridge, provider and executable regression tests. */
final class VaultPolicy {
    static final int MAX_FILE_BYTES = 32 * 1024 * 1024;
    static boolean isTrustedOrigin(String url) {
        if (url == null) return false;
        try {
            URI uri = new URI(url);
            return "https".equalsIgnoreCase(uri.getScheme())
                    && "appassets.local".equalsIgnoreCase(uri.getHost())
                    && uri.getRawUserInfo() == null
                    && (uri.getPort() == -1 || uri.getPort() == 443);
        } catch (Exception ignored) { return false; }
    }
    static boolean isTrustedDocument(String url) {
        if (!isTrustedOrigin(url)) return false;
        try {
            String path = new URI(url).getRawPath();
            return path == null || path.isEmpty() || "/".equals(path) || "/index.html".equals(path);
        } catch (Exception ignored) { return false; }
    }
    static String safeName(String name) {
        if (name == null) return "backup.json";
        String safe = name.replaceAll("[\\\\/:*?\"<>|\\p{Cntrl}]", "_").trim();
        while (safe.contains("..")) safe = safe.replace("..", "_");
        if (safe.isEmpty() || ".".equals(safe)) safe = "backup.json";
        return safe.length() > 120 ? safe.substring(0, 120) : safe;
    }
    static String safeMime(String mime) {
        String value = mime == null ? "" : mime.toLowerCase(Locale.ROOT);
        return value.equals("application/json") || value.equals("text/plain") || value.equals("text/csv")
                ? value : "application/octet-stream";
    }
    static int clipboardTtl(int seconds) { return seconds <= 0 ? 30 : Math.min(300, Math.max(5, seconds)); }
}
