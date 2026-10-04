package com.tong.passwordvault;

public final class VaultPolicyTest {
    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }
    public static void main(String[] args) {
        check(VaultPolicy.isTrustedDocument("https://appassets.local/index.html"), "local document");
        check(VaultPolicy.isTrustedDocument("https://appassets.local/#vault"), "local fragment");
        for (String url : new String[]{"http://appassets.local/index.html", "https://appassets.local.evil/index.html",
                "https://appassets.local@evil/index.html", "https://evil@appassets.local/index.html",
                "https://appassets.local:444/index.html", "https://appassets.local/app.js",
                "https://appassets.local/%2e%2e/index.html", "javascript:alert(1)", null}) {
            check(!VaultPolicy.isTrustedDocument(url), "reject document " + url);
        }
        check(VaultPolicy.isTrustedOrigin("https://appassets.local/style.css"), "local resource");
        check(VaultPolicy.safeName("../../\\bad\u0000.json").indexOf('/') < 0, "path separators");
        check(!VaultPolicy.safeName("..").contains(".."), "dot traversal");
        check(VaultPolicy.safeName(null).equals("backup.json"), "default name");
        check(VaultPolicy.safeName("密码箱-备份.json").equals("密码箱-备份.json"), "Unicode name");
        check(VaultPolicy.safeName("a".repeat(300)).length() <= 120, "bounded name");
        check(VaultPolicy.clipboardTtl(-1) == 30, "default TTL");
        check(VaultPolicy.clipboardTtl(10000) == 300, "bounded TTL");
        check(VaultPolicy.safeMime("text/html").equals("application/octet-stream"), "unsafe MIME");
        check(VaultPolicy.safeMime("application/json").equals("application/json"), "JSON MIME");
        System.out.println("VaultPolicy: " + checks + " origin, path, MIME and expiry checks passed");
    }
}
