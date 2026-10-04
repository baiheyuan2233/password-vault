package com.tong.passwordvault;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.KeyguardManager;
import android.app.PendingIntent;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Debug;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.SystemClock;
import android.graphics.Bitmap;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodManager;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.activity.OnBackPressedCallback;
import androidx.fragment.app.FragmentActivity;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.HashMap;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/**
 * 密码箱 · 安卓外壳  v4.3.3
 * ================================================================
 * 全部业务逻辑在 assets 里的 HTML/JS，这里只做「容器 + 几件安全小事」：
 *   1. 把 assets 通过虚拟域名 https://appassets.local/ 提供服务
 *      （这样页面处于安全上下文，Web Crypto API 才可用）
 *   2. 给每个响应下发严格的安全响应头（CSP 等）—— 响应头比 meta
 *      标签更硬，页面里注入的内容删不掉它
 *   3. 拦截并丢弃一切外部网络请求
 *   4. 防截屏 / 防录屏 / 防最近任务预览（FLAG_SECURE）
 *   5. 提供原生能力：外部浏览器打开网址、分享备份文件、选择备份文件
 *   6. 指纹 / 面容解锁：把主密码用系统 Keystore 密钥加密保管，
 *      且该密钥【必须通过一次活体认证】才允许使用（CryptoObject 流）
 *
 * 安全前提：
 *   - AndroidManifest 中【没有 INTERNET 权限】→ 系统不会给本进程
 *     分配网络 socket，代码写错也发不出去。
 *   - 唯一的权限是 USE_BIOMETRIC，只用于弹出系统的验证界面。
 * ================================================================
 */
public class MainActivity extends FragmentActivity {

    /** 虚拟域名，只在本进程内由 shouldInterceptRequest 映射到 assets */
    private static final String HOST = "appassets.local";
    private static final String BASE = "https://" + HOST + "/";

    private static final int REQ_FILE = 1001;
    private static final int REQ_SAVE = 1002;
    private static final int REQ_SHARE = 1003;

    /** 生物识别凭据存放位置 */
    private static final String BIO_PREF  = "vault_bio";
    private static final String BIO_KEY   = "credential";   // 密文：iv:ct（Base64）
    private static final String BIO_LEVEL = "level";        // strong / weak
    private static final String BIO_ALIAS = "vault_bio_aes";

    private static final int MODE_NONE = 0;
    private static final int MODE_ENCRYPT = 1;
    private static final int MODE_DECRYPT = 2;

    /**
     * 下发给页面的内容安全策略。
     * 关键一条是 connect-src 'none'：页面在浏览器层面就没有任何
     * 外发通道，fetch / XHR / WebSocket / sendBeacon 全部直接被拒。
     */
    private static final String CSP =
            "default-src 'none'; " +
            "base-uri 'none'; " +
            "form-action 'none'; " +
            "object-src 'none'; " +
            "frame-ancestors 'none'; " +
            "script-src 'self'; " +
            "style-src 'self' 'unsafe-inline'; " +
            "img-src 'self' data:; " +
            "font-src 'self'; " +
            "manifest-src 'self'; " +
            "worker-src 'self'; " +
            "connect-src 'none'; " +
            "media-src 'none'";

    private WebView web;
    private Object platformBackCallback;
    // Written only by WebView callbacks on the main thread; bridge reads never call WebView APIs.
    private volatile boolean trustedDocument;
    private volatile long documentSession;
    private volatile boolean destroyed;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService fileWorker = Executors.newSingleThreadExecutor();
    private NativeFileRequest pendingFile;
    private NativeFileRequest saveChooserRequest;
    private NativeFileRequest shareChooserRequest;
    private String ownedClipToken;
    private long ownedClipTimestamp;
    private long ownedClipExpires;
    private BiometricPrompt activeBioPrompt;
    private long bioSession;
    private long bioOperation;
    private ValueCallback<Uri[]> filePathCallback;

    private boolean bioPromptShowing = false;
    private boolean externalActive = false;   // 本应用主动拉起的外部界面
    private boolean userLeft = false;         // 用户按了 Home / 切换应用
    private volatile boolean secureScreenOn = true;    // 防截屏（默认开）

    private int pendingMode = MODE_NONE;
    private String pendingSecret = null;      // 加密时要保管的主密码
    private byte[] pendingIv = null;          // 解密时的 IV
    private byte[] pendingCt = null;          // 解密时的密文

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override public void handleOnBackPressed() { requestAppBack(); }
        });

        // 生产环境关闭 WebView 远程调试（连同 Chrome 的设备检查一起关掉）
        WebView.setWebContentsDebuggingEnabled(false);

        // 先上防截屏，保证从第一帧起就没有能被截走的画面
        applySecureScreen(true);

        web = new WebView(this);
        web.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        web.setBackgroundColor(0xFFF4F1E9);
        setContentView(web);

        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);          // 应用逻辑全在 JS 里，必须开
        s.setDomStorageEnabled(true);          // localStorage：密文就存在这里
        s.setDatabaseEnabled(false);           // 用不到 WebSQL，关掉少一个入口
        s.setAllowFileAccess(false);           // 不允许 file:// 访问
        s.setAllowFileAccessFromFileURLs(false);
        s.setAllowUniversalAccessFromFileURLs(false);
        // 说明：允许 content:// 访问是 <input type="file"> 选备份文件所必需的。
        // 页面里所有导航都已被 shouldOverrideUrlLoading 限制在虚拟域名内，
        // 攻击者没有办法让 WebView 去加载一个 content:// 地址，所以这里保持开启。
        s.setAllowContentAccess(true);
        s.setSupportZoom(false);
        s.setBuiltInZoomControls(false);
        s.setDisplayZoomControls(false);
        s.setMediaPlaybackRequiresUserGesture(true);
        s.setGeolocationEnabled(false);
        s.setSaveFormData(false);              // 不让 WebView 记表单
        s.setSavePassword(false);
        s.setSupportMultipleWindows(false);
        s.setJavaScriptCanOpenWindowsAutomatically(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setCacheMode(WebSettings.LOAD_NO_CACHE);
        // 双保险：即使哪天误加了联网权限，WebView 这一层也拒绝加载网络资源
        try { s.setBlockNetworkLoads(true); } catch (Throwable ignored) {}
        // 关掉 WebView 自带的"安全浏览"在线查询 —— 那也是一种联网行为
        try { s.setSafeBrowsingEnabled(false); } catch (Throwable ignored) {}
        s.setUserAgentString(s.getUserAgentString() + " PasswordVault/4.3.3");

        web.setWebViewClient(new VaultClient());
        web.setWebChromeClient(new VaultChromeClient());
        web.addJavascriptInterface(new Bridge(), "AndroidBridge");

        web.setVerticalScrollBarEnabled(false);
        web.setHorizontalScrollBarEnabled(false);
        web.setOverScrollMode(WebView.OVER_SCROLL_NEVER);

        if (savedInstanceState == null) {
            web.loadUrl(BASE + "index.html");
        } else {
            if (web.restoreState(savedInstanceState) == null) web.loadUrl(BASE + "index.html");
        }
        ShareProvider.cleanExpired(this);
    }

    /* ============================================================
       资源加载：只放行自己的虚拟域名，其余一律拦掉
       ============================================================ */
    private class VaultClient extends WebViewClient {

        @Override
        public void onPageStarted(WebView view, String url, Bitmap favicon) {
            documentSession++;
            trustedDocument = VaultPolicy.isTrustedDocument(url);
            cancelBioPrompt();
            super.onPageStarted(view, url, favicon);
        }

        @Override
        public void onPageFinished(WebView view, String url) {
            trustedDocument = VaultPolicy.isTrustedDocument(url)
                    && VaultPolicy.isTrustedDocument(view.getUrl());
            super.onPageFinished(view, url);
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest request,
                                    android.webkit.WebResourceError error) {
            if (request.isForMainFrame()) trustedDocument = false;
            super.onReceivedError(view, request, error);
        }

        @Override
        public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
            return intercept(request.getUrl());
        }

        @Override
        @SuppressWarnings("deprecation")
        public WebResourceResponse shouldInterceptRequest(WebView view, String url) {
            return intercept(Uri.parse(url));
        }

        private WebResourceResponse intercept(Uri uri) {
            if (!VaultPolicy.isTrustedOrigin(uri.toString())) {
                // 任何指向外部的资源请求，直接拒绝，不给它出网的机会
                return deny(403, "Forbidden");
            }
            String path = uri.getPath();
            if (path == null || path.isEmpty() || "/".equals(path)) {
                path = "/index.html";
            }
            if (path.contains("..") || path.contains("\\") || path.indexOf('\0') >= 0) {
                return deny(403, "Forbidden");
            }
            String assetPath = path.startsWith("/") ? path.substring(1) : path;
            try {
                InputStream in = getAssets().open(assetPath);
                return new WebResourceResponse(guessMime(assetPath), "utf-8",
                        200, "OK", securityHeaders(), in);
            } catch (IOException e) {
                return deny(404, "Not Found");
            }
        }

        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            return handleUrl(request.getUrl());
        }

        @Override
        @SuppressWarnings("deprecation")
        public boolean shouldOverrideUrlLoading(WebView view, String url) {
            return handleUrl(Uri.parse(url));
        }

        /** 内部页面照常导航；外部网址一律交给系统浏览器，WebView 自己绝不加载外部内容 */
        private boolean handleUrl(Uri uri) {
            if (VaultPolicy.isTrustedDocument(uri.toString())) {
                return false;
            }
            openExternal(uri, "选择浏览器打开");
            return true;
        }
    }

    /** 每个资源响应都带上的安全头 */
    private static HashMap<String, String> securityHeaders() {
        HashMap<String, String> h = new HashMap<>();
        h.put("Content-Security-Policy", CSP);
        h.put("X-Content-Type-Options", "nosniff");
        h.put("Referrer-Policy", "no-referrer");
        h.put("Cross-Origin-Opener-Policy", "same-origin");
        h.put("Cross-Origin-Resource-Policy", "same-origin");
        h.put("Permissions-Policy", "geolocation=(), camera=(), microphone=(), usb=(), payment=()");
        h.put("Cache-Control", "no-store");
        return h;
    }

    /**
     * 交给系统打开外部链接。
     * 用 createChooser 会弹出「用哪个应用打开」的选择框 —— 这正是要的
     * 「选择浏览器」能力；勾了「始终」之后系统会记住你的选择。
     * 注意：外部内容永远不回到 WebView 里加载，一律交给别的应用。
     */
    private void openExternal(Uri uri, String title) {
        if (uri == null) return;
        String scheme = uri.getScheme();
        if (scheme == null) return;
        scheme = scheme.toLowerCase();
        if (!scheme.equals("http") && !scheme.equals("https")
                && !scheme.equals("mailto") && !scheme.equals("tel")) {
            return;
        }
        try {
            Intent view = new Intent(Intent.ACTION_VIEW, uri);
            view.addCategory(Intent.CATEGORY_BROWSABLE);
            externalActive = true;   // 这是本应用主动拉起的界面，别误判成"用户离开了"
            startActivity(Intent.createChooser(view, title));
        } catch (ActivityNotFoundException e) {
            externalActive = false;
            Toast.makeText(this, "手机上还没有能打开这个链接的应用", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            externalActive = false;
            Toast.makeText(this, "打开失败", Toast.LENGTH_SHORT).show();
        }
    }

    private static WebResourceResponse deny(int code, String reason) {
        return new WebResourceResponse("text/plain", "utf-8",
                code, reason, new HashMap<String, String>(), new ByteArrayInputStream(new byte[0]));
    }

    private static String guessMime(String p) {
        String lower = p.toLowerCase();
        if (lower.endsWith(".html") || lower.endsWith(".htm")) return "text/html";
        if (lower.endsWith(".js")) return "application/javascript";
        if (lower.endsWith(".css")) return "text/css";
        if (lower.endsWith(".json") || lower.endsWith(".webmanifest")) return "application/json";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
        if (lower.endsWith(".svg")) return "image/svg+xml";
        if (lower.endsWith(".ico")) return "image/x-icon";
        if (lower.endsWith(".woff2")) return "font/woff2";
        return "application/octet-stream";
    }

    /* ============================================================
       防截屏 / 防录屏 / 防最近任务预览
       ============================================================ */
    private void applySecureScreen(boolean on) {
        secureScreenOn = on;
        try {
            if (on) {
                getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                        WindowManager.LayoutParams.FLAG_SECURE);
            } else {
                getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
            }
        } catch (Throwable ignored) {}
        if (Build.VERSION.SDK_INT >= 33) {
            try { setRecentsScreenshotEnabled(!on); } catch (Throwable ignored) {}
        }
    }

    /* ============================================================
       指纹 / 面容：用 Keystore 保管主密码
       ============================================================ */
    private SharedPreferences bioPrefs() {
        return getSharedPreferences(BIO_PREF, MODE_PRIVATE);
    }

    /** 这台设备的生物识别属于哪个等级 */
    private String biometricLevel() {
        try {
            BiometricManager bm = BiometricManager.from(this);
            // 注意：androidx 里这两档是 int 常量（平台的同名类是 String，别混用）
            final int strong = BiometricManager.Authenticators.BIOMETRIC_STRONG;
            if (bm.canAuthenticate(strong) == BiometricManager.BIOMETRIC_SUCCESS) return "strong";
        } catch (Throwable ignored) {}
        return "none";
    }

    private boolean biometricReady() {
        return "strong".equals(biometricLevel());
    }

    /** StrongBox is optional; per-operation strong biometric authentication is mandatory. */
    private SecretKey bioSecretKey() throws Exception {
        if (!biometricReady()) throw new IllegalStateException("需要强生物识别");
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(BIO_ALIAS)) {
            SecretKey existing = (SecretKey) ks.getKey(BIO_ALIAS, null);
            if (!authBound(existing)) {
                dropBioKey();
                throw new IllegalStateException("旧生物识别凭据需要重新启用");
            }
            return existing;
        }
        SecretKey key = null;
        try { key = makeAuthKey(true); } catch (Exception unavailable) { }
        if (key == null) key = makeAuthKey(false);
        if (!authBound(key)) {
            dropBioKey();
            throw new IllegalStateException("密钥没有绑定每次身份验证");
        }
        bioPrefs().edit().putString(BIO_LEVEL, "strong").apply();
        return key;
    }

    private SecretKey makeAuthKey(boolean strongBox) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(BIO_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .setUnlockedDeviceRequired(true)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true);
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(-1);
        }
        if (strongBox) builder.setIsStrongBoxBacked(true);
        kg.init(builder.build());
        return kg.generateKey();
    }

    private boolean authBound(SecretKey key) throws Exception {
        if (key == null) return false;
        SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), "AndroidKeyStore");
        KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
        if (!info.isUserAuthenticationRequired() || info.getUserAuthenticationValidityDurationSeconds() > 0) {
            return false;
        }
        return Build.VERSION.SDK_INT < 30
                || info.getUserAuthenticationType() == KeyProperties.AUTH_BIOMETRIC_STRONG;
    }

    private boolean keyRequiresAuth() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            return ks.containsAlias(BIO_ALIAS) && authBound((SecretKey) ks.getKey(BIO_ALIAS, null));
        } catch (Exception ignored) { return false; }
    }

    private void dropBioKey() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(BIO_ALIAS)) ks.deleteEntry(BIO_ALIAS);
        } catch (Exception ignored) {
        }
        bioPrefs().edit().remove(BIO_KEY).remove(BIO_LEVEL).apply();
    }

    /** 往网页里回调生物识别的结果 */
    private void callJs(final String js) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (web != null && fromVault()) web.evaluateJavascript(js, null);
            }
        });
    }

    private void failPrompt() {
        int mode = pendingMode;
        long session = bioSession;
        clearBioPending();
        if (session != documentSession || !fromVault()) return;
        if (mode == MODE_ENCRYPT) {
            callJs("window.__vaultBioEnableResult && window.__vaultBioEnableResult(false);");
        } else {
            callJs("window.__vaultBioResult && window.__vaultBioResult(false, null);");
        }
    }

    private void clearBioPending() {
        pendingSecret = null;
        if (pendingCt != null) Arrays.fill(pendingCt, (byte) 0);
        if (pendingIv != null) Arrays.fill(pendingIv, (byte) 0);
        pendingCt = null;
        pendingIv = null;
        pendingMode = MODE_NONE;
    }

    private void cancelBioPrompt() {
        bioOperation++;
        if (activeBioPrompt != null) activeBioPrompt.cancelAuthentication();
        activeBioPrompt = null;
        bioPromptShowing = false;
        clearBioPending();
    }

    /**
     * 弹出验证框，并把"授权过的密码器"交给系统。
     * 这一点是整个指纹方案的核心：BiometricPrompt 认证成功后会返回一个
     * 已被授权使用的 Cipher，只有用它才能完成加解密。
     */
    private void startCryptoPrompt() {
        if (bioPromptShowing) return;
        if (!fromVault() || bioSession != documentSession || !biometricReady()) { failPrompt(); return; }
        bioPromptShowing = true;
        final long operation = ++bioOperation;

        Cipher cipher;
        try {
            cipher = Cipher.getInstance("AES/GCM/NoPadding");
            if (pendingMode == MODE_ENCRYPT) {
                cipher.init(Cipher.ENCRYPT_MODE, bioSecretKey());
            } else {
                cipher.init(Cipher.DECRYPT_MODE, bioSecretKey(), new GCMParameterSpec(128, pendingIv));
            }
        } catch (KeyPermanentlyInvalidatedException e) {
            // 系统里新录了指纹，旧密钥已作废 —— 需要用户重新开启一次
            bioPromptShowing = false;
            dropBioKey();
            failPrompt();
            return;
        } catch (Throwable t) {
            bioPromptShowing = false;
            failPrompt();
            return;
        }

        BiometricPrompt prompt = new BiometricPrompt(this, getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        if (operation != bioOperation) return;
                        bioPromptShowing = false;
                        activeBioPrompt = null;
                        int mode = pendingMode;
                        try {
                            if (!fromVault() || bioSession != documentSession || mode == MODE_NONE) {
                                clearBioPending();
                                return;
                            }
                            Cipher c = result.getCryptoObject() == null
                                    ? null : result.getCryptoObject().getCipher();
                            if (c == null) throw new IllegalStateException("没有拿到已授权的密码器");
                            if (mode == MODE_ENCRYPT) {
                                byte[] iv = c.getIV();
                                byte[] ct = c.doFinal(pendingSecret.getBytes(StandardCharsets.UTF_8));
                                String payload = Base64.encodeToString(iv, Base64.NO_WRAP)
                                        + ":" + Base64.encodeToString(ct, Base64.NO_WRAP);
                                bioPrefs().edit().putString(BIO_KEY, payload).apply();
                                clearBioPending();
                                callJs("window.__vaultBioEnableResult && window.__vaultBioEnableResult(true);");
                            } else {
                                byte[] pt = c.doFinal(pendingCt);
                                String pw = new String(pt, StandardCharsets.UTF_8);
                                Arrays.fill(pt, (byte) 0);
                                clearBioPending();
                                callJs("window.__vaultBioResult && window.__vaultBioResult(true, "
                                        + JSONObject.quote(pw) + ");");
                            }
                        } catch (Throwable t) {
                            failPrompt();
                        }
                    }

                    @Override
                    public void onAuthenticationError(int code, CharSequence errString) {
                        if (operation != bioOperation) return;
                        bioPromptShowing = false;
                        activeBioPrompt = null;
                        failPrompt();
                    }

                    @Override
                    public void onAuthenticationFailed() {
                        // 单次不匹配，系统会让你继续重试，这里不回调
                    }
                });

        BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
                .setTitle("解锁密码箱")
                .setSubtitle("使用系统支持的强生物识别验证身份")
                .setAllowedAuthenticators(authenticatorForLevel())
                .setNegativeButtonText("改用主密码")
                .setConfirmationRequired(false)
                .build();

        try {
            activeBioPrompt = prompt;
            prompt.authenticate(info, new BiometricPrompt.CryptoObject(cipher));
        } catch (Throwable e) {
            bioPromptShowing = false;
            failPrompt();
        }
    }

    /** 提示框允许的认证方式，必须和当初创建密钥时用的等级一致 */
    private int authenticatorForLevel() {
        return BiometricManager.Authenticators.BIOMETRIC_STRONG;
    }

    /* ============================================================
       环境自检（只读，不写任何文件）
       ============================================================ */
    private boolean hasPermission(String name) {
        try {
            return checkSelfPermission(name) == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean rootSuspect() {
        String[] paths = {
                "/system/app/Superuser.apk", "/sbin/su", "/system/bin/su", "/system/xbin/su",
                "/data/local/xbin/su", "/data/local/bin/su", "/system/sd/xbin/su",
                "/system/bin/failsafe/su", "/data/local/su", "/su/bin/su", "/system/xbin/daemonsu"
        };
        for (String p : paths) {
            try { if (new File(p).exists()) return true; } catch (Throwable ignored) {}
        }
        try {
            String tags = Build.TAGS;
            if (tags != null && tags.contains("test-keys")) return true;
        } catch (Throwable ignored) {}
        return false;
    }

    private boolean emulatorSuspect() {
        try {
            return Build.FINGERPRINT.startsWith("generic")
                    || Build.FINGERPRINT.contains("vbox")
                    || Build.FINGERPRINT.contains("emulator")
                    || Build.MODEL.contains("google_sdk")
                    || Build.MODEL.contains("Emulator")
                    || Build.MODEL.contains("Android SDK built for")
                    || Build.MANUFACTURER.contains("Genymotion")
                    || Build.HARDWARE.contains("goldfish")
                    || Build.HARDWARE.contains("ranchu");
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean isDebuggable() {
        try {
            return (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        } catch (Throwable t) {
            return false;
        }
    }

    /* ---------------- 「谁能看到你的屏幕」：只读设备信息 ----------------
       下面这些全是系统公开的设置项，读它们不需要任何权限，我们也只读不写。
       这正是"不加权限"和"能给你看得见的信息"两者能同时成立的原因。 */

    /** 尽力把包名换成人看得懂的名字；换不到（安卓 11 起的包可见性限制）就返回空 */
    private String labelOf(String pkg) {
        try {
            String label = String.valueOf(getPackageManager().getApplicationLabel(
                    getPackageManager().getApplicationInfo(pkg, 0)));
            return label.equals(pkg) ? "" : label;
        } catch (Throwable t) {
            return "";
        }
    }

    /** 当前开着的「无障碍服务」。安卓上只有它能逐字读走屏幕内容，
     *  所以这是回答"谁可能偷看你的密码"最实在的一条线索。 */
    private JSONArray enabledAccessibility() {
        JSONArray arr = new JSONArray();
        try {
            String raw = Settings.Secure.getString(getContentResolver(),
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            if (raw == null || raw.isEmpty()) return arr;
            for (String item : raw.split(":")) {
                if (item == null || item.isEmpty()) continue;
                String pkg = item.contains("/") ? item.substring(0, item.indexOf('/')) : item;
                if (getPackageName().equals(pkg)) continue;   // 自己不算
                String label = labelOf(pkg);
                arr.put(label.isEmpty() ? pkg : (label + "  (" + pkg + ")"));
            }
        } catch (Throwable ignored) {
        }
        return arr;
    }

    /** 当前默认输入法：它看得见你敲进去的每一个字，主密码也不例外 */
    private String currentIme() {
        try {
            String id = Settings.Secure.getString(getContentResolver(),
                    Settings.Secure.DEFAULT_INPUT_METHOD);
            return id == null ? "" : id;
        } catch (Throwable t) {
            return "";
        }
    }

    private String imeLabel(String imeId) {
        try {
            InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
            if (imm != null) {
                for (InputMethodInfo info : imm.getEnabledInputMethodList()) {
                    if (info.getId().equals(imeId)) {
                        return String.valueOf(info.loadLabel(getPackageManager()));
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    /** 是不是系统自带输入法。能问到包信息就按 FLAG_SYSTEM 判，问不到就按包名前缀保守估。 */
    private boolean imeThirdParty(String imeId) {
        if (imeId == null || imeId.isEmpty()) return false;
        String pkg = imeId.contains("/") ? imeId.substring(0, imeId.indexOf('/')) : imeId;
        try {
            ApplicationInfo ai = getPackageManager().getApplicationInfo(pkg, 0);
            return (ai.flags & ApplicationInfo.FLAG_SYSTEM) == 0;
        } catch (Throwable ignored) {
        }
        return !(pkg.startsWith("com.android.") || pkg.startsWith("com.google.android.")
                || pkg.startsWith("com.samsung.") || pkg.startsWith("com.huawei.")
                || pkg.startsWith("com.hihonor.") || pkg.startsWith("com.miui.")
                || pkg.startsWith("com.oppo.") || pkg.startsWith("com.coloros.")
                || pkg.startsWith("com.vivo.") || pkg.startsWith("com.iqoo."));
    }

    /** 手机有没有设锁屏密码 */
    private boolean deviceHasLock() {
        try {
            KeyguardManager km = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
            return km == null || km.isDeviceSecure();
        } catch (Throwable t) {
            return true;   // 查不出来就不吓唬人
        }
    }

    private boolean globalFlag(String key) {
        try {
            return Settings.Global.getInt(getContentResolver(), key, 0) != 0;
        } catch (Throwable t) {
            return false;
        }
    }

    private String patchLevel() {
        try {
            String p = Build.VERSION.SECURITY_PATCH;
            return p == null ? "" : p;
        } catch (Throwable t) {
            return "";
        }
    }

    private String installerPkg() {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                android.content.pm.InstallSourceInfo info =
                        getPackageManager().getInstallSourceInfo(getPackageName());
                String p = info.getInstallingPackageName();
                return p == null ? "" : p;
            }
            String p = getPackageManager().getInstallerPackageName(getPackageName());
            return p == null ? "" : p;
        } catch (Throwable t) {
            return "";
        }
    }

    /* ============================================================
       暴露给网页的原生能力
       ============================================================ */
    private class Bridge {

        @JavascriptInterface
        public String version() {
            return fromVault() ? "4.3.3" : "";
        }

        /** 这台设备能不能用指纹 / 面容 */
        @JavascriptInterface
        public String bioAvailable() {
            if (!fromVault()) return "false";
            return biometricReady() ? "true" : "false";
        }

        /** 是否已经存过用于解锁的凭据（并且那把密钥还在） */
        @JavascriptInterface
        public String bioHas() {
            if (!fromVault()) return "false";
            try {
                if (!bioPrefs().contains(BIO_KEY)) return "false";
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                return ks.containsAlias(BIO_ALIAS) && keyRequiresAuth() ? "true" : "false";
            } catch (Exception e) {
                return "false";
            }
        }

        @JavascriptInterface
        public void bioEnable(final String masterPassword) {
            if (!fromVault()) return;
            final long session = documentSession;
            runOnUiThread(() -> {
                if (!fromVault() || session != documentSession) return;
                if (bioPromptShowing || masterPassword == null || masterPassword.isEmpty()
                        || masterPassword.length() > 4096 || !biometricReady()) {
                    callJs("window.__vaultBioEnableResult && window.__vaultBioEnableResult(false);");
                    return;
                }
                if (!keyRequiresAuth()) dropBioKey();
                pendingSecret = masterPassword;
                pendingMode = MODE_ENCRYPT;
                bioSession = session;
                startCryptoPrompt();
            });
        }

        @JavascriptInterface
        public void bioCancel() {
            if (!fromVault()) return;
            final long session = documentSession;
            runOnUiThread(() -> {
                if (!fromVault() || session != documentSession) return;
                cancelBioPrompt();
            });
        }

        @JavascriptInterface
        public void bioDisable() {
            if (!fromVault()) return;
            final long session = documentSession;
            runOnUiThread(() -> {
                if (!fromVault() || session != documentSession) return;
                cancelBioPrompt();
                dropBioKey();
            });
        }

        @JavascriptInterface
        public void bioUnlock() {
            if (!fromVault()) return;
            final long session = documentSession;
            runOnUiThread(() -> {
                if (!fromVault() || session != documentSession) return;
                if (bioPromptShowing || !biometricReady() || !keyRequiresAuth()
                        || !bioPrefs().contains(BIO_KEY)) {
                    callJs("window.__vaultBioResult && window.__vaultBioResult(false, null);");
                    return;
                }
                String stored = bioPrefs().getString(BIO_KEY, null);
                int split = stored == null ? -1 : stored.indexOf(':');
                try {
                    if (split <= 0 || stored.length() > 16384) throw new IllegalArgumentException();
                    pendingIv = Base64.decode(stored.substring(0, split), Base64.NO_WRAP);
                    pendingCt = Base64.decode(stored.substring(split + 1), Base64.NO_WRAP);
                    if (pendingIv.length != 12 || pendingCt.length < 16) throw new IllegalArgumentException();
                } catch (Exception invalid) {
                    clearBioPending();
                    dropBioKey();
                    callJs("window.__vaultBioResult && window.__vaultBioResult(false, null);");
                    return;
                }
                pendingMode = MODE_DECRYPT;
                bioSession = session;
                startCryptoPrompt();
            });
        }

        /** 防截屏开关（网页里的「设置 → 安全」控制） */
        @JavascriptInterface
        public void secureScreen(final boolean on) {
            if (!fromVault()) return;
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (fromVault()) applySecureScreen(on);
                }
            });
        }

        /** 环境自检结果，给「安全中心」用 */
        @JavascriptInterface
        public String securityInfo() {
            if (!fromVault()) return "{}";
            JSONObject o = new JSONObject();
            try {
                o.put("internetPermission", hasPermission("android.permission.INTERNET"));
                o.put("screenshotBlocked", secureScreenOn);
                o.put("biometric", biometricLevel());
                o.put("biometricBound", keyRequiresAuth() && bioPrefs().contains(BIO_KEY));
                o.put("biometricRequired", keyRequiresAuth());
                o.put("rootSuspect", rootSuspect());
                o.put("debugger", Debug.isDebuggerConnected());
                o.put("emulator", emulatorSuspect());
                o.put("debuggable", isDebuggable());
                o.put("sdk", Build.VERSION.SDK_INT);
                o.put("version", "4.3.3");

                /* 谁能看到你的屏幕（全部零权限可读） */
                o.put("a11yList", enabledAccessibility());
                String ime = currentIme();
                o.put("ime", ime);
                o.put("imeName", imeLabel(ime));
                o.put("imeThirdParty", imeThirdParty(ime));

                /* 这台设备的状态 */
                o.put("screenLock", deviceHasLock());
                o.put("adbEnabled", globalFlag(Settings.Global.ADB_ENABLED));
                o.put("devOptions", globalFlag(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED));
                o.put("patch", patchLevel());
                o.put("installer", installerPkg());
            } catch (Throwable ignored) {
            }
            return o.toString();
        }

        /** 用外部浏览器打开网址 —— 会弹出系统选择器，让你挑用哪个浏览器 */
        @JavascriptInterface
        public void openUrl(final String url) {
            if (!fromVault()) return;
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    try {
                        if (!fromVault()) return;
                        openExternal(Uri.parse(url), "选择浏览器打开");
                    } catch (Exception ignored) {
                    }
                }
            });
        }

        @JavascriptInterface
        public void saveFile(String name, String data, String mime, String requestId) {
            requestFile(name, data, mime, requestId, false);
        }

        @JavascriptInterface
        public void saveAndShare(String name, String data, String mime, String requestId) {
            requestFile(name, data, mime, requestId, true);
        }

        @JavascriptInterface
        public void copySensitive(String text, int ttlSeconds, String requestId) {
            if (!fromVault()) return;
            final long session = documentSession;
            runOnUiThread(() -> {
                if (!fromVault() || session != documentSession) return;
                try {
                    if (text == null || text.length() > 1024 * 1024) throw new IllegalArgumentException();
                    ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                    if (clipboard == null) throw new IllegalStateException();
                    String token = UUID.randomUUID().toString();
                    ClipData clip = ClipData.newPlainText("密码箱", text);
                    PersistableBundle extras = new PersistableBundle();
                    extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                    extras.putString("com.tong.passwordvault.CLIP_OWNER", token);
                    clip.getDescription().setExtras(extras);
                    clipboard.setPrimaryClip(clip);
                    ownedClipToken = token;
                    ClipDescription current = clipboard.getPrimaryClipDescription();
                    ownedClipTimestamp = current == null ? -1 : current.getTimestamp();
                    ownedClipExpires = SystemClock.elapsedRealtime() + VaultPolicy.clipboardTtl(ttlSeconds) * 1000L;
                    mainHandler.postDelayed(() -> clearOwnedClipboard(token), VaultPolicy.clipboardTtl(ttlSeconds) * 1000L);
                    clipboardResult(requestId, session, true, "已复制，稍后自动清除");
                } catch (Exception unavailable) {
                    clipboardResult(requestId, session, false, "无法写入系统剪贴板");
                }
            });
        }

        @JavascriptInterface
        public void clearSensitiveClipboard() {
            if (!fromVault()) return;
            runOnUiThread(() -> { if (fromVault()) clearOwnedClipboard(ownedClipToken); });
        }
    }

    private boolean fromVault() {
        return trustedDocument && !destroyed;
    }

    private static final class NativeFileRequest {
        final String id, name, mime, token = UUID.randomUUID().toString();
        final long session;
        byte[] bytes;
        File file;
        volatile boolean completed;
        volatile boolean writing;
        NativeFileRequest(String id, String name, String mime, long session) {
            this.id = id; this.name = name; this.mime = mime; this.session = session;
        }
    }

    private void fileResult(NativeFileRequest request, String status, String message) {
        // UI thread owns completion; stale pages never receive another page's results.
        if (request.completed) return;
        request.completed = true;
        if (pendingFile == request) pendingFile = null;
        if (!request.writing) {
            if (request.bytes != null) Arrays.fill(request.bytes, (byte) 0);
            request.bytes = null;
        }
        if (request.file != null && !"success".equals(status)) ShareProvider.remove(this, request.file);
        if (request.session != documentSession || !fromVault()) return;
        callJs("window.__vaultFileResult && window.__vaultFileResult(" + JSONObject.quote(request.id)
                + "," + JSONObject.quote(status) + "," + JSONObject.quote(message) + ");");
    }

    private void requestFile(String name, String base64, String mime, String id, boolean share) {
        if (!fromVault()) return;
        final NativeFileRequest request = new NativeFileRequest(id == null ? "" : id,
                VaultPolicy.safeName(name), VaultPolicy.safeMime(mime), documentSession);
        runOnUiThread(() -> {
            if (!fromVault() || request.session != documentSession) return;
            if (request.id.length() > 160 || pendingFile != null) {
                fileResult(request, "error", "请先完成当前的文件操作");
                return;
            }
            if (base64 == null || base64.length() > ((VaultPolicy.MAX_FILE_BYTES + 2L) / 3L) * 4L) {
                fileResult(request, "error", "文件为空或超过 32 MB 限制");
                return;
            }
            pendingFile = request;
            fileWorker.execute(() -> {
                try {
                    byte[] bytes = Base64.decode(base64, Base64.NO_WRAP);
                    if (request.completed) { Arrays.fill(bytes, (byte) 0); return; }
                    if (bytes.length == 0 || bytes.length > VaultPolicy.MAX_FILE_BYTES) {
                        Arrays.fill(bytes, (byte) 0);
                        throw new IOException();
                    }
                    if (share) {
                        request.file = ShareProvider.create(this, request.name);
                        try (FileOutputStream output = new FileOutputStream(request.file)) { output.write(bytes); }
                        Arrays.fill(bytes, (byte) 0);
                    } else request.bytes = bytes;
                    mainHandler.post(() -> {
                        if (request.completed) {
                            if (request.file != null) ShareProvider.remove(this, request.file);
                            if (request.bytes != null) Arrays.fill(request.bytes, (byte) 0);
                            request.bytes = null;
                            return;
                        }
                        if (destroyed || !fromVault() || request.session != documentSession) {
                            fileResult(request, "cancel", "页面已关闭");
                            return;
                        }
                        try {
                            externalActive = true;
                            if (share) launchShare(request);
                            else {
                                Intent save = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                                save.addCategory(Intent.CATEGORY_OPENABLE);
                                save.setType(request.mime);
                                save.putExtra(Intent.EXTRA_TITLE, request.name);
                                saveChooserRequest = request;
                                startActivityForResult(save, REQ_SAVE);
                            }
                        } catch (Exception unavailable) {
                            externalActive = false;
                            fileResult(request, "error", "无法打开系统文件界面");
                        }
                    });
                } catch (Exception failure) {
                    mainHandler.post(() -> fileResult(request, "error", "生成文件失败"));
                }
            });
        });
    }

    private void launchShare(NativeFileRequest request) {
        Uri uri = ShareProvider.uriFor(this, request.file);
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType(request.mime);
        send.putExtra(Intent.EXTRA_STREAM, uri);
        send.putExtra(Intent.EXTRA_SUBJECT, request.name);
        send.setClipData(ClipData.newUri(getContentResolver(), request.name, uri));
        send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        Intent selected = new Intent(this, ShareChosenReceiver.class);
        selected.putExtra("token", request.token);
        // The explicit non-exported receiver bounds the mutable chooser callback.
        PendingIntent result = PendingIntent.getBroadcast(this, 0, selected,
                PendingIntent.FLAG_CANCEL_CURRENT | PendingIntent.FLAG_ONE_SHOT
                        | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0));
        ShareChosenReceiver.attach(this);
        Intent chooser = Intent.createChooser(send, "分享备份文件", result.getIntentSender());
        chooser.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        shareChooserRequest = request;
        startActivityForResult(chooser, REQ_SHARE);
    }

    void shareChosen(String token) {
        runOnUiThread(() -> {
            NativeFileRequest request = shareChooserRequest;
            if (request == null || !request.token.equals(token)) return;
            fileResult(request, "success", "已交给所选应用；发送结果由该应用确认");
            android.content.Context app = getApplicationContext();
            mainHandler.postDelayed(() -> ShareProvider.cleanExpired(app), ShareProvider.CACHE_TTL_MS + 1000);
        });
    }

    private void clipboardResult(String id, long session, boolean success, String message) {
        if (session != documentSession || !fromVault()) return;
        callJs("window.__vaultClipboardResult && window.__vaultClipboardResult("
                + JSONObject.quote(id == null ? "" : id) + "," + success + ","
                + JSONObject.quote(message) + ");");
    }

    private void clearOwnedClipboard(String expectedToken) {
        if (expectedToken == null || !expectedToken.equals(ownedClipToken)) return;
        try {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            ClipDescription description = clipboard == null ? null : clipboard.getPrimaryClipDescription();
            if (description == null) return; // Background clipboard access may be denied; retry on resume.
            PersistableBundle extras = description.getExtras();
            if (extras != null && expectedToken.equals(extras.getString("com.tong.passwordvault.CLIP_OWNER"))
                    && description.getTimestamp() == ownedClipTimestamp) clipboard.clearPrimaryClip();
            ownedClipToken = null;
        } catch (Exception ignored) { }
    }

    /* ============================================================
       文件选择（导入备份）
       ============================================================ */
    private class VaultChromeClient extends WebChromeClient {
        @Override
        public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback,
                                         FileChooserParams params) {
            if (filePathCallback != null) {
                filePathCallback.onReceiveValue(null);
            }
            filePathCallback = callback;
            Intent intent = params.createIntent();
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            try {
                externalActive = true;
                startActivityForResult(intent, REQ_FILE);
            } catch (Exception e) {
                externalActive = false;
                filePathCallback = null;
                Toast.makeText(MainActivity.this, "打不开文件选择器", Toast.LENGTH_SHORT).show();
                return false;
            }
            return true;
        }

        @Override
        public void onPermissionRequest(android.webkit.PermissionRequest request) {
            // 网页侧不需要任何权限（相机 / 麦克风 / 定位），一律拒绝
            request.deny();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_SAVE) {
            externalActive = false;
            NativeFileRequest request = saveChooserRequest;
            saveChooserRequest = null;
            if (request == null) return;
            Uri destination = data == null ? null : data.getData();
            if (resultCode != Activity.RESULT_OK || destination == null) {
                fileResult(request, "cancel", "已取消保存");
                return;
            }
            if (!"content".equals(destination.getScheme())) {
                fileResult(request, "error", "文件目标无效");
                return;
            }
            request.writing = true;
            fileWorker.execute(() -> {
                try {
                    try (OutputStream output = getContentResolver().openOutputStream(destination, "wt")) {
                        if (output == null || request.bytes == null) throw new IOException();
                        output.write(request.bytes);
                        output.flush();
                    }
                    mainHandler.post(() -> fileResult(request, "success", "文件已保存"));
                } catch (Exception failure) {
                    try { getContentResolver().delete(destination, null, null); } catch (Exception ignored) { }
                    mainHandler.post(() -> fileResult(request, "error", "保存失败，请检查剩余空间和文件位置"));
                } finally {
                    if (request.bytes != null) Arrays.fill(request.bytes, (byte) 0);
                    request.bytes = null;
                    request.writing = false;
                }
            });
            return;
        }
        if (requestCode == REQ_SHARE) {
            externalActive = false;
            NativeFileRequest request = shareChooserRequest;
            shareChooserRequest = null;
            mainHandler.postDelayed(() -> {
                if (request != null && !request.completed) fileResult(request, "cancel", "已取消分享");
            }, 200);
            return;
        }
        if (requestCode == REQ_FILE) {
            externalActive = false;
            if (filePathCallback != null) {
                Uri[] result = null;
                if (resultCode == Activity.RESULT_OK && data != null) {
                    result = WebChromeClient.FileChooserParams.parseResult(resultCode, data);
                }
                filePathCallback.onReceiveValue(result);
                filePathCallback = null;
            }
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    /* ============================================================
       生命周期：退到后台就通知网页，回来时按自动锁定规则判断
       ------------------------------------------------------------
       onUserLeaveHint 只在"用户自己离开"（按 Home、切应用）时触发，
       本应用主动拉起系统文件选择器 / 分享面板时不会触发。
       配合 externalActive 标记，就既能"一离开就锁"，又不会在你
       点「导入文件」的瞬间把自己锁上。
       ============================================================ */
    @Override
    protected void onUserLeaveHint() {
        super.onUserLeaveHint();
        userLeft = true;
    }

    @Override
    protected void onStop() {
        if (Build.VERSION.SDK_INT >= 33 && platformBackCallback != null) {
            Api33Back.unregister(this, platformBackCallback);
            platformBackCallback = null;
        }
        super.onStop();
        boolean suppress = externalActive;
        boolean left = userLeft;
        externalActive = false;
        userLeft = false;
        if (web != null) {
            web.evaluateJavascript("window.__vaultBackground && window.__vaultBackground();", null);
            if (left && !suppress) {
                web.evaluateJavascript("window.__vaultLeave && window.__vaultLeave();", null);
            }
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        // Window dispatchers can discard callbacks when detached. Each active window
        // gets a fresh platform registration, including after a background return.
        if (Build.VERSION.SDK_INT >= 33 && platformBackCallback == null)
            platformBackCallback = Api33Back.register(this);
        if (web != null) {
            web.evaluateJavascript("window.__vaultForeground && window.__vaultForeground();", null);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        // 防截屏标记偶尔会被系统重建窗口时清掉，回来补一次
        applySecureScreen(secureScreenOn);
        if (ownedClipToken != null && SystemClock.elapsedRealtime() >= ownedClipExpires)
            clearOwnedClipboard(ownedClipToken);
        ShareProvider.cleanExpired(this);
    }

    @Override
    protected void onDestroy() {
        if (Build.VERSION.SDK_INT >= 33 && platformBackCallback != null) {
            Api33Back.unregister(this, platformBackCallback);
            platformBackCallback = null;
        }
        cancelBioPrompt();
        if (filePathCallback != null) filePathCallback.onReceiveValue(null);
        filePathCallback = null;
        if (pendingFile != null) fileResult(pendingFile, "cancel", "应用已关闭");
        clearOwnedClipboard(ownedClipToken);
        destroyed = true;
        trustedDocument = false;
        ShareChosenReceiver.detach(this);
        fileWorker.shutdown();
        if (web != null) {
            web.removeJavascriptInterface("AndroidBridge");
            web.destroy();
            web = null;
        }
        super.onDestroy();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (web != null) web.saveState(outState);
    }

    // Older Android and vendor compatibility routes can call this Activity entry
    // directly. Never let a legacy library fallback close the vault implicitly.
    @SuppressWarnings("deprecation")
    @Override
    public void onBackPressed() {
        requestAppBack();
    }

    private void requestAppBack() {
        if (web == null || destroyed || isFinishing()) return;
        final long session = documentSession;
        web.evaluateJavascript(
                "(function(){if(typeof window.__vaultBack!=='function')return 'unavailable';"
                + "return window.__vaultBack()===false?'exit':'handled';})()",
                value -> {
                    if (destroyed || isFinishing() || session != documentSession || !fromVault()) return;
                    // Missing handlers, loading pages and JS failures must never cause an exit.
                    if ("\"exit\"".equals(value)) finish();
                });
    }

    // Isolate newer platform classes so Android 10–12 can keep the legacy dispatcher.
    @android.annotation.TargetApi(33)
    private static final class Api33Back {
        static Object register(MainActivity activity) {
            android.window.OnBackInvokedCallback callback = activity::requestAppBack;
            activity.getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback);
            return callback;
        }
        static void unregister(MainActivity activity, Object callback) {
            activity.getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(
                    (android.window.OnBackInvokedCallback) callback);
        }
    }
}
