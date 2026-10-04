# ============================================================
# 密码箱 · R8 / ProGuard 规则
# ------------------------------------------------------------
# 开启混淆后唯一要小心的是「JavaScript 桥」：
# 网页是通过 window.AndroidBridge.bioUnlock() 这种名字调用原生的，
# 方法名一旦被重命名，网页就找不到它了。
# 所以这里把带 @JavascriptInterface 注解的方法全部保留原名。
#
# 其余类和方法随便改名 —— 安全靠的是 AES-256 和 Keystore，
# 不是把代码藏起来（Kerckhoffs 原则），混淆只是抬高逆向门槛。
# ============================================================

# 保住 JavaScript 桥：带注解的方法名、参数签名都不能动
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}

# 桥对象本身也保住（虽然它有直接引用，这里多写一层保险）
-keep class com.tong.passwordvault.MainActivity$Bridge { *; }

# 对外/被系统反射调用的组件
-keep class com.tong.passwordvault.MainActivity { *; }
-keep class com.tong.passwordvault.ShareProvider { *; }

# 清单里声明的组件（ContentProvider / Activity）不要被裁掉
-keep public class * extends android.content.ContentProvider
-keep public class * extends android.app.Activity

# 不打印任何可能含敏感信息的调试输出
-assumenosideeffects class android.util.Log {
    public static *** v(...);
    public static *** d(...);
    public static *** i(...);
    public static *** w(...);
    public static *** e(...);
}

# 保留必要的注解与泛型签名信息
-keepattributes *Annotation*
-keepattributes Signature

# 关闭一堆噪音警告
-dontwarn org.jetbrains.annotations.**
-dontnote **
