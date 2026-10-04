using System;
using PasswordVaultDesktop;
internal static class PolicyTests
{
    static int failures;
    static int checkedCases;
    static void Check(bool actual, bool expected, string name) {
        checkedCases++;
        if (actual != expected) { Console.WriteLine("FAIL: " + name); failures++; }
    }
    static int Main() {
        try { return Run(); }
        catch (Exception e) { Console.WriteLine("ERROR: " + e.GetType().FullName + " HResult=" + e.HResult); return 2; }
    }
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    static int Run() {
        System.Reflection.MethodInfo focusPolicy = typeof(SecurityPolicy).GetMethod("IsOwnedForeground", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
        Func<int,int,int,bool> owned = (application, foreground, rootOwner) => focusPolicy != null && (bool)focusPolicy.Invoke(null, new object[] { new IntPtr(application), new IntPtr(foreground), new IntPtr(rootOwner) });
        Check(owned(10,10,10), true, "keep the main application window active");
        Check(owned(10,11,10), true, "keep an application-owned file picker active");
        Check(owned(10,12,10), true, "keep a nested owned dialog active");
        Check(owned(10,20,20), false, "leaving for an unrelated application still locks according to settings");
        Check(owned(10,0,10), false, "an unknown foreground window cannot suppress locking");
        Check(owned(0,0,0), false, "missing application handle cannot suppress locking");
        Check(owned(10,20,0), false, "an unknown owner cannot suppress locking");
        Func<IntPtr,IntPtr> sameRoot = window => window;
        Check(SecurityPolicy.IsOwnedWindowForeground(new IntPtr(10),new IntPtr(11),sameRoot,window => window == new IntPtr(11) ? new IntPtr(10) : IntPtr.Zero), true, "follow an owned non-popup window");
        Check(SecurityPolicy.IsOwnedWindowForeground(new IntPtr(10),new IntPtr(12),window => window == new IntPtr(12) ? new IntPtr(11) : window,window => window == new IntPtr(11) ? new IntPtr(10) : IntPtr.Zero), true, "follow a child control through its owned root");
        Check(SecurityPolicy.IsOwnedWindowForeground(new IntPtr(10),new IntPtr(20),sameRoot,window => window == new IntPtr(20) ? new IntPtr(21) : new IntPtr(20)), false, "owner cycle cannot suppress locking indefinitely");
        Check(SecurityPolicy.IsOwnedWindowForeground(new IntPtr(50),new IntPtr(20),sameRoot,window => new IntPtr(window.ToInt64()+1)), true, "bounded owner chain reaches the application");
        Check(SecurityPolicy.IsOwnedWindowForeground(new IntPtr(52),new IntPtr(20),sameRoot,window => new IntPtr(window.ToInt64()+1)), false, "overlong owner chain does not bypass locking");
        Check(SecurityPolicy.IsVaultUrl("https://vault.local/index.html"), true, "accept packaged vault page");
        Check(SecurityPolicy.IsVaultUrl("https://vault.local/icons/icon-192.png"), true, "accept packaged icon");
        Check(SecurityPolicy.IsVaultUrl("https://vault.local/ui.js"), true, "accept packaged UI script");
        foreach (string uri in new [] { "http://vault.local/index.html", "https://vault.local.evil.test/index.html", "https://vault.local:444/index.html", "https://evil@vault.local/index.html", "file:///C:/private", "javascript:alert(1)", "https://vault.local/%2e%2e/outside", "https://vault.local/sub/index.html", "https://vault.local/app.js?secret=test" })
            Check(SecurityPolicy.IsVaultUrl(uri), false, "deny untrusted resource: " + uri);
        Check(SecurityPolicy.IsExternalUrl("https://example.com/login"), true, "allow explicit HTTPS browser link");
        Check(SecurityPolicy.IsExternalUrl("http://example.com/"), true, "allow explicit HTTP browser link");
        foreach (string uri in new [] { "javascript:alert(1)", "file:///C:/Windows/notepad.exe", "data:text/html,hello", "https://example.com/\r\nsecret", "https://user:pass@example.com/", "ftp://example.com/", "example.com", "https://" })
            Check(SecurityPolicy.IsExternalUrl(uri), false, "deny unsafe browser link: " + uri);
        foreach (string name in new [] { "backup.json", "密码箱明文导出-20261003.csv", "snapshot.json" })
            Check(SecurityPolicy.IsValidFilename(name), true, "accept data filename: " + name);
        foreach (string name in new [] { "../secret.json", "..\\secret.json", "C:\\private.json", "test.json:stream", "CON.json", "NUL.csv", "LPT1.json", "backup.exe", "backup.json.", "backup.json ", "", "a\n.json" })
            Check(SecurityPolicy.IsValidFilename(name), false, "deny unsafe data filename: " + name);
        Console.WriteLine(failures == 0 ? "PASS: " + checkedCases + " security boundary cases" : "FAILED: " + failures);
        return failures == 0 ? 0 : 1;
    }
}
