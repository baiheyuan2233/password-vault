using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using PasswordVaultDesktop;

// This test compiles the production window with only the external clipboard
// write replaced. It never reads or modifies the user's clipboard contents.
namespace PasswordVaultDesktop {
    internal static class Clipboard {
        internal static bool RejectWrite;
        internal static void SetDataObject(object data, bool copy, int retries, int delay) {
            if (RejectWrite) throw new ExternalException("Synthetic clipboard contention");
        }
    }
}

internal static class ClipboardFailureTests {
    [STAThread] static int Main(string[] args) {
        if (args.Length != 1) return 2;
        string libraryRoot = Path.GetFullPath(args[0]);
        AppDomain.CurrentDomain.AssemblyResolve += delegate(object sender, ResolveEventArgs e) {
            string name = new AssemblyName(e.Name).Name;
            if (name == "Microsoft.Web.WebView2.Core" || name == "Microsoft.Web.WebView2.WinForms") return Assembly.LoadFrom(Path.Combine(libraryRoot, name + ".dll"));
            return null;
        };
        return Run();
    }
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    static int Run() {
        using (VaultWindow window = new VaultWindow()) {
            MethodInfo copy = typeof(VaultWindow).GetMethod("CopySensitive", BindingFlags.Instance | BindingFlags.NonPublic);
            Timer timer = (Timer)typeof(VaultWindow).GetField("clipboardTimer", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(window);
            copy.Invoke(window, new object[] { "fixture-first", "synthetic-copy", 60 });
            if (!timer.Enabled) { Console.WriteLine("FAIL: initial successful copy did not schedule clearing"); return 1; }
            PasswordVaultDesktop.Clipboard.RejectWrite = true;
            bool refused = false;
            try { copy.Invoke(window, new object[] { "fixture-second", "synthetic-new-copy", 30 }); }
            catch (TargetInvocationException e) { refused = e.InnerException is ExternalException; }
            if (!refused) { Console.WriteLine("FAIL: synthetic clipboard contention was not propagated"); return 1; }
            if (!timer.Enabled || timer.Interval != 60000) { Console.WriteLine("FAIL: failed replacement disabled the previous clipboard clear schedule"); return 1; }
            Console.WriteLine("PASS: failed clipboard replacement preserves the prior clear schedule; no user clipboard contents accessed");
            return 0;
        }
    }
}
