using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
internal static class ClipboardTests {
    [DllImport("user32.dll")] static extern int CountClipboardFormats();
    [DllImport("user32.dll")] static extern uint GetClipboardSequenceNumber();
    static uint lastOwnedSequence;
    static void Pump(int milliseconds) {
        DateTime until = DateTime.UtcNow.AddMilliseconds(milliseconds);
        while (DateTime.UtcNow < until) { Application.DoEvents(); Thread.Sleep(15); }
    }
    [STAThread] static int Main(string[] args) {
        if (args.Length != 2) return 2;
        if (CountClipboardFormats() != 0) { Console.WriteLine("SKIP: clipboard contains existing user content; no content read or changed"); return 0; }
        string libraryRoot = Path.GetFullPath(args[1]);
        AppDomain.CurrentDomain.AssemblyResolve += delegate(object sender, ResolveEventArgs e) {
            string name = new AssemblyName(e.Name).Name;
            if (name == "Microsoft.Web.WebView2.Core" || name == "Microsoft.Web.WebView2.WinForms") return Assembly.LoadFrom(Path.Combine(libraryRoot, name + ".dll"));
            return null;
        };
        Form form = null;
        try {
            Assembly application = Assembly.LoadFrom(Path.GetFullPath(args[0]));
            Type window = application.GetType("PasswordVaultDesktop.VaultWindow", true);
            form = (Form)Activator.CreateInstance(window, BindingFlags.Instance | BindingFlags.NonPublic, null, new object[0], null);
            MethodInfo copy = window.GetMethod("CopySensitive", BindingFlags.Instance | BindingFlags.NonPublic);
            MethodInfo clear = window.GetMethod("ClearSensitiveClipboard", BindingFlags.Instance | BindingFlags.NonPublic);
            copy.Invoke(form, new object[] { "fixture-copy", "synthetic-clipboard-a", 1 });
            lastOwnedSequence = GetClipboardSequenceNumber();
            if (Clipboard.GetText() != "synthetic-clipboard-a") throw new Exception("Native copy did not write synthetic text");
            if (!Clipboard.ContainsData("ExcludeClipboardContentFromMonitorProcessing") || !Clipboard.ContainsData("CanIncludeInClipboardHistory") || !Clipboard.ContainsData("CanUploadToCloudClipboard")) throw new Exception("Sensitive clipboard exclusion formats missing");
            Pump(1500);
            if (GetClipboardSequenceNumber() == lastOwnedSequence || CountClipboardFormats() != 0) throw new Exception("Native timer did not clear its owned clipboard");
            copy.Invoke(form, new object[] { "fixture-copy-two", "synthetic-clipboard-a", 60 });
            Clipboard.SetText("synthetic-clipboard-b");
            lastOwnedSequence = GetClipboardSequenceNumber();
            clear.Invoke(form, new object[0]);
            if (Clipboard.GetText() != "synthetic-clipboard-b") throw new Exception("Native clear erased a subsequent copy");
            Clipboard.Clear();
            lastOwnedSequence = 0;
            Console.WriteLine("PASS: native copy, timer expiry, history/cloud exclusions and replacement preservation");
            return 0;
        } catch (Exception e) {
            Console.WriteLine("FAIL: " + (e is TargetInvocationException && e.InnerException != null ? e.InnerException.GetType().Name : e.GetType().Name));
            return 1;
        } finally {
            if (lastOwnedSequence != 0 && GetClipboardSequenceNumber() == lastOwnedSequence) Clipboard.Clear();
            if (form != null) form.Dispose();
        }
    }
}
