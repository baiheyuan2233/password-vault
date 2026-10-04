using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;

namespace PasswordVaultDesktop
{
    internal static class Native
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] internal static extern IntPtr LoadLibrary(string path);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] internal static extern bool SetDllDirectory(string path);
        [DllImport("user32.dll", SetLastError = true)] internal static extern bool SetWindowDisplayAffinity(IntPtr hwnd, uint affinity);
        [DllImport("user32.dll")] internal static extern uint GetClipboardSequenceNumber();
        [DllImport("user32.dll")] internal static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] internal static extern IntPtr GetAncestor(IntPtr window, uint flags);
        [DllImport("user32.dll")] internal static extern IntPtr GetWindow(IntPtr window, uint command);
        [DllImport("user32.dll", SetLastError = true)] internal static extern bool OpenClipboard(IntPtr window);
        [DllImport("user32.dll", SetLastError = true)] internal static extern bool CloseClipboard();
        [DllImport("user32.dll", SetLastError = true)] internal static extern bool EmptyClipboard();
        [DllImport("user32.dll", SetLastError = true)] internal static extern IntPtr GetClipboardData(uint format);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] internal static extern uint RegisterClipboardFormat(string name);
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern IntPtr GlobalLock(IntPtr memory);
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern bool GlobalUnlock(IntPtr memory);
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern UIntPtr GlobalSize(IntPtr memory);
    }

    internal static class Program
    {
        internal static string DataRoot;
        internal static string RuntimeRoot;
        internal static bool Smoke;
        internal static string SmokePath;
        internal static string[] Arguments;
        internal static byte[] Resource(string name) {
            using (Stream input = Assembly.GetExecutingAssembly().GetManifestResourceStream(name)) {
                if (input == null) throw new InvalidDataException("Missing package resource");
                using (MemoryStream output = new MemoryStream()) { input.CopyTo(output); return output.ToArray(); }
            }
        }
        internal static void Log(string eventName) {
            try { File.AppendAllText(Path.Combine(DataRoot, "startup.log"), DateTime.UtcNow.ToString("o") + " " + eventName + Environment.NewLine, Encoding.UTF8); }
            catch { }
        }
        [STAThread] static int Main(string[] args) {
            Arguments = args;
            Smoke = Array.IndexOf(args, "--smoke-test") >= 0;
            string testRoot = null;
            for (int i = 0; i + 1 < args.Length; i++) {
                if (args[i] == "--data-dir") testRoot = Path.GetFullPath(args[i + 1]);
                if (args[i] == "--smoke-output") SmokePath = Path.GetFullPath(args[i + 1]);
            }
            DataRoot = testRoot ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "密码箱-v4");
            try {
                if (Smoke && (testRoot == null || SmokePath == null)) return 2;
                Directory.CreateDirectory(DataRoot);
                using (SHA256 sha = SHA256.Create()) {
                    string hash = BitConverter.ToString(sha.ComputeHash(File.ReadAllBytes(Assembly.GetExecutingAssembly().Location))).Replace("-", "").Substring(0, 24);
                    RuntimeRoot = Path.Combine(DataRoot, "runtime", hash);
                }
                Directory.CreateDirectory(RuntimeRoot);
                foreach (string dll in new [] { "Microsoft.Web.WebView2.Core.dll", "Microsoft.Web.WebView2.WinForms.dll", "WebView2Loader.dll" }) {
                    byte[] payload = Resource("native." + dll);
                    string destination = Path.Combine(RuntimeRoot, dll);
                    if (!File.Exists(destination) || !Equal(File.ReadAllBytes(destination), payload)) {
                        using (FileStream stream = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.Read)) { stream.Write(payload, 0, payload.Length); stream.Flush(true); }
                    }
                }
                AppDomain.CurrentDomain.AssemblyResolve += delegate(object sender, ResolveEventArgs eventArgs) {
                    string name = new AssemblyName(eventArgs.Name).Name;
                    if (name == "Microsoft.Web.WebView2.Core" || name == "Microsoft.Web.WebView2.WinForms") return Assembly.LoadFrom(Path.Combine(RuntimeRoot, name + ".dll"));
                    return null;
                };
                Native.SetDllDirectory(RuntimeRoot);
                if (Native.LoadLibrary(Path.Combine(RuntimeRoot, "WebView2Loader.dll")) == IntPtr.Zero) throw new DllNotFoundException();
                Log("bootstrap-ready");
                return RunApplication();
            } catch (Exception exception) {
                Log("startup-error " + exception.GetType().Name + " " + exception.HResult);
                if (Smoke && SmokePath != null) File.WriteAllText(SmokePath, "{\"success\":false,\"stage\":\"bootstrap\"}", Encoding.UTF8);
                if (!Smoke) MessageBox.Show("密码箱未能启动。请确认系统已安装 Microsoft Edge WebView2 运行时和 .NET Framework 4.8。启动记录保存在本机应用数据目录。", "密码箱", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }
        internal static bool Equal(byte[] first, byte[] second) {
            if (first.Length != second.Length) return false;
            int difference = 0;
            for (int i = 0; i < first.Length; i++) difference |= first[i] ^ second[i];
            return difference == 0;
        }
        [MethodImpl(MethodImplOptions.NoInlining)] static int RunApplication() {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            using (Mutex single = new Mutex(false, "Local\\PasswordVault-Desktop-v4-" + (Smoke ? "smoke" : "stable"))) {
                if (!single.WaitOne(0)) { if (!Smoke) MessageBox.Show("密码箱已在运行，请切换到已打开的窗口。", "密码箱"); return 0; }
                try { using (VaultWindow window = new VaultWindow()) Application.Run(window); }
                finally { single.ReleaseMutex(); }
            }
            return 0;
        }
    }

    internal sealed class VaultWindow : Form
    {
        const string Origin = "https://vault.local";
        const string ClipboardOwnerFormat = "PasswordVaultClipboardOwner-v4";
        const string Csp = "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; worker-src 'none'; connect-src 'none'; media-src 'none'";
        readonly WebView2 browser = new WebView2();
        readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = 24 * 1024 * 1024 };
        readonly Dictionary<string, byte[]> assets = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        readonly System.Windows.Forms.Timer clipboardTimer = new System.Windows.Forms.Timer();
        readonly System.Windows.Forms.Timer smokeTimeout = new System.Windows.Forms.Timer();
        CoreWebView2Environment environment;
        uint clipboardSequence;
        byte[] clipboardToken;
        bool captureProtected;
        bool disposing;
        int served;
        int denied;
        bool smokeRunning;
        bool fileDialogOpen;
        protected override bool ShowWithoutActivation { get { return Program.Smoke; } }

        internal VaultWindow() {
            Text = "密码箱 · 4.3.3";
            ClientSize = new System.Drawing.Size(450, 820);
            MinimumSize = new System.Drawing.Size(380, 590);
            StartPosition = FormStartPosition.CenterScreen;
            if (Program.Smoke) { ShowInTaskbar = false; Opacity = 0; }
            using (MemoryStream iconStream = new MemoryStream(Program.Resource("native.app.ico"))) Icon = new System.Drawing.Icon(iconStream);
            browser.Dock = DockStyle.Fill;
            Controls.Add(browser);
            using (MemoryStream stream = new MemoryStream(Program.Resource("web.zip")))
            using (ZipArchive archive = new ZipArchive(stream, ZipArchiveMode.Read)) {
                foreach (ZipArchiveEntry entry in archive.Entries) {
                    if (entry.Name.Length == 0) continue;
                    using (Stream input = entry.Open()) using (MemoryStream output = new MemoryStream()) { input.CopyTo(output); assets["/" + entry.FullName] = output.ToArray(); }
                }
            }
            clipboardTimer.Tick += delegate { ClearSensitiveClipboard(); };
            smokeTimeout.Interval = 45000;
            smokeTimeout.Tick += delegate { FinishSmoke(new Dictionary<string, object> { { "success", false }, { "stage", "webview-timeout" } }); };
            Shown += async delegate { await InitializeBrowser(); };
            Deactivate += delegate {
                if (Program.Smoke || disposing || !IsHandleCreated) return;
                // Let the next native window become foreground before checking
                // its owner chain: the WebView file picker belongs to this form.
                BeginInvoke(new Action(delegate {
                    if (disposing || fileDialogOpen || !IsHandleCreated) return;
                    IntPtr foreground = Native.GetForegroundWindow();
                    bool owned = SecurityPolicy.IsOwnedWindowForeground(Handle, foreground, window => Native.GetAncestor(window,3), window => Native.GetWindow(window,4));
                    if (!owned) Post(new Dictionary<string, object> { { "kind", "leave" } });
                }));
            };
            Resize += delegate { if (WindowState == FormWindowState.Minimized && !fileDialogOpen) Post(new Dictionary<string, object> { { "kind", "leave" } }); };
            Activated += delegate { if (!Program.Smoke && !fileDialogOpen) Post(new Dictionary<string, object> { { "kind", "foreground" } }); };
            FormClosing += delegate { disposing = true; clipboardTimer.Stop(); ClearSensitiveClipboard(); SystemEvents.SessionSwitch -= SessionChanged; };
            SystemEvents.SessionSwitch += SessionChanged;
        }

        async System.Threading.Tasks.Task InitializeBrowser() {
            try {
                if (Program.Smoke) smokeTimeout.Start();
                captureProtected = Native.SetWindowDisplayAffinity(Handle, 0x11);
                CoreWebView2EnvironmentOptions options = new CoreWebView2EnvironmentOptions("--disable-gpu --disable-background-networking --disable-component-update --disable-domain-reliability --disable-sync --no-pings --disable-features=AutofillServerCommunication,CertificateTransparencyComponentUpdater,MediaRouter,OptimizationHints,msEdgeShoppingAssistant,msSmartScreenProtection --proxy-server=127.0.0.1:9");
                environment = await CoreWebView2Environment.CreateAsync(null, Path.Combine(Program.DataRoot, "profile"), options);
                await browser.EnsureCoreWebView2Async(environment);
                CoreWebView2 core = browser.CoreWebView2;
                core.Settings.AreDevToolsEnabled = false;
                core.Settings.AreDefaultContextMenusEnabled = false;
                core.Settings.AreBrowserAcceleratorKeysEnabled = false;
                core.Settings.IsStatusBarEnabled = false;
                core.Settings.IsBuiltInErrorPageEnabled = false;
                core.Settings.IsPasswordAutosaveEnabled = false;
                core.Settings.IsGeneralAutofillEnabled = false;
                core.Settings.IsZoomControlEnabled = true;
                core.Settings.AreHostObjectsAllowed = false;
                core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All, CoreWebView2WebResourceRequestSourceKinds.All);
                core.WebResourceRequested += ResourceRequested;
                core.NavigationStarting += delegate(object sender, CoreWebView2NavigationStartingEventArgs args) {
                    if (!IsMainPage(args.Uri)) { args.Cancel = true; denied++; }
                };
                core.FrameNavigationStarting += delegate(object sender, CoreWebView2NavigationStartingEventArgs args) { args.Cancel = true; denied++; };
                core.NewWindowRequested += delegate(object sender, CoreWebView2NewWindowRequestedEventArgs args) { args.Handled = true; denied++; };
                core.PermissionRequested += delegate(object sender, CoreWebView2PermissionRequestedEventArgs args) { args.State = CoreWebView2PermissionState.Deny; args.Handled = true; };
                core.DownloadStarting += delegate(object sender, CoreWebView2DownloadStartingEventArgs args) { args.Cancel = true; };
                core.WebMessageReceived += MessageReceived;
                core.ProcessFailed += delegate(object sender, CoreWebView2ProcessFailedEventArgs args) { Program.Log("webview-process-failed " + args.ProcessFailedKind + " " + args.Reason + " " + args.ExitCode); NativeLock(); };
                string stub = Encoding.UTF8.GetString(Program.Resource("desktop-bridge.js")).Replace("__NATIVE_INFO__", json.Serialize(SecurityInfo()));
                await core.AddScriptToExecuteOnDocumentCreatedAsync(stub);
                core.NavigationCompleted += async delegate(object sender, CoreWebView2NavigationCompletedEventArgs args) {
                    if (!args.IsSuccess) { Program.Log("navigation-failed " + args.WebErrorStatus); return; }
                    Program.Log("local-ui-ready");
                    if (Program.Smoke && !smokeRunning) { smokeRunning = true; await RunSmoke(); }
                };
                if (Program.Smoke) smokeTimeout.Start();
                core.Navigate(Origin + "/index.html");
                Program.Log("webview-created");
            } catch (Exception exception) {
                Program.Log("webview-init-error " + exception.GetType().Name + " " + exception.HResult);
                if (Program.Smoke) FinishSmoke(new Dictionary<string, object> { { "success", false }, { "stage", "webview-init" }, { "errorType", exception.GetType().Name }, { "errorCode", exception.HResult } });
                else MessageBox.Show(this, "无法打开本地界面。请更新 Microsoft Edge WebView2 运行时。", "密码箱", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        static bool IsMainPage(string url) {
            if (!SecurityPolicy.IsVaultUrl(url)) return false;
            string path = new Uri(url).AbsolutePath;
            return path == "/" || path == "/index.html";
        }
        Dictionary<string, object> SecurityInfo() {
            return new Dictionary<string, object> {
                { "platform", "windows" }, { "version", "4.3.3" }, { "engine", "WebView2" }, { "captureProtected", captureProtected },
                { "screenshotBlocked", captureProtected }, { "osNetworkBlocked", false },
                { "networkBlocked", "application" }, { "cspEnforced", true }, { "externalRequestsBlocked", true },
                { "stableOrigin", true }, { "localServer", false }, { "biometric", "none" }, { "biometricBound", false },
                { "clipboardNative", true }, { "storage", "local-encrypted" }, { "debugger", Debugger.IsAttached }
            };
        }
        void ResourceRequested(object sender, CoreWebView2WebResourceRequestedEventArgs args) {
            string url = args.Request.Uri;
            byte[] bytes;
            string path = SecurityPolicy.IsVaultUrl(url) ? new Uri(url).AbsolutePath : "";
            if (path == "/") path = "/index.html";
            if (args.Request.Method != "GET" || !assets.TryGetValue(path, out bytes)) {
                denied++;
                args.Response = environment.CreateWebResourceResponse(new MemoryStream(new byte[0]), 403, "Blocked", "Content-Type: text/plain\r\nCache-Control: no-store\r\n");
                return;
            }
            if (Program.Smoke && path == "/index.html") {
                // A parsed CSP meta remains active after DOM removal. Remove it
                // before parsing so smoke proves the native response header.
                string testHtml = System.Text.RegularExpressions.Regex.Replace(Encoding.UTF8.GetString(bytes), @"<meta\b[^>]*http-equiv\s*=\s*[""']Content-Security-Policy[""'][^>]*>", "", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                bytes = Encoding.UTF8.GetBytes(testHtml);
            }
            string mime = path.EndsWith(".html") ? "text/html; charset=utf-8" : path.EndsWith(".js") ? "application/javascript; charset=utf-8" :
                path.EndsWith(".css") ? "text/css; charset=utf-8" : path.EndsWith(".svg") ? "image/svg+xml" : path.EndsWith(".png") ? "image/png" : "application/json; charset=utf-8";
            string headers = "Content-Type: " + mime + "\r\nContent-Security-Policy: " + Csp + "\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nPermissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=()\r\n";
            args.Response = environment.CreateWebResourceResponse(new MemoryStream(bytes, false), 200, "OK", headers);
            served++;
        }
        async void MessageReceived(object sender, CoreWebView2WebMessageReceivedEventArgs args) {
            if (disposing || !IsMainPage(args.Source) || !IsMainPage(browser.CoreWebView2.Source)) return;
            string id = "";
            string method = "";
            try {
                if (args.WebMessageAsJson.Length > 24 * 1024 * 1024) return;
                Dictionary<string, object> message = json.Deserialize<Dictionary<string, object>>(args.WebMessageAsJson);
                method = Convert.ToString(message["method"]);
                if (method != "saveFile" && method != "copySensitive" && method != "clearSensitiveClipboard" && method != "secureScreen" && method != "openUrl") return;
                id = Convert.ToString(message["requestId"]);
                if (id.Length > 128) return;
                object[] values = message["args"] as object[];
                if (values == null) { System.Collections.ArrayList list = message["args"] as System.Collections.ArrayList; values = list == null ? new object[0] : list.ToArray(); }
                if (method == "saveFile" && values.Length == 3) await SaveFileAsync(id, Convert.ToString(values[0]), Convert.ToString(values[1]), Convert.ToString(values[2]));
                else if (method == "copySensitive" && values.Length == 2) CopySensitive(id, Convert.ToString(values[0]), Convert.ToInt32(values[1]));
                else if (method == "clearSensitiveClipboard") ClearSensitiveClipboard();
                else if (method == "secureScreen" && values.Length == 1) { captureProtected = Native.SetWindowDisplayAffinity(Handle, Convert.ToBoolean(values[0]) ? 0x11u : 0u) && Convert.ToBoolean(values[0]); Post(new Dictionary<string, object> { { "kind", "security" }, { "info", SecurityInfo() } }); }
                else if (method == "openUrl" && values.Length == 1) {
                    string url = Convert.ToString(values[0]);
                    if (SecurityPolicy.IsExternalUrl(url)) Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
                }
            } catch (Exception exception) {
                Program.Log("bridge-error " + method + " " + exception.GetType().Name);
                if (method == "saveFile") FileResult(id, "error", "文件操作失败，请检查保存位置和磁盘空间。");
                if (method == "copySensitive") ClipboardResult(id, false, "系统剪贴板暂时不可用，请重试。");
            }
        }
        async System.Threading.Tasks.Task SaveFileAsync(string id, string name, string encoded, string mime) {
            if (fileDialogOpen) { FileResult(id, "error", "另一个保存窗口尚未关闭，请完成后重试。"); return; }
            if (!SecurityPolicy.IsValidFilename(name) || encoded.Length > 16 * 1024 * 1024 || (mime != "application/json" && !mime.StartsWith("text/csv", StringComparison.Ordinal))) { FileResult(id, "error", "不支持的文件名、文件类型或文件过大。"); return; }
            byte[] bytes = Convert.FromBase64String(encoded);
            fileDialogOpen = true;
            try {
                // Export bytes are captured already. Wait for the trusted page's
                // synchronous sensitive-DOM clearing before showing an OS dialog.
                await browser.CoreWebView2.ExecuteScriptAsync("(function(){if(typeof window.__vaultNativeLock==='function')window.__vaultNativeLock();else window.dispatchEvent(new Event('vault-native-lock'));return true;})()");
                if (disposing || !IsMainPage(browser.CoreWebView2.Source)) { FileResult(id, "error", "页面已关闭，本次保存取消。"); return; }
                using (SaveFileDialog dialog = new SaveFileDialog()) {
                    dialog.Title = "保存密码箱导出文件";
                    dialog.FileName = name;
                    dialog.DefaultExt = Path.GetExtension(name).TrimStart('.');
                    dialog.Filter = name.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) ? "CSV 文件 (*.csv)|*.csv" : "JSON 文件 (*.json)|*.json";
                    dialog.AddExtension = true;
                    dialog.OverwritePrompt = true;
                    dialog.RestoreDirectory = true;
                    dialog.CheckPathExists = true;
                    dialog.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                    if (dialog.ShowDialog(this) != DialogResult.OK) { FileResult(id, "cancel", "已取消保存。"); return; }
                    ExportWriter.Save(dialog.FileName, bytes);
                    FileResult(id, "success", "文件已保存到你选择的位置。");
                }
            } finally { fileDialogOpen = false; Array.Clear(bytes, 0, bytes.Length); }
        }
        void CopySensitive(string id, string text, int seconds) {
            if (text.Length == 0 || text.Length > 1024 * 1024 || seconds < 0 || seconds > 3600) { ClipboardResult(id, false, "复制内容或清除时间无效。"); return; }
            byte[] token = Guid.NewGuid().ToByteArray();
            DataObject data = new DataObject();
            data.SetData(DataFormats.UnicodeText, true, text);
            data.SetData(ClipboardOwnerFormat, false, new MemoryStream(token, false));
            data.SetData("ExcludeClipboardContentFromMonitorProcessing", false, new MemoryStream(new byte[] { 1, 0, 0, 0 }));
            data.SetData("CanIncludeInClipboardHistory", false, new MemoryStream(new byte[4]));
            data.SetData("CanUploadToCloudClipboard", false, new MemoryStream(new byte[4]));
            Clipboard.SetDataObject(data, true, 5, 80);
            clipboardTimer.Stop();
            clipboardToken = token;
            clipboardSequence = Native.GetClipboardSequenceNumber();
            if (seconds > 0) { clipboardTimer.Interval = seconds * 1000; clipboardTimer.Start(); }
            ClipboardResult(id, true, "已复制。");
        }
        void ClearSensitiveClipboard() {
            clipboardTimer.Stop();
            if (clipboardToken == null) return;
            bool retry = false;
            if (!Native.OpenClipboard(Handle)) retry = true;
            else {
                try {
                    if (Native.GetClipboardSequenceNumber() == clipboardSequence) {
                        IntPtr memory = Native.GetClipboardData(Native.RegisterClipboardFormat(ClipboardOwnerFormat));
                        if (memory != IntPtr.Zero && Native.GlobalSize(memory).ToUInt64() == (ulong)clipboardToken.Length) {
                            IntPtr pointer = Native.GlobalLock(memory);
                            if (pointer == IntPtr.Zero) retry = true;
                            else {
                                bool ownsData = false;
                                try {
                                    byte[] actual = new byte[clipboardToken.Length];
                                    Marshal.Copy(pointer, actual, 0, actual.Length);
                                    ownsData = Program.Equal(actual, clipboardToken);
                                } finally { Native.GlobalUnlock(memory); }
                                if (ownsData && !Native.EmptyClipboard()) retry = true;
                            }
                        }
                    }
                } finally { Native.CloseClipboard(); }
            }
            if (retry && !disposing) { clipboardTimer.Interval = 250; clipboardTimer.Start(); return; }
            Array.Clear(clipboardToken, 0, clipboardToken.Length);
            clipboardToken = null;
            clipboardSequence = 0;
        }
        void Post(Dictionary<string, object> message) {
            if (!disposing && browser.CoreWebView2 != null && IsMainPage(browser.CoreWebView2.Source)) browser.CoreWebView2.PostWebMessageAsJson(json.Serialize(message));
        }
        void FileResult(string id, string status, string message) { Post(new Dictionary<string, object> { { "kind", "file" }, { "id", id }, { "status", status }, { "message", message } }); }
        void ClipboardResult(string id, bool success, string message) { Post(new Dictionary<string, object> { { "kind", "clipboard" }, { "id", id }, { "success", success }, { "message", message } }); }
        void NativeLock() { if (disposing) return; ClearSensitiveClipboard(); Post(new Dictionary<string, object> { { "kind", "lock" } }); }
        void SessionChanged(object sender, SessionSwitchEventArgs args) { if (args.Reason == SessionSwitchReason.SessionLock && !disposing && IsHandleCreated) BeginInvoke(new Action(NativeLock)); }

        async System.Threading.Tasks.Task RunSmoke() {
            try {
                await browser.CoreWebView2.ExecuteScriptAsync(@"(function(){window.__vaultSmoke={};const state=window.__vaultSmoke;const meta=document.querySelector('meta[http-equiv=""Content-Security-Policy""]');state.originalCsp=meta?meta.content:'';state.metaCspAbsentOnLoad=!meta;state.cspFetchViolation=false;state.cspImageViolation=false;window.addEventListener('securitypolicyviolation',function(event){if(String(event.blockedURI).indexOf('https://example.invalid')!==0)return;if(event.effectiveDirective==='connect-src')state.cspFetchViolation=true;if(event.effectiveDirective==='img-src')state.cspImageViolation=true;});const originalFile=window.__vaultFileResult;window.__vaultFileResult=function(id,status,message){if(id==='smoke-invalid-file')state.fileError=status;else if(originalFile)originalFile(id,status,message);};const originalClipboard=window.__vaultClipboardResult;window.__vaultClipboardResult=function(id,ok,message){if(id==='smoke-invalid-copy')state.clipboardError=!ok;else if(originalClipboard)originalClipboard(id,ok,message);};const image=new Image();image.onload=function(){state.externalImageBlocked=false;};image.onerror=function(){state.externalImageBlocked=true;};image.src='https://example.invalid/vault-synthetic-probe';const missing=new Image();missing.onerror=function(){state.unlistedAssetBlocked=true;};missing.src='/unlisted-synthetic-resource.png';fetch('https://example.invalid/vault-synthetic-probe').then(function(){state.externalFetchBlocked=false;},function(){state.externalFetchBlocked=true;});DesktopBridge.saveFile('../blocked.json','e30=','application/json','smoke-invalid-file');DesktopBridge.copySensitive('synthetic',-1,'smoke-invalid-copy');DesktopBridge.openUrl('javascript:alert(1)');})()");
                await System.Threading.Tasks.Task.Delay(400);
                string raw = await browser.CoreWebView2.ExecuteScriptAsync(@"(function(){const key='__vault_smoke_roundtrip';const persisted=localStorage.getItem(key)==='synthetic';localStorage.setItem(key,'synthetic');const meta=document.querySelector('meta[http-equiv=""Content-Security-Policy""]');return {ready:!!document.getElementById('screen-main'),scripts:!!window.DesktopBridge,crypto:!!crypto.subtle,origin:location.origin,persisted:persisted,csp:meta?meta.content:'',nativeClipboard:typeof DesktopBridge.copySensitive==='function',nativeFile:typeof DesktopBridge.saveFile==='function',fileCallback:typeof window.__vaultFileResult==='function',clipboardCallback:typeof window.__vaultClipboardResult==='function',title:document.title};})()");
                Dictionary<string, object> result = json.Deserialize<Dictionary<string, object>>(raw);
                string boundaryRaw = await browser.CoreWebView2.ExecuteScriptAsync("window.__vaultSmoke");
                Dictionary<string, object> boundaries = json.Deserialize<Dictionary<string, object>>(boundaryRaw);
                bool requirePersisted = Array.IndexOf(Program.Arguments, "--require-persisted") >= 0;
                bool boundaryPass = boundaries.ContainsKey("externalImageBlocked") && Convert.ToBoolean(boundaries["externalImageBlocked"]) &&
                    boundaries.ContainsKey("externalFetchBlocked") && Convert.ToBoolean(boundaries["externalFetchBlocked"]) &&
                    boundaries.ContainsKey("metaCspAbsentOnLoad") && Convert.ToBoolean(boundaries["metaCspAbsentOnLoad"]) &&
                    boundaries.ContainsKey("cspFetchViolation") && Convert.ToBoolean(boundaries["cspFetchViolation"]) &&
                    boundaries.ContainsKey("cspImageViolation") && Convert.ToBoolean(boundaries["cspImageViolation"]) &&
                    boundaries.ContainsKey("unlistedAssetBlocked") && Convert.ToBoolean(boundaries["unlistedAssetBlocked"]) &&
                    boundaries.ContainsKey("fileError") && Convert.ToString(boundaries["fileError"]) == "error" &&
                    boundaries.ContainsKey("clipboardError") && Convert.ToBoolean(boundaries["clipboardError"]);
                result["success"] = Convert.ToBoolean(result["ready"]) && Convert.ToBoolean(result["scripts"]) && Convert.ToBoolean(result["crypto"]) && boundaryPass && (!requirePersisted || Convert.ToBoolean(result["persisted"]));
                result["boundaryChecks"] = boundaries;
                result["csp"] = Csp;
                result["rendererSandboxDiagnosticOverride"] = !String.IsNullOrEmpty(Environment.GetEnvironmentVariable("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"));
                result["servedResources"] = served;
                result["deniedRequests"] = denied;
                result["runtime"] = environment.BrowserVersionString;
                result["screenProtection"] = captureProtected;
                result["profileIsolated"] = true;
                FinishSmoke(result);
            } catch (Exception exception) { FinishSmoke(new Dictionary<string, object> { { "success", false }, { "stage", "smoke-script" }, { "errorType", exception.GetType().Name } }); }
        }
        void FinishSmoke(Dictionary<string, object> result) {
            smokeTimeout.Stop();
            File.WriteAllText(Program.SmokePath, json.Serialize(result), new UTF8Encoding(false));
            Program.Log("smoke-finished");
            Close();
        }
        protected override void Dispose(bool disposingManaged) {
            if (disposingManaged) { disposing = true; clipboardTimer.Dispose(); smokeTimeout.Dispose(); SystemEvents.SessionSwitch -= SessionChanged; browser.Dispose(); }
            base.Dispose(disposingManaged);
        }
    }
}
