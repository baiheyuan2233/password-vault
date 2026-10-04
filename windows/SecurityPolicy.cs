using System;
using System.IO;
using System.Text.RegularExpressions;
namespace PasswordVaultDesktop
{
    internal static class SecurityPolicy
    {
        internal static bool IsOwnedForeground(IntPtr application, IntPtr foreground, IntPtr rootOwner) {
            return application != IntPtr.Zero && foreground != IntPtr.Zero && (foreground == application || rootOwner == application);
        }
        internal static bool IsOwnedWindowForeground(IntPtr application, IntPtr foreground, Func<IntPtr,IntPtr> rootOwnerOf, Func<IntPtr,IntPtr> ownerOf) {
            if (application == IntPtr.Zero || foreground == IntPtr.Zero) return false;
            IntPtr current = foreground;
            for (int depth = 0; depth < 32 && current != IntPtr.Zero; depth++) {
                IntPtr rootOwner = rootOwnerOf(current);
                if (IsOwnedForeground(application,current,rootOwner)) return true;
                // GA_ROOTOWNER follows GetParent's popup-owner rules. Continue
                // with GW_OWNER for owned non-popup windows and WebView proxies.
                current = ownerOf(rootOwner == IntPtr.Zero ? current : rootOwner);
            }
            return false;
        }
        internal static bool IsVaultUrl(string value) {
            Uri uri;
            if (String.IsNullOrEmpty(value) || value.IndexOfAny(new [] { '\\', '%', '\r', '\n', '\t' }) >= 0 ||
                !Uri.TryCreate(value, UriKind.Absolute, out uri)) return false;
            if (uri.Scheme != "https" || uri.Host != "vault.local" || uri.Port != 443 ||
                !String.IsNullOrEmpty(uri.UserInfo) || !String.IsNullOrEmpty(uri.Query) || !String.IsNullOrEmpty(uri.Fragment)) return false;
            string path = uri.AbsolutePath;
            return path == "/" || path == "/index.html" || path == "/app.js" || path == "/ui.js" || path == "/style.css" ||
                path == "/manifest.webmanifest" || path == "/sw.js" || path == "/icons/icon.svg" ||
                Regex.IsMatch(path, @"^/icons/icon-(180|192|512|maskable-512)\.png$");
        }
        internal static bool IsExternalUrl(string value) {
            Uri uri;
            if (String.IsNullOrEmpty(value) || value.Length > 2048 || value.IndexOfAny(new [] { '\r', '\n', '\t', '\\' }) >= 0 ||
                !Uri.TryCreate(value, UriKind.Absolute, out uri)) return false;
            return (uri.Scheme == "https" || uri.Scheme == "http") && !String.IsNullOrEmpty(uri.Host) && String.IsNullOrEmpty(uri.UserInfo);
        }
        internal static bool IsValidFilename(string value) {
            if (String.IsNullOrWhiteSpace(value) || value.Length > 120 ||
                value.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || value.EndsWith(".") || value.EndsWith(" ") || value != Path.GetFileName(value)) return false;
            string name = Path.GetFileNameWithoutExtension(value).ToUpperInvariant();
            if (Regex.IsMatch(name, @"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])($|\.)")) return false;
            string ext = Path.GetExtension(value).ToLowerInvariant();
            return ext == ".json" || ext == ".csv";
        }
    }
}
