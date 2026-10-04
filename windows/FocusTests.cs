using System;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using PasswordVaultDesktop;

internal static class FocusTests {
    [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr window, uint flags);
    [DllImport("user32.dll", EntryPoint="SetWindowLongPtrW", SetLastError=true)] static extern IntPtr SetWindowLongPtr(IntPtr window, int index, IntPtr value);
    [DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr window, uint command);
    [STAThread] static int Main() {
        // Only create hidden synthetic windows. Never change the foreground
        // window or interact with the user's open application windows.
        using (Form application = new Form())
        using (Form picker = new Form())
        using (Form unrelated = new Form())
        using (Button child = new Button()) {
            picker.Owner = application;
            picker.Controls.Add(child);
            IntPtr applicationHandle = application.Handle;
            IntPtr pickerHandle = picker.Handle;
            // WinForms defers applying Owner until Show(); establish the same
            // native ownership without displaying or activating the fixture.
            SetWindowLongPtr(pickerHandle,-8,applicationHandle);
            IntPtr childHandle = child.Handle;
            IntPtr unrelatedHandle = unrelated.Handle;
            Func<IntPtr,IntPtr> rootOwnerOf = window => GetAncestor(window,3);
            Func<IntPtr,IntPtr> ownerOf = window => GetWindow(window,4);
            if (!SecurityPolicy.IsOwnedWindowForeground(applicationHandle,pickerHandle,rootOwnerOf,ownerOf)) { Console.WriteLine("FAIL: Win32 owned dialog was treated as leaving the application"); return 1; }
            if (!SecurityPolicy.IsOwnedWindowForeground(applicationHandle,childHandle,rootOwnerOf,ownerOf)) { Console.WriteLine("FAIL: Win32 nested owned control was treated as leaving the application"); return 1; }
            if (SecurityPolicy.IsOwnedWindowForeground(applicationHandle,unrelatedHandle,rootOwnerOf,ownerOf)) { Console.WriteLine("FAIL: unrelated Win32 window bypassed the leave policy"); return 1; }
            Console.WriteLine("PASS: real Win32 root-owner chains preserve owned dialogs and reject unrelated windows; hidden fixtures only");
            return 0;
        }
    }
}
