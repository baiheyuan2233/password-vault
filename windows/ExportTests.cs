using System;
using System.IO;
using System.Text;
using PasswordVaultDesktop;
internal static class ExportTests {
    static int Main(string[] args) {
        if (args.Length != 1) return 2;
        string directory = Path.GetFullPath(args[0]);
        Directory.CreateDirectory(directory);
        string path = Path.Combine(directory, "synthetic-export.json");
        try {
            ExportWriter.Save(path, Encoding.UTF8.GetBytes("{\"fixture\":1}"));
            if (File.ReadAllText(path, Encoding.UTF8) != "{\"fixture\":1}") throw new Exception("Initial file bytes not saved");
            ExportWriter.Save(path, Encoding.UTF8.GetBytes("{\"fixture\":2}"));
            if (File.ReadAllText(path, Encoding.UTF8) != "{\"fixture\":2}") throw new Exception("Replacement bytes not saved");
            bool refused = false;
            using (FileStream locked = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None)) {
                try { ExportWriter.Save(path, Encoding.UTF8.GetBytes("{\"fixture\":3}")); } catch (IOException) { refused = true; }
            }
            if (!refused || File.ReadAllText(path, Encoding.UTF8) != "{\"fixture\":2}") throw new Exception("Locked backup must remain intact");
            if (Directory.GetFiles(directory, "*.tmp").Length != 0) throw new Exception("Interrupted write left a temporary file");
            Console.WriteLine("PASS: durable export, atomic replacement and locked-file preservation");
            return 0;
        } catch (Exception e) {
            Console.WriteLine("FAIL: " + e.GetType().Name);
            return 1;
        }
    }
}
