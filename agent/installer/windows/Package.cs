using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32;

internal static class Package
{
    const string Service = "OpenGuardKidsAgent";
    const string ServiceKey = @"SYSTEM\CurrentControlSet\Services\" + Service;
    const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    const string AppKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenGuardKids";
    const string TrayName = "OpenGuardKidsTray";
    static readonly string Folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "OpenGuard Kids");
    static readonly string Data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "OpenGuardKids");
    static readonly string Agent = Path.Combine(Folder, "OpenGuardAgent.exe");
    internal static readonly string Launcher = Path.Combine(Folder, "OpenGuard Kids.exe");
    static readonly string Link = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "OpenGuard Kids Agent.lnk");

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool MoveFileEx(string file, string dest, int flags);

    internal static int Helper(string exe, string mode, params string[] fields)
    {
        var info = new ProcessStartInfo(exe, mode) {
            WorkingDirectory = Path.GetDirectoryName(exe), CreateNoWindow = true,
            UseShellExecute = false, RedirectStandardInput = true
        };
        using (Process child = Process.Start(info))
        {
            if (fields.Length != 0)
            {
                byte[] data = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(fields) + "\n");
                child.StandardInput.BaseStream.Write(data, 0, data.Length);
            }
            child.StandardInput.Close();
            child.WaitForExit();
            return child.ExitCode;
        }
    }

    static void Check(int code)
    {
        switch(code) {
            case 0: return;
            case 10: throw new Exception("Kiểm tra địa chỉ HTTPS và mã PIN gồm 8 chữ số.");
            case 11: throw new Exception("Không thể bảo vệ thư mục dữ liệu. Hãy kiểm tra quyền quản trị.");
            case 12: throw new Exception("Máy đã ghép nối. Hãy gỡ bản cũ bằng tài khoản phụ huynh trước khi cài lại.");
            case 13: throw new Exception("Không kết nối được máy chủ. Hãy kiểm tra địa chỉ, chứng chỉ HTTPS và kết nối mạng.");
            case 14: throw new Exception("Quá nhiều lần thử. Hãy đợi vài phút rồi thử lại.");
            case 15: throw new Exception("Không nhận được kết quả ghép nối từ máy chủ.");
            case 17: throw new Exception("Máy đã ghép nối (409). Trong Cài đặt, chọn Hủy ghép đúng máy cũ trước khi ghép lại.");
            case 18: throw new Exception("PIN hết hạn, đã dùng hoặc không hợp lệ. Hãy tạo mã mới trên đúng máy chủ.");
            case 19: throw new Exception("Máy chủ từ chối mã nhận diện thiết bị. Hãy kiểm tra phiên bản Agent.");
            case 22: throw new Exception("Phản hồi ghép nối không hợp lệ. Kiểm tra địa chỉ máy chủ và danh sách thiết bị.");
            case 404: throw new Exception("Không tìm thấy API ghép nối (404). Kiểm tra địa chỉ máy chủ.");
            case 422: throw new Exception("Máy chủ không nhận dạng được dữ liệu thiết bị (422). Kiểm tra phiên bản Agent.");
            case 16: throw new Exception("Không thể xác thực quyền gỡ cài đặt. Kiểm tra thông tin phụ huynh và kết nối mạng.");
            default:
                if (code >= 300 && code <= 599)
                    throw new Exception("Ghép nối thất bại (HTTP " + code + "). Hãy kiểm tra máy chủ.");
                throw new Exception("Không thể hoàn thành thao tác. Mã lỗi " + code + ".");
        }
    }

    static void Sc(string args)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"), args) {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory
        };
        using (var process = Process.Start(info)) {
            process.WaitForExit();
            if (process.ExitCode != 0) throw new Win32Exception(process.ExitCode);
        }
    }

    internal static void Extract(string dir)
    {
        using (var payload = Assembly.GetExecutingAssembly().GetManifestResourceStream("agent.zip"))
        using (var archive = new ZipArchive(payload, ZipArchiveMode.Read))
        {
            string prefix = Path.GetFullPath(dir) + Path.DirectorySeparatorChar;
            foreach (var entry in archive.Entries) {
                string file = Path.GetFullPath(Path.Combine(dir, entry.FullName));
                if (!file.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Đường dẫn gói cài đặt không hợp lệ.");
                Directory.CreateDirectory(Path.GetDirectoryName(file));
                if (entry.Name.Length != 0) entry.ExtractToFile(file);
            }
        }
    }

    static void Register(string uninstall)
    {
        using (var app = Registry.LocalMachine.CreateSubKey(AppKey)) {
            app.SetValue("DisplayName", "OpenGuard Kids Agent");
            app.SetValue("Publisher", "OpenGuard Kids");
            app.SetValue("DisplayIcon", Launcher);
            app.SetValue("InstallLocation", Folder);
            app.SetValue("UninstallString", "\"" + uninstall + "\"");
            app.SetValue("NoModify", 1);
            app.SetValue("NoRepair", 1);
        }
        using (var run = Registry.LocalMachine.CreateSubKey(RunKey))
            run.SetValue(TrayName, "\"" + Agent + "\" --tray");
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        dynamic shortcut = shell.CreateShortcut(Link);
        shortcut.TargetPath = Launcher;
        shortcut.WorkingDirectory = Folder;
        shortcut.IconLocation = Launcher + ",0";
        shortcut.Save();
    }

    static void Unregister()
    {
        using (var run = Registry.LocalMachine.OpenSubKey(RunKey, true)) {
            if (run != null && (string)run.GetValue(TrayName) == "\"" + Agent + "\" --tray")
                run.DeleteValue(TrayName, false);
        }
        Registry.LocalMachine.DeleteSubKey(AppKey, false);
        if (File.Exists(Link)) File.Delete(Link);
    }

    static void CheckFolder(string directory)
    {
        if (Directory.Exists(directory) && (File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Thư mục cài đặt không được là liên kết.");
    }

    static bool PendingRemoval(string path, string[] pending)
    {
        // MoveFileEx may prefix NT paths with *1 on Windows 11.
        return Array.Exists(pending, item =>
            String.Equals(item, @"\??\" + path, StringComparison.OrdinalIgnoreCase) ||
            String.Equals(item, @"*1\??\" + path, StringComparison.OrdinalIgnoreCase));
    }

    static void ClearUninstaller(string folder, string[] pending)
    {
        CheckFolder(folder);
        var files = Directory.GetFileSystemEntries(folder);
        if (files.Length != 1 || pending == null || !PendingRemoval(folder, pending))
            throw new IOException("Thư mục OpenGuard Kids vẫn còn dữ liệu. Hãy kiểm tra bản cài đặt cũ.");
        var file = files[0];
        if (!System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(file),
                @"^Uninstall(-[0-9a-f]{32})?\.exe$") || !PendingRemoval(file, pending)
                || (File.GetAttributes(file) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new IOException("Không thể tự dọn thư mục OpenGuard Kids. Hãy kiểm tra bản cài đặt cũ.");
        try {
            File.Delete(file);
            Directory.Delete(folder);
        } catch (IOException) {
            throw new IOException("Hãy đóng trình gỡ OpenGuard Kids rồi thử lại hoặc khởi động lại Windows.");
        }
    }

    internal static void Install(string url, string pin, Action<string> progress)
    {
        // Do not take ownership of an existing installation, pairing or shortcut.
        CheckFolder(Data);
        using (var svc = Registry.LocalMachine.OpenSubKey(ServiceKey))
        using (var app = Registry.LocalMachine.OpenSubKey(AppKey))
        using (var run = Registry.LocalMachine.OpenSubKey(RunKey)) {
            if (svc != null || app != null || File.Exists(Link)
                || (run != null && run.GetValue(TrayName) != null))
                throw new Exception("Máy đã có Agent. Hãy gỡ bản cũ bằng tài khoản phụ huynh trước khi cài lại.");
        }
        if (File.Exists(Path.Combine(Data, "config.json")) || File.Exists(Path.Combine(Data, "agent.db")))
            throw new Exception("Máy đã có dữ liệu Agent. Hãy hoàn tất gỡ bản cũ trước khi cài mới.");
        if (Directory.Exists(Folder))
            ClearUninstaller(Folder, Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager",
                "PendingFileRenameOperations", null) as string[]);
        bool registered = false, created = false, paired = false;
        Directory.CreateDirectory(Folder);
        try {
            progress("Đang chuẩn bị ứng dụng…");
            Extract(Folder);
            // A queued deletion from a previous install still runs on reboot.
            var uninstall = Path.Combine(Folder, "Uninstall-" + Guid.NewGuid().ToString("N") + ".exe");
            File.Move(Path.Combine(Folder, "Uninstall.exe"), uninstall);
            Check(Helper(Agent, "--self-test"));
            progress("Đang đăng ký dịch vụ Windows…");
            Sc("create " + Service + " binPath= \"\\\"" + Agent + "\\\" --scm\" start= demand DisplayName= \"OpenGuard Kids Agent\"");
            created = true;
            using (var key = Registry.LocalMachine.OpenSubKey(ServiceKey, true)) {
                if ((string)key.GetValue("ImagePath") != "\"" + Agent + "\" --scm")
                    throw new Exception("Windows không nhận được đường dẫn Agent.");
                key.SetValue("Environment", new string[] { "OGK_SERVER_URL=" + url }, RegistryValueKind.MultiString);
            }
            registered = true;
            Register(uninstall);
            progress("Đang ghép nối máy với hồ sơ của con…");
            Check(Helper(Agent, "--pair-stdin", url, pin));
            paired = true;
            Sc("config " + Service + " start= auto");
        } catch {
            if (paired) throw new Exception("Đã ghép nối nhưng không bật được tự khởi động. Hãy mở OpenGuard Kids Agent từ Desktop.");
            if (registered) Unregister();
            if (created) Sc("delete " + Service);
            Directory.Delete(Folder, true);
            throw;
        }
    }

    internal static void Start()
    {
        using (var svc = new ServiceController(Service)) {
            if (svc.Status == ServiceControllerStatus.Stopped) svc.Start();
            svc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
        }
    }

    internal static void Remove(string email, string password, string recovery, Action<string> progress)
    {
        CheckFolder(Folder);
        CheckFolder(Data);
        using (var key = Registry.LocalMachine.OpenSubKey(ServiceKey)) {
            if (key == null || (string)key.GetValue("ImagePath") != "\"" + Agent + "\" --scm")
                throw new Exception("Không tìm thấy đúng dịch vụ của bản cài đặt này.");
        }
        progress("Đang xác thực tài khoản phụ huynh…");
        Check(Helper(Agent, "--authorize-removal", email, password, recovery));
        progress("Đang gỡ ứng dụng…");
        using (var svc = new ServiceController(Service)) {
            if (svc.Status != ServiceControllerStatus.Stopped) {
                if (svc.Status != ServiceControllerStatus.StopPending) svc.Stop();
                svc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(35));
            }
        }
        foreach (var process in Process.GetProcessesByName("OpenGuardAgent")) {
            using (process) {
                try {
                    if (!process.HasExited && String.Equals(process.MainModule.FileName, Agent, StringComparison.OrdinalIgnoreCase)) {
                        process.Kill();
                        process.WaitForExit(5000);
                    }
                } catch (InvalidOperationException) { }
            }
        }
        Sc("delete " + Service);
        Unregister();
        foreach (var name in new [] {"config.json","agent.db","agent.db-wal","agent.db-shm"})
            File.Delete(Path.Combine(Data, name));
        Directory.Delete(Path.Combine(Folder, "_internal"), true);
        File.Delete(Launcher);
        File.Delete(Agent);
        File.Delete(Path.Combine(Folder, "OFL.txt"));
        // The uninstaller itself is still mapped by Windows.
        if (!MoveFileEx(Assembly.GetExecutingAssembly().Location, null, 4) || !MoveFileEx(Folder, null, 4))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }
}
