using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Text;
using System.IO;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Windows.Forms;

internal static class AgentLauncher
{
    const string Service = "OpenGuardKidsAgent";
    const string Title = "OpenGuard Kids";
#if PACKAGED
    static readonly string Root = AppDomain.CurrentDomain.BaseDirectory;
#else
    // The development launcher lives in dist\dev, relative to the checkout.
    static readonly string Root = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\.."));
#endif

    delegate bool WindowVisitor(IntPtr window, IntPtr data);
    [DllImport("user32.dll")]
    static extern bool EnumWindows(WindowVisitor visitor, IntPtr data);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int GetClassName(IntPtr window, StringBuilder name, int size);

    // pystray creates hidden top-level windows named <icon name><id>SystemTrayIcon.
    static bool TrayPresent()
    {
        bool found = false;
        var name = new StringBuilder(256);
        EnumWindows((window, unused) => {
            if (GetClassName(window, name, name.Capacity) > 0)
            {
                string cls = name.ToString();
                found = cls.StartsWith("OpenGuardKids", StringComparison.Ordinal)
                    && cls.EndsWith("SystemTrayIcon", StringComparison.Ordinal);
            }
            return !found;
        }, IntPtr.Zero);
        return found;
    }

    static void StartAgent(ServiceController service)
    {
        try { service.Start(); }
        catch (InvalidOperationException ex)
        {
            var error = ex.InnerException as Win32Exception;
            if (error == null || error.NativeErrorCode != 5) throw;
            // Elevate only the fixed Windows service start command, never the tray.
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"), "start " + Service) {
                Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden,
                WorkingDirectory = Environment.SystemDirectory
            };
            using (Process sc = Process.Start(start))
            {
                sc.WaitForExit();
                if (sc.ExitCode != 0 && sc.ExitCode != 1056)
                    throw new Win32Exception(sc.ExitCode);
            }
        }
    }

    static Font LoadDashboardFont(float size, out PrivateFontCollection fonts)
    {
        fonts = new PrivateFontCollection();
#if PACKAGED
        string ttf = Path.Combine(Root, @"_internal\dashboard-fonts\BeVietnamPro-Regular.ttf");
#else
        string ttf = Path.Combine(Root, @"agent\installer\windows\fonts\BeVietnamPro-Regular.ttf");
#endif
        if (File.Exists(ttf))
        {
            fonts.AddFontFile(ttf);
            if (fonts.Families.Length > 0)
                return new Font(fonts.Families[0], size, FontStyle.Regular);
        }
        return new Font(SystemFonts.MessageBoxFont.FontFamily, size, FontStyle.Regular);
    }

    [STAThread]
    static int Main(string[] args)
    {
        bool check = args.Length == 1 && args[0] == "--check";
        try
        {
            bool first;
            using (var guard = new Mutex(true, @"Local\OpenGuardKids.AgentLauncher", out first))
            using (var service = new ServiceController(Service))
            {
                if (!first) return 0;
#if PACKAGED
                string program = Path.Combine(Root, "OpenGuardAgent.exe");
                string arguments = "--tray";
                if (!File.Exists(program)) throw new FileNotFoundException("Thiếu OpenGuardAgent.exe.");
#else
                string python = Path.Combine(Root, @".venv\Scripts\pythonw.exe");
                string tray = Path.Combine(Root, @"agent\tray_app.py");
                if (!File.Exists(python) || !File.Exists(tray))
                    throw new FileNotFoundException(@"Chạy trình mở từ dist\dev trong dự án có .venv và agent.");
                string program = python;
                string arguments = "\"" + tray + "\"";
#endif
                var status = service.Status;
                bool hasTray = TrayPresent();
                if (check) return 0;
                if (status == ServiceControllerStatus.StopPending)
                    service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                if (service.Status == ServiceControllerStatus.Stopped)
                    StartAgent(service);
                if (!hasTray && !TrayPresent())
                    Process.Start(new ProcessStartInfo(program, arguments) {
                        UseShellExecute = false, WorkingDirectory = Root, CreateNoWindow = true
                    }).Dispose();
                service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
                for (int i = 0; i < 50 && !TrayPresent(); i++) Thread.Sleep(200);
                if (!TrayPresent()) throw new Exception("Không tìm thấy biểu tượng khiên ở khay hệ thống.");
                service.Refresh();
                if (service.Status != ServiceControllerStatus.Running)
                    throw new Exception("Dịch vụ đã dừng. Hãy kiểm tra cấu hình Agent.");
                using (var confirmation = new Form {
                    Text = Title, Width = 380, Height = 110, StartPosition = FormStartPosition.CenterScreen,
                    FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false,
                    ShowInTaskbar = false, ShowIcon = false
                })
                using (var timer = new System.Windows.Forms.Timer { Interval = 2200 })
                {
                    PrivateFontCollection fonts;
                    using (var uiFont = LoadDashboardFont(9.5f, out fonts))
                    using (fonts)
                    {
                        confirmation.Font = uiFont;
                        confirmation.Controls.Add(new Label {
                            Text = "OpenGuard Kids Agent đang chạy.", AutoSize = true, Left = 24, Top = 22,
                            Font = uiFont
                        });
                        timer.Tick += (sender, e) => confirmation.Close();
                        timer.Start();
                        confirmation.ShowDialog();
                    }
                }
                return 0;
            }
        }
        catch (Exception ex)
        {
            if (!check) MessageBox.Show("Không thể mở Agent.\n" + ex.GetBaseException().Message,
                Title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return 1;
        }
    }
}
