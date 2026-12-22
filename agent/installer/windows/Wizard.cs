using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;

[assembly:AssemblyTitle("OpenGuard Kids")]
[assembly:AssemblyCompany("OpenGuard Kids")]
[assembly:AssemblyProduct("OpenGuard Kids Agent")]

internal sealed class Wizard
{
    readonly Window view;
    readonly TextBox address;
    readonly PasswordBox pin, recovery;
    readonly TextBlock status;
    readonly Button action;
    readonly CheckBox consent;
    readonly bool remove;
    bool busy, done;

    T Get<T>(string id) where T:class { return (T)view.FindName(id); }

    Wizard(bool uninstall, Func<string> readClipboard = null)
    {
        remove = uninstall;
        var assembly = Assembly.GetExecutingAssembly();
        using (var stream = assembly.GetManifestResourceStream("Wizard.xaml"))
            view = (Window)XamlReader.Load(stream);
        view.FontFamily = new FontFamily(new Uri("pack://application:,,,/"), "./fonts/#Be Vietnam Pro, Segoe UI");
        view.Title = remove ? "Gỡ OpenGuard Kids" : "Cài đặt OpenGuard Kids";
        address = Get<TextBox>("Server");
        pin = Get<PasswordBox>("Pin");
        recovery = Get<PasswordBox>("Recovery");
        status = Get<TextBlock>("Status");
        action = Get<Button>("Action");
        consent = Get<CheckBox>("Consent");
        if (remove) {
            Get<Button>("PastePin").Visibility = Visibility.Collapsed;
            Get<TextBlock>("Badge").Text = "Tài khoản phụ huynh";
            Get<TextBlock>("Heading").Text = "Gỡ OpenGuard Kids";
            Get<TextBlock>("Lead").Text = "Xác nhận quyền phụ huynh để ngắt ghép nối và xóa dữ liệu Agent trên máy này.";
            Get<TextBlock>("ServerLabel").Text = "Email phụ huynh";
            Get<TextBlock>("PinLabel").Text = "Mật khẩu";
            address.Clear();
            pin.MaxLength = 1024;
            AutomationProperties.SetName(address,"Email phụ huynh");
            AutomationProperties.SetName(pin,"Mật khẩu");
            Get<TextBlock>("Hint").Visibility = Visibility.Collapsed;
            Get<StackPanel>("Offline").Visibility = Visibility.Visible;
            consent.Visibility = Visibility.Collapsed;
            action.Content = "Xác nhận gỡ";
        } else {
            var read = readClipboard ?? Clipboard.GetText;
            Get<Button>("PastePin").Click += (sender,e) => PastePin(read);
            pin.CommandBindings.Add(new System.Windows.Input.CommandBinding(
                System.Windows.Input.ApplicationCommands.Paste,
                (sender,e) => { e.Handled = true; PastePin(read); },
                (sender,e) => { e.CanExecute = !busy; e.Handled = true; }));
            pin.PasswordChanged += (sender,e) => UpdatePin();
            UpdatePin();
        }
        action.Click += Submit;
        view.Closing += (sender,e) => { e.Cancel = busy; };
        view.Loaded += (sender,e) => { if (remove) address.Focus(); else pin.Focus(); };
    }

    static string CleanPin(string value)
    {
        return Regex.Replace(value, @"[\s\u200B\uFEFF\-]", "");
    }

    void PastePin(Func<string> read)
    {
        pin.Focus();
        status.Foreground = Brushes.Firebrick;
        try {
            string digits = CleanPin(read());
            if (!Regex.IsMatch(digits, @"\A[0-9]{8}\z")) {
                status.Text = "Hãy bấm Sao chép cạnh mã PIN 8 số rồi chọn Dán mã.";
                return;
            }
            pin.Password = digits;
            pin.SelectAll();
            UpdatePin();
        } catch (System.Runtime.InteropServices.ExternalException) {
            status.Text = "Chưa đọc được bộ nhớ tạm. Hãy sao chép mã rồi dán lại.";
        }
    }

    void UpdatePin()
    {
        string digits = CleanPin(pin.Password);
        var hint = Get<TextBlock>("Hint");
        bool numeric = Regex.IsMatch(digits, @"\A[0-9]*\z");
        hint.Text = !numeric ? "Mã PIN chỉ gồm các số từ 0 đến 9."
            : digits.Length > 8 ? "Mã PIN thừa số. Vui lòng kiểm tra lại."
            : digits.Length + "/8 chữ số · Mã có hiệu lực trong 10 phút.";
        hint.Foreground = !numeric || digits.Length > 8 ? Brushes.Firebrick
            : digits.Length == 8 ? Brushes.Teal : Brushes.SlateGray;
        if (!busy && !done) status.Text = "";
    }

    void Progress(string message)
    {
        view.Dispatcher.Invoke(new Action(() => status.Text = message));
    }

    async void Submit(object sender, RoutedEventArgs e)
    {
        if (busy) return;
        if (done) { view.Close(); return; }
        string input = address.Text.Trim();
        string secret = pin.Password;
        string code = recovery.Password;
        status.Foreground = Brushes.Firebrick;
        if (!remove) {
            Uri uri;
            if (!Uri.TryCreate(input, UriKind.Absolute, out uri) || uri.Scheme != Uri.UriSchemeHttps
                || uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0) {
                status.Text = "Vui lòng nhập địa chỉ máy chủ HTTPS hợp lệ.";
                address.Focus(); return;
            }
            input = uri.AbsoluteUri.TrimEnd('/');
            secret = CleanPin(secret);
            if (!Regex.IsMatch(secret, @"\A[0-9]{8}\z")) {
                status.Text = "Hãy sao chép mã PIN từ mục Cài đặt trên trang phụ huynh.";
                pin.Focus(); return;
            }
            if (consent.IsChecked != true) {
                status.Text = "Hãy đọc và xác nhận quyền quản lý máy trước khi cài đặt.";
                consent.Focus(); return;
            }
        } else if (input.Length == 0 || secret.Length == 0) {
            status.Text = "Hãy nhập email và mật khẩu phụ huynh."; return;
        }
        busy = true;
        action.IsEnabled = false;
        Get<Button>("Cancel").IsEnabled = false;
        Get<StackPanel>("Fields").IsEnabled = false;
        Get<ProgressBar>("Progress").Visibility = Visibility.Visible;
        status.Foreground = new SolidColorBrush(Color.FromRgb(97,70,206));
        try {
            await Task.Run(() => {
                if (remove) Package.Remove(input, secret, code, Progress);
                else Package.Install(input, secret, Progress);
            });
            done = true;
            Get<StackPanel>("Fields").Visibility = Visibility.Collapsed;
            Get<Button>("Cancel").Visibility = Visibility.Collapsed;
            Grid.SetColumn(action, 0);
            Grid.SetColumnSpan(action, 3);
            Get<TextBlock>("Heading").Text = remove ? "Đã gỡ ứng dụng" : "Đã ghép nối thành công";
            Get<TextBlock>("Lead").Text = remove ? "Khởi động lại Windows để hoàn tất việc dọn tệp cài đặt."
                : "Khi bạn đóng cửa sổ này, Agent sẽ chạy và áp dụng quy tắc của gia đình. Tìm biểu tượng khiên trong khay hệ thống để xem trạng thái.";
            action.Content = remove ? "Đóng" : "Mở OpenGuard Kids";
            status.Text = "";
        } catch(Exception ex) {
            status.Foreground = Brushes.Firebrick;
            status.Text = ex.GetBaseException().Message;
        } finally {
            if (remove || done) pin.Clear();
            recovery.Clear();
            busy = false;
            Get<ProgressBar>("Progress").Visibility = Visibility.Collapsed;
            Get<StackPanel>("Fields").IsEnabled = true;
            action.IsEnabled = true;
            Get<Button>("Cancel").IsEnabled = true;
        }
    }

    internal void Preview(string file)
    {
        view.ContentRendered += (s,e) => {
            var visual = (FrameworkElement)view.Content;
            var bmp = new RenderTargetBitmap((int)visual.ActualWidth,(int)visual.ActualHeight,96,96,PixelFormats.Pbgra32);
            bmp.Render(visual);
            var png = new PngBitmapEncoder();
            png.Frames.Add(BitmapFrame.Create(bmp));
            using (var output = File.Create(file)) png.Save(output);
            view.Close();
        };
        view.ShowInTaskbar = false;
        view.WindowStartupLocation = WindowStartupLocation.Manual;
        view.Left = -10000;
        view.ShowActivated = false;
        view.ShowDialog();
    }

    [STAThread]
    static int Main(string[] args)
    {
        var assembly = Assembly.GetExecutingAssembly();
        bool remove = assembly.GetManifestResourceInfo("agent.zip") == null;
        try {
            bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
            if (args.Length == 1 && args[0] == "--preview") {
                if (admin) return 1;
                new Application();
                new Wizard(remove).Preview(remove ? "remove.png" : "setup.png");
                return 0;
            }
            if (!admin) {
                if (args.Length != 0) return 1;
                var info = new ProcessStartInfo(assembly.Location, "--elevated") { UseShellExecute = true, Verb = "runas" };
                using (var worker = Process.Start(info)) {
                    worker.WaitForExit();
                    if (worker.ExitCode != 0 || remove) return worker.ExitCode;
                }
                Process.Start(new ProcessStartInfo(Package.Launcher) { UseShellExecute = false });
                return 0;
            }
            bool first;
            using (var guard = new Mutex(true, @"Global\OpenGuardKids.Wizard", out first)) {
                if (!first) return 1;
                new Application();
                var wizard = new Wizard(remove);
                wizard.view.ShowDialog();
                if (!wizard.done) return 1;
                if (!remove) {
                    Package.Start();
                    // On a normal UAC launch, the original user process starts the tray.
                    if (args.Length == 0)
                        Process.Start(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), "\"" + Package.Launcher + "\"");
                }
                return 0;
            }
        } catch(Exception ex) {
            if (args.Length == 1 && args[0] == "--preview") return 22;
            var native = ex as Win32Exception;
            if (native == null || native.NativeErrorCode != 1223)
                MessageBox.Show(ex.GetBaseException().Message, "OpenGuard Kids", MessageBoxButton.OK, MessageBoxImage.Warning);
            return 1;
        }
    }
}
