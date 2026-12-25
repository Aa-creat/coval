using Microsoft.UI.Xaml;

namespace Coval.App;

public partial class App : Application
{
    public static bool StartMinimized { get; set; }
    private MainHubWindow? _mainWindow;

    public App()
    {
        InitializeComponent();
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "coval-gui-crash.log"), e.ExceptionObject?.ToString() ?? "unknown"); } catch { }
        };
        UnhandledException += (_, e) =>
        {
            try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "coval-gui-crash.log"), e.Exception?.ToString() ?? e.Message); } catch { }
        };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            _mainWindow = new MainHubWindow();
            if (!StartMinimized)
            {
                _mainWindow.Activate();
            }
        }
        catch (Exception ex)
        {
            try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "coval-gui-crash.log"), ex.ToString()); } catch { }
            throw;
        }
    }
}
