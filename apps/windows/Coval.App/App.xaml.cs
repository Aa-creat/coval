using Microsoft.UI.Xaml;

namespace Coval.App;

public partial class App : Application
{
    public static bool StartMinimized { get; set; }
    private MainHubWindow? _mainWindow;

    public App()
    {
        InitializeComponent();
        UnhandledException += (_, e) =>
        {
            File.WriteAllText(
                Path.Combine(Path.GetTempPath(), "coval-gui-crash.log"),
                e.Exception?.ToString() ?? e.Message);
        };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        _mainWindow = new MainHubWindow();
        if (!StartMinimized)
        {
            _mainWindow.Activate();
        }
    }
}
