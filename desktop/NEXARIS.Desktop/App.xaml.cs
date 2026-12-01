using System.Threading.Tasks;
using System.Windows;

namespace NEXARIS.Desktop;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += (_, args) =>
        {
            // Keep a telemetry/UI exception from silently terminating the SOC shell.
            try
            {
                MessageBox.Show(
                    $"NEXARIS UI error\n\n{args.Exception.GetType().Name}: {args.Exception.Message}\n\nИсточник: {args.Exception.StackTrace?.Split('\n').FirstOrDefault()?.Trim()}",
                    "NEXARIS · UI ERROR",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
            catch { }
            args.Handled = true;
        };

        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            args.SetObserved();
        };

        base.OnStartup(e);
    }
}
