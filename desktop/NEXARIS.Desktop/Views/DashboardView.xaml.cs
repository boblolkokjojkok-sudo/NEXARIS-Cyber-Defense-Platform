using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using NEXARIS.Desktop.ViewModels;

namespace NEXARIS.Desktop.Views;

public partial class DashboardView : UserControl
{
    private bool _captureMouseIntent;
    public DashboardView()
    {
        InitializeComponent();
    }

    private void Capture_MouseDown(object sender, MouseButtonEventArgs e)
    {
        // Capture can only be toggled after a real left-mouse interaction.
        // Keyboard/default-button activation must never start a network capture.
        _captureMouseIntent = e.ChangedButton == MouseButton.Left;
    }

    private async void Capture_Click(object sender, RoutedEventArgs e)
    {
        if (!_captureMouseIntent) return;
        _captureMouseIntent = false;

        if (DataContext is MainViewModel vm)
        {
            await vm.ToggleCaptureAsync();
        }
    }
}
