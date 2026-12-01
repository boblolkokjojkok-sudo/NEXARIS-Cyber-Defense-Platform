using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using NEXARIS.Desktop.Models;
using NEXARIS.Desktop.ViewModels;
using NEXARIS.Desktop.Views;

namespace NEXARIS.Desktop;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;
    private bool _maximized;
    private readonly DispatcherTimer _refreshTimer;
    private DataExplorerView? _currentExplorer;
    private NetworkMapView? _currentMap;
    private FlowExplorerView? _currentFlows;
    private PacketExplorerView? _currentPackets;
    private HostExplorerView? _currentHosts;
    private SecurityEventExplorerView? _currentEvents;
    private InvestigationView? _currentInvestigation;
    private DateTime _lastFullRefresh = DateTime.MinValue;

    public MainWindow()
    {
        InitializeComponent();
        _vm = new MainViewModel();
        DataContext = _vm;
        ShowPage(_vm.Navigation[0]);
        _refreshTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _refreshTimer.Tick += async (_, _) =>
        {
            try
            {
                await _vm.RefreshAsync();
                if ((DateTime.UtcNow - _lastFullRefresh).TotalSeconds >= 2.5)
                {
                    _lastFullRefresh = DateTime.UtcNow;
                    // Dashboard telemetry is refreshed continuously. Heavy explorers are refreshed
                    // only on first load / their explicit "Обновить" button to keep capture smooth.
                    if (_currentExplorer is not null && _vm.SelectedPage?.Id != "dashboard" && _vm.SelectedPage?.Id != "cleaner")
                        await _currentExplorer.LoadAsync();
                }
            }
            catch (Exception)
            {
                // A single telemetry endpoint must never terminate the WPF UI refresh loop.
            }
        };
        Loaded += async (_, _) =>
        {
            try { await _vm.RefreshAsync(); }
            catch (Exception) { }
            _refreshTimer.Start();
        };
        Closed += (_, _) => { _refreshTimer.Stop(); _vm.Dispose(); };
    }

    private void Navigation_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: NavigationItem item })
        {
            _vm.SelectedPage = item;
            ShowPage(item);
        }
    }

    private void ShowPage(NavigationItem item)
    {
        _currentExplorer = null;
        _currentMap = null;
        _currentFlows = null;
        _currentPackets = null;
        _currentHosts = null;
        _currentEvents = null;
        _currentInvestigation = null;
        if (item.Id == "dashboard")
        {
            MainContent.Content = new DashboardView { DataContext = _vm };
            return;
        }
        if (item.Id == "network-map")
        {
            _currentMap = new NetworkMapView(_vm);
            MainContent.Content = _currentMap;
            return;
        }
        if (item.Id == "packets")
        {
            _currentPackets = new PacketExplorerView(_vm);
            MainContent.Content = _currentPackets;
            return;
        }
        if (item.Id == "investigation")
        {
            _currentInvestigation = new InvestigationView(_vm);
            MainContent.Content = _currentInvestigation;
            return;
        }
        if (item.Id == "events")
        {
            _currentEvents = new SecurityEventExplorerView(_vm);
            MainContent.Content = _currentEvents;
            return;
        }
        if (item.Id == "hosts")
        {
            _currentHosts = new HostExplorerView(_vm);
            MainContent.Content = _currentHosts;
            return;
        }
        if (item.Id == "flows")
        {
            try
            {
                _currentFlows = new FlowExplorerView(_vm);
                MainContent.Content = _currentFlows;
            }
            catch (Exception ex)
            {
                MainContent.Content = BuildErrorView("Потоки", ex);
            }
            return;
        }
        if (item.Id == "cleaner")
        {
            MainContent.Content = new CleanerView(_vm);
            return;
        }
        _currentExplorer = new DataExplorerView(_vm, item);
        MainContent.Content = _currentExplorer;
    }

    private static FrameworkElement BuildErrorView(string title, Exception ex)
    {
        var panel = new StackPanel { Margin = new Thickness(28) };
        panel.Children.Add(new TextBlock { Text = title, FontSize = 30, Foreground = System.Windows.Media.Brushes.White });
        panel.Children.Add(new TextBlock { Text = "СТРАНИЦА НЕ ЗАГРУЖЕНА", Margin = new Thickness(0, 10, 0, 6), Foreground = System.Windows.Media.Brushes.OrangeRed });
        panel.Children.Add(new TextBlock { Text = ex.GetType().Name + ": " + ex.Message, TextWrapping = TextWrapping.Wrap, Foreground = System.Windows.Media.Brushes.LightGray });
        return panel;
    }

    private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2) { ToggleMaximize(); return; }
        if (e.LeftButton == MouseButtonState.Pressed) DragMove();
    }

    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void Maximize_Click(object sender, RoutedEventArgs e) => ToggleMaximize();
    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private void ToggleMaximize()
    {
        if (!_maximized)
        {
            WindowState = WindowState.Maximized;
            _maximized = true;
        }
        else
        {
            WindowState = WindowState.Normal;
            _maximized = false;
        }
    }
}
