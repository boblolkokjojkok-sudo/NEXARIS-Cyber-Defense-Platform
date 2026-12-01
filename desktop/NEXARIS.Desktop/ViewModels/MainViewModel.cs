using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Windows.Input;
using System.Windows.Media;
using NEXARIS.Desktop.Models;
using NEXARIS.Desktop.Services;

namespace NEXARIS.Desktop.ViewModels;

public sealed class MainViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly NexarisApiClient _api = new();
    private readonly PythonApiHost _apiHost = new();
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private readonly SemaphoreSlim _captureGate = new(1, 1);
    private NavigationItem? _selectedPage;
    private string _connectionState = "ПРОВЕРКА API";
    private string _connectionDetail = "Подготовка локального Python API…";
    private string _lastUpdated = "—";
    private bool _apiOnline;
    private DashboardSnapshot _dashboard = new() { Raw = default };
    private bool _captureRunning;
    private string _captureStatus = "IDLE";
    private string _captureError = "";
    private InterfaceInfo? _selectedInterface;
    private bool _captureActionBusy;

    public ObservableCollection<NavigationItem> Navigation { get; } = new()
    {
        new("dashboard", "Обзор", "/api/v1/dashboard"),
        new("network", "Сетевая безопасность", "/api/v1/dashboard"),
        new("packets", "Пакеты", "/api/v1/packet-explorer"),
        new("flows", "Потоки", "/api/v1/flows"),
        new("hosts", "Узлы", "/api/v1/hosts"),
        new("events", "События безопасности", "/api/v1/events/timeline"),
        new("alerts", "Оповещения", "/api/v1/alerts"),
        new("incidents", "Инциденты", "/api/v1/incidents"),
        new("investigation", "Расследование", "/api/v1/investigations"),
        new("cases", "Дела", "/api/v1/cases"),
        new("forensics", "Форензика", "/api/v1/evidence/classes"),
        new("reports", "Отчёты", "/api/v1/reports"),
        new("settings", "Настройки", "/api/v1/platform"),
        new("cleaner", "Очистка проекта", "")
    };

    public ObservableCollection<TrafficSample> TrafficHistory { get; } = new();
    public ObservableCollection<SecurityEventItem> RecentEvents { get; } = new();
    public ObservableCollection<InterfaceInfo> Interfaces { get; } = new();
    public ObservableCollection<FlowSummary> TopFlows { get; } = new();

    public event PropertyChangedEventHandler? PropertyChanged;
    public ICommand RefreshCommand { get; }
    public NavigationItem? SelectedPage
    {
        get => _selectedPage;
        set
        {
            if (_selectedPage == value) return;
            if (_selectedPage is not null) _selectedPage.IsSelected = false;
            _selectedPage = value;
            if (_selectedPage is not null) _selectedPage.IsSelected = true;
            OnPropertyChanged();
        }
    }
    public string ConnectionState { get => _connectionState; private set { _connectionState = value; OnPropertyChanged(); } }
    public string ConnectionDetail { get => _connectionDetail; private set { _connectionDetail = value; OnPropertyChanged(); } }
    public string LastUpdated { get => _lastUpdated; private set { _lastUpdated = value; OnPropertyChanged(); } }
    public bool ApiOnline { get => _apiOnline; private set { _apiOnline = value; OnPropertyChanged(); OnPropertyChanged(nameof(StatusBrush)); OnPropertyChanged(nameof(StatusGlyph)); } }
    public Brush StatusBrush => new SolidColorBrush((Color)ColorConverter.ConvertFromString(ApiOnline ? "#35E08A" : "#F05D78"));
    public string StatusGlyph => ApiOnline ? "●" : "○";
    public DashboardSnapshot Dashboard { get => _dashboard; private set { _dashboard = value; OnPropertyChanged(); } }
    public bool CaptureRunning { get => _captureRunning; private set { _captureRunning = value; OnPropertyChanged(); OnPropertyChanged(nameof(CaptureButtonText)); } }
    public string CaptureStatus { get => _captureStatus; private set { _captureStatus = value; OnPropertyChanged(); } }
    public string CaptureError { get => _captureError; private set { _captureError = value; OnPropertyChanged(); } }
    public bool CaptureActionBusy { get => _captureActionBusy; private set { _captureActionBusy = value; OnPropertyChanged(); OnPropertyChanged(nameof(CaptureButtonText)); } }
    public string CaptureButtonText => CaptureActionBusy ? "…  Состояние захвата" :
        CaptureStatus is "STARTING" or "STOPPING" ? $"…  {CaptureStatus}" :
        CaptureRunning || CaptureStatus == "CAPTURING" ? "■  Остановить захват" :
        "▶  Начать LIVE-захват";
    public InterfaceInfo? SelectedInterface { get => _selectedInterface; set { _selectedInterface = value; OnPropertyChanged(); } }

    public MainViewModel()
    {
        SelectedPage = Navigation[0];
        SelectedPage.IsSelected = true;
        RefreshCommand = new AsyncCommand(RefreshAsync);
    }

    public async Task RefreshAsync()
    {
        if (!await _refreshGate.WaitAsync(0)) return;
        try
        {
            var started = await _apiHost.EnsureStartedAsync();
            JsonDocument? health = null;
            for (var attempt = 0; attempt < (started ? 8 : 1); attempt++)
            {
                health = await _api.GetHealthAsync();
                if (health is not null) break;
                if (attempt < 7) await Task.Delay(300);
            }

            ApiOnline = health is not null;
            if (!ApiOnline)
            {
                ConnectionState = "API OFFLINE";
                ConnectionDetail = "Python API · localhost:8765 · данные недоступны";
                Dashboard = new DashboardSnapshot { Raw = default };
                RecentEvents.Clear();
                TopFlows.Clear();
                LastUpdated = DateTime.Now.ToString("HH:mm:ss");
                return;
            }

            ConnectionState = "API ONLINE";
            ConnectionDetail = "Python API · localhost:8765 · локальный канал";
            await RefreshInterfacesAsync();
            await RefreshCaptureStateAsync();
            var dashboard = await _api.GetDashboardAsync();
            if (dashboard is null)
            {
                Dashboard = new DashboardSnapshot { Raw = default };
                RecentEvents.Clear();
                TopFlows.Clear();
                return;
            }

            Dashboard = new DashboardSnapshot { Raw = dashboard.RootElement.Clone() };
            UpdateTrafficHistory(Dashboard);
            await RefreshRecentEventsAsync();
            await RefreshTopFlowsAsync();
            LastUpdated = DateTime.Now.ToString("HH:mm:ss");
        }
        finally
        {
            _refreshGate.Release();
        }
    }

    public Task<JsonDocument?> GetEndpointAsync(string endpoint, CancellationToken ct = default) => _api.GetAsync(endpoint, ct);

    private async Task RefreshInterfacesAsync()
    {
        var doc = await _api.GetInterfacesAsync();
        if (doc?.RootElement.ValueKind != JsonValueKind.Array) return;
        var names = doc.RootElement.EnumerateArray().Select(x =>
            new InterfaceInfo(
                x.TryGetProperty("index", out var i) && i.ValueKind == JsonValueKind.Number && i.TryGetInt32(out var index) ? index : 0,
                x.TryGetProperty("name", out var n) ? n.GetString() ?? "UNKNOWN" : "UNKNOWN",
                x.TryGetProperty("description", out var d) ? d.GetString() ?? "" : "",
                x.TryGetProperty("ip", out var ip) ? ip.GetString() ?? "UNKNOWN" : "UNKNOWN",
                x.TryGetProperty("type", out var t) ? t.GetString() ?? "Adapter" : "Adapter"))
            .ToList();
        var previous = SelectedInterface?.Name;
        var ordered = names
            .OrderByDescending(CaptureInterfacePriority)
            .ThenBy(x => x.Description, StringComparer.OrdinalIgnoreCase)
            .ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        Interfaces.Clear();
        foreach (var item in ordered) Interfaces.Add(item);
        SelectedInterface = ordered.FirstOrDefault(x => x.Name == previous)
            ?? ordered.FirstOrDefault(IsPreferredCaptureInterface)
            ?? ordered.FirstOrDefault();
    }

    private static bool IsPreferredCaptureInterface(InterfaceInfo item)
    {
        if (string.IsNullOrWhiteSpace(item.Ip) || item.Ip.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase)) return false;
        if (item.Ip.StartsWith("127.", StringComparison.Ordinal)) return false;
        var text = $"{item.Name} {item.Description} {item.Type}";
        if (ContainsVirtualOrTunnelMarker(text)) return false;
        return true;
    }

    private static bool ContainsVirtualOrTunnelMarker(string text)
    {
        string[] markers =
        {
            "WAN Miniport", "Loopback", "Radmin", "VPN", "TAP", "TUN",
            "Virtual", "Hyper-V", "VMware", "VirtualBox", "WireGuard",
            "Hamachi", "ZeroTier", "Cloudflare WARP"
        };
        return markers.Any(text.Contains);
    }

    private static int CaptureInterfacePriority(InterfaceInfo item)
    {
        if (string.IsNullOrWhiteSpace(item.Ip) || item.Ip.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase)) return -100;
        if (item.Ip.StartsWith("127.", StringComparison.Ordinal)) return -100;
        var text = $"{item.Name} {item.Description} {item.Type}";
        if (ContainsVirtualOrTunnelMarker(text)) return 0;
        if (text.Contains("Ethernet", StringComparison.OrdinalIgnoreCase)) return 100;
        if (text.Contains("Wi-Fi", StringComparison.OrdinalIgnoreCase) || text.Contains("Wireless", StringComparison.OrdinalIgnoreCase)) return 90;
        return 50;
    }

    private async Task RefreshCaptureStateAsync()
    {
        var doc = await _api.GetCaptureAsync();
        if (doc is null || doc.RootElement.ValueKind != JsonValueKind.Object) return;
        CaptureRunning = doc.RootElement.TryGetProperty("running", out var running) && running.ValueKind == JsonValueKind.True;
        CaptureStatus = doc.RootElement.TryGetProperty("status", out var status) ? status.GetString() ?? "UNKNOWN" : "UNKNOWN";
        CaptureError = doc.RootElement.TryGetProperty("error", out var error) ? error.GetString() ?? "" : "";
    }

    public async Task<bool> StartCaptureAsync()
    {
        if (!await _captureGate.WaitAsync(0)) return false;
        try
        {
            if (CaptureActionBusy) return false;
        if (CaptureRunning || CaptureStatus is "STARTING" or "CAPTURING" or "STOPPING")
        {
            // If the UI sees a stale transitional state, ask the API for the
            // authoritative state once before refusing the action.
            await RefreshCaptureStateAsync();
            if (CaptureRunning || CaptureStatus is "STARTING" or "CAPTURING" or "STOPPING") return false;
        }

        CaptureActionBusy = true;
        CaptureError = "";
        CaptureStatus = "STARTING";
        try
        {
            var payload = new { @interface = SelectedInterface?.Name ?? "" };
            var doc = await _api.PostAsync("/api/v1/capture/start", payload);
            if (doc is null)
            {
                CaptureStatus = "ERROR";
                CaptureError = "API не принял команду запуска захвата";
                return false;
            }
            for (var i = 0; i < 40; i++)
            {
                await RefreshCaptureStateAsync();
                if (CaptureStatus is "CAPTURING" or "ERROR" or "IDLE") break;
                await Task.Delay(125);
            }
            if (CaptureStatus == "STARTING")
            {
                CaptureError = "Захват не перешёл в CAPTURING за 5 секунд";
                CaptureStatus = "ERROR";
                await _api.PostAsync("/api/v1/capture/stop", new { });
                await RefreshCaptureStateAsync();
            }
            return CaptureRunning && CaptureStatus == "CAPTURING";
        }
            finally
            {
                CaptureActionBusy = false;
                OnPropertyChanged(nameof(CaptureButtonText));
            }
        }
        finally
        {
            _captureGate.Release();
        }
    }

    public async Task<bool> StopCaptureAsync()
    {
        if (!await _captureGate.WaitAsync(0)) return false;
        try
        {
            if (CaptureActionBusy) return false;
        await RefreshCaptureStateAsync();
        if (!CaptureRunning && CaptureStatus is not ("STARTING" or "CAPTURING" or "STOPPING")) return true;

        CaptureActionBusy = true;
        CaptureStatus = "STOPPING";
        try
        {
            var doc = await _api.PostAsync("/api/v1/capture/stop", new { });
            if (doc is null)
            {
                CaptureStatus = "ERROR";
                CaptureError = "API не принял команду остановки захвата";
                return false;
            }
            for (var i = 0; i < 80; i++)
            {
                await RefreshCaptureStateAsync();
                if (!CaptureRunning && CaptureStatus != "STOPPING") break;
                await Task.Delay(125);
            }
            return !CaptureRunning;
        }
        finally
        {
                CaptureActionBusy = false;
                OnPropertyChanged(nameof(CaptureButtonText));
            }
        }
        finally
        {
            _captureGate.Release();
        }
    }

    public async Task ToggleCaptureAsync()
    {
        if (CaptureActionBusy) return;
        await RefreshCaptureStateAsync();
        if (CaptureRunning) await StopCaptureAsync();
        else await StartCaptureAsync();
    }

    private async Task RefreshTopFlowsAsync()
    {
        TopFlows.Clear();
        var doc = await _api.GetAsync("/api/v1/flows");
        if (doc is null) return;
        var root = doc.RootElement;
        IEnumerable<JsonElement> items = root.ValueKind == JsonValueKind.Array
            ? root.EnumerateArray()
            : root.ValueKind == JsonValueKind.Object && root.TryGetProperty("flows", out var flows) && flows.ValueKind == JsonValueKind.Array
                ? flows.EnumerateArray()
                : Enumerable.Empty<JsonElement>();

        foreach (var item in items.Select(ToFlowSummary).Where(x => x is not null).Cast<FlowSummary>().OrderByDescending(x => x.Bytes).Take(6))
            TopFlows.Add(item);
    }

    private static FlowSummary? ToFlowSummary(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object) return null;
        string GetString(string name) => item.TryGetProperty(name, out var value) ? value.ToString() : "UNKNOWN";
        long GetLong(string name)
        {
            if (!item.TryGetProperty(name, out var value)) return 0;
            return value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var n) ? n : long.TryParse(value.ToString(), out var parsed) ? parsed : 0;
        }
        return new FlowSummary(GetString("src_ip"), GetString("dst_ip"), GetString("protocol"), GetString("state"), GetString("application"), GetLong("packets"), GetLong("bytes"));
    }

    private async Task RefreshRecentEventsAsync()
    {
        var events = await _api.GetAsync("/api/v1/events/timeline");
        RecentEvents.Clear();
        if (events is null || events.RootElement.ValueKind != JsonValueKind.Array) return;
        foreach (var item in events.RootElement.EnumerateArray().Take(8))
            RecentEvents.Add(SecurityEventItem.FromJson(item));
    }

    private void UpdateTrafficHistory(DashboardSnapshot current)
    {
        var now = DateTime.Now;
        var packets = ParseLong(current.Packets);
        var bytes = ParseLong(current.Bytes);
        if (TrafficHistory.Count > 0)
        {
            var previous = TrafficHistory[^1];
            var seconds = Math.Max(0.25, (now - previous.Time).TotalSeconds);
            var previousPackets = ParseLong(previousMetadataPackets);
            var previousBytes = ParseLong(previousMetadataBytes);
            var pps = Math.Max(0, (packets - previousPackets) / seconds);
            var bps = Math.Max(0, (bytes - previousBytes) / seconds);
            var previousSmoothPackets = previous.SmoothedPacketsPerSecond;
            var previousSmoothBytes = previous.SmoothedBytesPerSecond;
            const double smoothingAlpha = 0.35;
            var smoothPps = previousSmoothPackets + smoothingAlpha * (pps - previousSmoothPackets);
            var smoothBps = previousSmoothBytes + smoothingAlpha * (bps - previousSmoothBytes);
            TrafficHistory.Add(new TrafficSample(now, pps, bps, smoothPps, smoothBps));
        }
        else
        {
            TrafficHistory.Add(new TrafficSample(now, 0, 0, 0, 0));
        }
        previousMetadataPackets = packets.ToString();
        previousMetadataBytes = bytes.ToString();
        while (TrafficHistory.Count > 30) TrafficHistory.RemoveAt(0);
        OnPropertyChanged(nameof(TrafficHistory));
    }

    private string previousMetadataPackets = "0";
    private string previousMetadataBytes = "0";

    private static long ParseLong(string value) => long.TryParse(value, out var parsed) ? parsed : 0;

    private void OnPropertyChanged([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    public void Dispose()
    {
        _api.Dispose();
        _apiHost.Dispose();
        _refreshGate.Dispose();
        _captureGate.Dispose();
    }

    private sealed class AsyncCommand(Func<Task> execute) : ICommand
    {
        public bool CanExecute(object? parameter) => true;
        public void Execute(object? parameter) => _ = execute();
        public event EventHandler? CanExecuteChanged { add { } remove { } }
    }
}
