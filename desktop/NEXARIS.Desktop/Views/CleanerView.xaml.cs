using System.Windows;
using System.Windows.Controls;
using NEXARIS.Desktop.Services;
using NEXARIS.Desktop.ViewModels;

namespace NEXARIS.Desktop.Views;

public partial class CleanerView : UserControl
{
    private readonly ProjectCleanerService _service = new();
    private readonly MainViewModel _vm;
    private string _root = string.Empty;
    private IReadOnlyList<CleanerCandidate> _candidates = Array.Empty<CleanerCandidate>();

    public CleanerView(MainViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        Loaded += async (_, _) => await ScanAsync();
    }

    private async Task ScanAsync()
    {
        try
        {
            RootText.Text = "Сканирование…";
            StatusText.Text = "Поиск только безопасных производных файлов…";
            ModeText.Text = "SAFE";
            _root = _service.FindProjectRoot();
            var items = await _service.ScanAsync(_root, deep: false);
            _candidates = items;
            CleanerGrid.ItemsSource = items;
            CountText.Text = items.Count.ToString("N0");
            SizeText.Text = FormatBytes(items.Sum(x => x.Bytes));
            RootText.Text = _root;
            StatusText.Text = items.Count == 0 ? "Нечего очищать · проект уже чист" : "Найдены производные файлы · исходные данные не затрагиваются";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Ошибка сканирования: {ex.Message}";
        }
    }

    private async void Scan_Click(object sender, RoutedEventArgs e) => await ScanAsync();

    private async void CleanSafe_Click(object sender, RoutedEventArgs e)
    {
        if (_candidates.Count == 0)
        {
            await ScanAsync();
            if (_candidates.Count == 0) return;
        }

        var answer = MessageBox.Show(
            $"Удалить {_candidates.Count:N0} безопасных кандидатов ({FormatBytes(_candidates.Sum(x => x.Bytes))})?\n\nИсходники, DB, PCAP, tests, rules и .git защищены.",
            "NEXARIS · SAFE CLEAN",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (answer != MessageBoxResult.Yes) return;

        try
        {
            StatusText.Text = "Очистка…";
            var removed = await _service.DeleteAsync(_root, _candidates);
            StatusText.Text = $"Удалено: {removed:N0}. Повторное сканирование…";
            await ScanAsync();
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Ошибка очистки: {ex.Message}";
        }
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes:N0} B";
        if (bytes < 1024L * 1024) return $"{bytes / 1024d:N1} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024d * 1024d):N1} MB";
        return $"{bytes / (1024d * 1024d * 1024d):N2} GB";
    }
}
