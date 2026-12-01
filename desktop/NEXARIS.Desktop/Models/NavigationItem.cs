using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace NEXARIS.Desktop.Models;

public sealed class NavigationItem : INotifyPropertyChanged
{
    private bool _isSelected;

    public NavigationItem(string id, string title, string endpoint)
    {
        Id = id;
        Title = title;
        Endpoint = endpoint;
    }

    public string Id { get; }
    public string Title { get; }
    public string Endpoint { get; }
    public bool IsSelected { get => _isSelected; set { if (_isSelected == value) return; _isSelected = value; OnPropertyChanged(); } }

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
