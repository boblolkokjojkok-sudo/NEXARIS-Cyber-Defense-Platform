using System.Diagnostics;
using System.IO;
using System.Net.Http;

namespace NEXARIS.Desktop.Services;

public sealed class PythonApiHost : IDisposable
{
    private Process? _process;
    private bool _owned;
    public string LastError { get; private set; } = "";

    public bool IsOwnedProcess => _owned && _process is { HasExited: false };

    public async Task<bool> EnsureStartedAsync(CancellationToken cancellationToken = default)
    {
        LastError = "";
        if (IsOwnedProcess) return true;

        // Reuse an already-running local API instead of spawning a second
        // Python process that may fail to bind localhost:8765.
        try
        {
            using var probe = new HttpClient { Timeout = TimeSpan.FromMilliseconds(350) };
            using var response = await probe.GetAsync("http://127.0.0.1:8765/api/v1/health", cancellationToken);
            if (response.IsSuccessStatusCode)
            {
                _owned = false;
                return true;
            }
        }
        catch { }

        var root = FindProjectRoot();
        var venvPython = Path.Combine(root, ".venv", "Scripts", "python.exe");
        ProcessStartInfo? psi = null;

        if (File.Exists(venvPython))
        {
            psi = new ProcessStartInfo(venvPython, "main.py --soc") { WorkingDirectory = root };
        }
        else
        {
            var py = FindOnPath("py.exe") ?? FindOnPath("py");
            if (py is null)
            {
                LastError = "Python 3.13 / py.exe not found";
                return false;
            }
            psi = new ProcessStartInfo(py, "-3.13 main.py --soc") { WorkingDirectory = root };
        }

        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;
        psi.Environment["PYTHONUNBUFFERED"] = "1";

        try
        {
            _process = Process.Start(psi);
            if (_process is null)
            {
                LastError = "Не удалось запустить Python API";
                return false;
            }
            _owned = true;
            _ = DrainAsync(_process.StandardOutput);
            _ = DrainAsync(_process.StandardError);
            return true;
        }
        catch (Exception ex)
        {
            LastError = ex.GetType().Name + ": " + ex.Message;
            return false;
        }
    }

    private static async Task DrainAsync(StreamReader reader)
    {
        try { while (await reader.ReadLineAsync() is not null) { } }
        catch { }
    }

    public void Dispose()
    {
        if (!_owned || _process is null) return;
        try
        {
            if (!_process.HasExited) _process.Kill(entireProcessTree: true);
        }
        catch { }
        _process.Dispose();
        _process = null;
        _owned = false;
    }

    private static string FindProjectRoot()
    {
        var current = AppContext.BaseDirectory;
        var dir = new DirectoryInfo(current);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "main.py"))) return dir.FullName;
            dir = dir.Parent;
        }
        return Directory.GetCurrentDirectory();
    }

    private static string? FindOnPath(string name)
    {
        var path = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var entry in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(entry.Trim('"'), name);
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }
}
