using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace SealDrive.App;

/// <summary>The app's general settings (spec 16 §6), in <c>%LOCALAPPDATA%\SealDrive\settings.json</c>.</summary>
public sealed record AppSettings
{
    /// <summary>Lock every vault after this many minutes without keyboard or mouse input; 0 = never.</summary>
    public int AutoLockIdleMinutes { get; init; } = 30;

    public bool LockOnSessionLock { get; init; } = true;

    public bool LockOnSleep { get; init; } = true;

    /// <summary>Run maintenance in the background (on AC power, at most once a day per vault).</summary>
    public bool BackgroundMaintenance { get; init; } = true;

    /// <summary>When background maintenance last ran, per vault.</summary>
    public Dictionary<string, DateTimeOffset> LastMaintenance { get; init; } = [];

    /// <summary>The user closed the recommendation to encrypt the drive of the vault folders (spec 16 §5.5).</summary>
    public bool DriveEncryptionAdviceDismissed { get; init; }

    private static string FilePath(SealDrive.Windows.AppPaths paths) => Path.Combine(paths.Root, "settings.json");

    public static AppSettings Load(SealDrive.Windows.AppPaths paths)
    {
        try
        {
            return JsonSerializer.Deserialize(File.ReadAllBytes(FilePath(paths)), AppSettingsJsonContext.Default.AppSettings) ?? new();
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException)
        {
            return new();
        }
    }

    public void Save(SealDrive.Windows.AppPaths paths)
    {
        Directory.CreateDirectory(paths.Root);
        var tmp = FilePath(paths) + ".tmp";
        File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(this, AppSettingsJsonContext.Default.AppSettings));
        File.Move(tmp, FilePath(paths), overwrite: true);
    }

    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    /// <summary>Start the app (minimized) when the user signs in.</summary>
    public static bool StartAtLogin
    {
        get
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKey);
            return key?.GetValue("SealDrive") is string;
        }
        set
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunKey);
            if (value)
            {
                key.SetValue("SealDrive", $"\"{Environment.ProcessPath}\" --background");
            }
            else
            {
                key.DeleteValue("SealDrive", throwOnMissingValue: false);
            }
        }
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower)]
[JsonSerializable(typeof(AppSettings))]
internal sealed partial class AppSettingsJsonContext : JsonSerializerContext;
