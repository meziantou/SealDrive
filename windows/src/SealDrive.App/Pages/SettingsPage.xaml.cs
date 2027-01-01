using System.Reflection;
using SealDrive.Kit;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace SealDrive.App.Pages;

public sealed partial class SettingsPage : Page
{
    private readonly bool _loading;

    public SettingsPage()
    {
        InitializeComponent();
        _loading = true;
        var s = App.Current!.Settings;
        StartAtLogin.IsOn = AppSettings.StartAtLogin;
        LockOnSessionLock.IsOn = s.LockOnSessionLock;
        LockOnSleep.IsOn = s.LockOnSleep;
        IdleMinutes.Value = s.AutoLockIdleMinutes;
        Maintenance.IsOn = s.BackgroundMaintenance;
        About.Text = $"SealDrive {Assembly.GetExecutingAssembly().GetName().Version?.ToString(3)} · core {Connection.CoreVersion} · {System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}\nApp data: {SealDrive.Windows.AppPaths.Default.Root}";
        _loading = false;
    }

    private void OnChanged(object sender, RoutedEventArgs e) => Save();

    private void OnIdleChanged(NumberBox sender, NumberBoxValueChangedEventArgs args) => Save();

    private void Save()
    {
        if (_loading)
        {
            return;
        }

        if (AppSettings.StartAtLogin != StartAtLogin.IsOn)
        {
            AppSettings.StartAtLogin = StartAtLogin.IsOn;
        }

        var app = App.Current!;
        app.SaveSettings(app.Settings with
        {
            LockOnSessionLock = LockOnSessionLock.IsOn,
            LockOnSleep = LockOnSleep.IsOn,
            AutoLockIdleMinutes = double.IsNaN(IdleMinutes.Value) ? 0 : (int)IdleMinutes.Value,
            BackgroundMaintenance = Maintenance.IsOn,
        });
    }
}
