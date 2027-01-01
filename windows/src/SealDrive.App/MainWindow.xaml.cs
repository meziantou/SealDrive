using SealDrive.App.Pages;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace SealDrive.App;

public sealed partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        AppWindow.SetIcon(App.IconPath);
        AppWindow.Resize(new global::Windows.Graphics.SizeInt32(1100, 720));
        AppWindow.Closing += OnClosing;
        Nav.SelectedItem = VaultsItem;
    }

    public void Minimize() => (AppWindow.Presenter as OverlappedPresenter)?.Minimize();

    public void Restore()
    {
        if (AppWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized } presenter)
        {
            presenter.Restore();
        }
    }

    public void OpenVault(string vaultId) => ContentFrame.Navigate(typeof(VaultPage), vaultId);

    private void OnClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        // Unlocked vaults stay in File Explorer: the app keeps running, and its taskbar button shows it. "Quit" stops it.
        if (App.Current?.KeepRunningWhenWindowCloses == true)
        {
            args.Cancel = true;
            Minimize();
        }
        else if (App.Current is { } app)
        {
            args.Cancel = true;
            _ = app.QuitAsync();
        }
    }

    private void OnSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.IsSettingsSelected)
        {
            if (ContentFrame.Content is not SettingsPage)
            {
                ContentFrame.Navigate(typeof(SettingsPage));
            }
        }
        else if (ReferenceEquals(args.SelectedItem, VaultsItem) && ContentFrame.Content is not VaultsPage)
        {
            ContentFrame.Navigate(typeof(VaultsPage));
        }
    }

    private void OnItemInvoked(NavigationView sender, NavigationViewItemInvokedEventArgs args)
    {
        if (ReferenceEquals(args.InvokedItemContainer, LockAllItem))
        {
            _ = App.Current?.LockAllAsync();
        }
        else if (ReferenceEquals(args.InvokedItemContainer, QuitItem))
        {
            _ = App.Current?.QuitAsync();
        }
    }

    private void OnNavigated(object sender, NavigationEventArgs e)
    {
        Nav.SelectedItem = e.SourcePageType == typeof(SettingsPage) ? Nav.SettingsItem : VaultsItem;
    }

    private void OnBackRequested(NavigationView sender, NavigationViewBackRequestedEventArgs args)
    {
        if (ContentFrame.CanGoBack)
        {
            ContentFrame.GoBack();
        }
    }
}
