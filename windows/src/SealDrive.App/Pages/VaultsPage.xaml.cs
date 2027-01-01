using SealDrive.Kit;
using SealDrive.Windows;
using SealDrive.Windows.CloudFiles;
using SealDrive.Windows.Hello;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace SealDrive.App.Pages;

public sealed class VaultRow(RegisteredVault info, bool unlocked, IReadOnlyList<KeptFile> kept)
{
    public string VaultId => info.VaultId;

    public string Title => info.Title;

    public string Location => info.Storage switch
    {
        FolderStorage f => f.Path,
        _ => "",
    };

    public string Glyph => unlocked ? "" : ""; // Unlock / Lock

    /// <summary>Decrypted files are still on this PC although the vault is locked.</summary>
    public string Warning => kept.Count == 0 ? "" : KeptFiles.Describe(kept);

    public string WarningDetails => string.Join(Environment.NewLine, kept.Take(20).Select(f => f.Path));

    public Visibility WarningVisibility => kept.Count == 0 ? Visibility.Collapsed : Visibility.Visible;

    public Visibility LockedVisibility => unlocked ? Visibility.Collapsed : Visibility.Visible;

    public Visibility UnlockedVisibility => unlocked ? Visibility.Visible : Visibility.Collapsed;
}

public sealed partial class VaultsPage : Page
{
    private static VaultManager Manager => App.Current!.Manager;

    public VaultsPage()
    {
        InitializeComponent();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        Manager.Changed += OnChanged;
        ListProblem.Message = Manager.Registry.Problem ?? "";
        ListProblem.Visibility = Manager.Registry.Problem is null ? Visibility.Collapsed : Visibility.Visible;
        Refresh();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e) => Manager.Changed -= OnChanged;

    private void OnChanged(string vaultId) => App.Current!.OnUi(Refresh);

    private void Refresh()
    {
        var rows = Manager.Registry.Vaults.OrderBy(v => v.Title, StringComparer.CurrentCultureIgnoreCase).Select(v => new VaultRow(v, Manager.IsUnlocked(v.VaultId), Manager.KeptFiles(v.VaultId))).ToList();
        List.ItemsSource = rows;
        Empty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static string Id(object sender) => (string)((FrameworkElement)sender).Tag;

    private void OnItemClick(object sender, ItemClickEventArgs e)
    {
        var row = (VaultRow)e.ClickedItem;
        if (Manager.IsUnlocked(row.VaultId))
        {
            App.Current!.Window?.OpenVault(row.VaultId);
        }
        else
        {
            _ = UnlockAsync(row.VaultId);
        }
    }

    private void OnUnlock(object sender, RoutedEventArgs e) => _ = UnlockAsync(Id(sender));

    private void OnExplorer(object sender, RoutedEventArgs e)
    {
        if (Manager.Registry.Find(Id(sender)) is { } v)
        {
            Shell.OpenFolder(v.SyncRoot);
        }
    }

    private async void OnLock(object sender, RoutedEventArgs e)
    {
        try
        {
            await Manager.LockAsync(Id(sender));
        }
        catch (Exception ex)
        {
            await Dialogs.ErrorAsync(XamlRoot, "Couldn't lock the vault", ex);
        }
    }

    private async void OnRemove(object sender, RoutedEventArgs e)
    {
        var v = Manager.Registry.Find(Id(sender));
        if (v is null)
        {
            return;
        }

        var deleteFolder = new CheckBox { Content = $"Also delete the folder {v.SyncRoot}" };
        var panel = new StackPanel { Spacing = 12 };
        panel.Children.Add(new TextBlock
        {
            Text = $"\"{v.Title}\" will be locked and removed from this PC. The vault itself and its files are not deleted: you can add it again later.",
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(deleteFolder);
        var d = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Remove vault from this PC?",
            Content = panel,
            PrimaryButtonText = "Remove",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
        };
        if (await d.ShowAsync() != ContentDialogResult.Primary)
        {
            return;
        }

        try
        {
            try
            {
                await Manager.RemoveAsync(v.VaultId, deleteFolder.IsChecked == true);
            }
            catch (SavesPendingException pending)
            {
                if (await Dialogs.ConfirmAsync(XamlRoot, "Lose the saves not in the vault yet?", pending.Message + " Remove it anyway only if the vault can't be unlocked anymore.", "Remove anyway"))
                {
                    await Manager.RemoveAsync(v.VaultId, deleteFolder.IsChecked == true, discardPendingSaves: true);
                }
            }
        }
        catch (Exception ex)
        {
            await Dialogs.ErrorAsync(XamlRoot, "Couldn't remove the vault", ex);
        }
    }

    /// <summary>Asks for the vault's password or recovery phrase (or Windows Hello) and unlocks it.</summary>
    private async Task UnlockAsync(string vaultId)
    {
        var v = Manager.Registry.Find(vaultId);
        if (v is null || Manager.IsUnlocked(vaultId))
        {
            return;
        }

        if (v.RememberedWithHello)
        {
            try
            {
                await Manager.UnlockWithHelloAsync(vaultId);
                return;
            }
            catch (HelloException ex) when (ex.Status == global::Windows.Security.Credentials.KeyCredentialStatus.UserCanceled)
            {
                // Fall back to the password.
            }
            catch (Exception ex)
            {
                await Dialogs.ErrorAsync(XamlRoot, "Windows Hello couldn't unlock the vault", ex);
            }
        }

        var credential = new CredentialForm();
        var remember = new CheckBox { Content = "Remember with Windows Hello", Visibility = Visibility.Collapsed };
        var error = new TextBlock { Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["SystemFillColorCriticalBrush"], TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };
        var progress = new ProgressRing { IsActive = false, Width = 20, Height = 20, HorizontalAlignment = HorizontalAlignment.Left };
        var panel = new StackPanel { Spacing = 12, MinWidth = 360 };
        panel.Children.Add(credential.Panel);
        panel.Children.Add(remember);
        panel.Children.Add(error);
        panel.Children.Add(progress);
        if (await WindowsHello.IsAvailableAsync())
        {
            remember.Visibility = Visibility.Visible;
        }

        var d = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = $"Unlock {v.Title}",
            Content = panel,
            PrimaryButtonText = "Unlock",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        d.PrimaryButtonClick += async (_, args) =>
        {
            // Keep the dialog open until the vault is unlocked, to show errors in place.
            args.Cancel = true;
            var deferral = args.GetDeferral();
            d.IsPrimaryButtonEnabled = false;
            progress.IsActive = true;
            error.Visibility = Visibility.Collapsed;
            try
            {
                await Manager.UnlockAsync(vaultId, credential.Credential, remember.IsChecked == true);
                d.Hide();
            }
            catch (Exception ex)
            {
                error.Text = ex is SealDriveException c ? Dialogs.Describe(c) : ex.Message;
                error.Visibility = Visibility.Visible;
            }
            finally
            {
                progress.IsActive = false;
                d.IsPrimaryButtonEnabled = true;
                deferral.Complete();
            }
        };
        await d.ShowAsync();
    }

    private async void OnCreate(object sender, RoutedEventArgs e)
    {
        var form = new StorageForm(App.Current!.Window!);
        var name = new TextBox { Header = "Vault name", PlaceholderText = "Family photos" };
        var password = new NewPasswordForm();
        var recovery = new CheckBox { Content = "Create a recovery phrase (recommended)", IsChecked = true };
        var label = new TextBox
        {
            Header = "Public label (optional)",
            PlaceholderText = "Shown before unlocking. Not encrypted: visible to the storage provider.",
        };
        var error = new TextBlock { Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["SystemFillColorCriticalBrush"], TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 12, MinWidth = 420 };
        panel.Children.Add(name);
        panel.Children.Add(form.Panel);
        panel.Children.Add(password.Panel);
        panel.Children.Add(recovery);
        panel.Children.Add(label);
        panel.Children.Add(error);
        var d = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Create a vault",
            Content = new ScrollViewer { Content = panel },
            PrimaryButtonText = "Create",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        CreatedVault? created = null;
        // Closed during the creation, the vault would still be created, and its recovery phrase never shown.
        var creating = false;
        d.Closing += (_, args) => args.Cancel = creating;
        d.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            var deferral = args.GetDeferral();
            error.Visibility = Visibility.Collapsed;
            string? problem = name.Text.Trim().Length == 0 ? "Enter a name."
                : password.Validate() ?? form.Validate();
            if (problem is not null)
            {
                error.Text = problem;
                error.Visibility = Visibility.Visible;
                deferral.Complete();
                return;
            }

            d.IsPrimaryButtonEnabled = false;
            creating = true;
            d.CloseButtonText = "";
            d.Title = "Creating the vault…";
            try
            {
                created = await Manager.CreateAsync(form.Storage, name.Text.Trim(), password.Password, recovery.IsChecked == true, label.Text.Trim() is { Length: > 0 } l ? l : null);
                creating = false;
                d.Hide();
            }
            catch (Exception ex)
            {
                error.Text = ex is SealDriveException c ? Dialogs.Describe(c) : ex.Message;
                error.Visibility = Visibility.Visible;
            }
            finally
            {
                creating = false;
                d.CloseButtonText = "Cancel";
                d.Title = "Create a vault";
                d.IsPrimaryButtonEnabled = true;
                deferral.Complete();
            }
        };
        await d.ShowAsync();
        if (created?.RecoveryPhrase is { } phrase)
        {
            await Dialogs.ShowRecoveryPhraseAsync(XamlRoot, phrase);
        }

        if (created?.Problem is { } failed)
        {
            await Dialogs.ErrorAsync(XamlRoot, "The vault was created, with a problem", new InvalidOperationException(failed));
        }
    }

    private async void OnAdd(object sender, RoutedEventArgs e)
    {
        var form = new StorageForm(App.Current!.Window!);
        // Only asked for a vault that lost its sealdrive.json.
        var credential = new CredentialForm();
        credential.Panel.Visibility = Visibility.Collapsed;
        var error = new TextBlock { Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["SystemFillColorCriticalBrush"], TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 12, MinWidth = 420 };
        panel.Children.Add(form.Panel);
        panel.Children.Add(credential.Panel);
        panel.Children.Add(error);
        var d = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Add an existing vault",
            Content = panel,
            PrimaryButtonText = "Add",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        string? added = null;
        d.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            var deferral = args.GetDeferral();
            error.Visibility = Visibility.Collapsed;
            if (form.Validate() is { } problem)
            {
                error.Text = problem;
                error.Visibility = Visibility.Visible;
                deferral.Complete();
                return;
            }

            d.IsPrimaryButtonEnabled = false;
            try
            {
                var given = credential.Panel.Visibility == Visibility.Visible ? credential.Credential : null;
                added = (await Manager.AddAsync(form.Storage, credential: given)).VaultId;
                if (given is not null)
                {
                    // Writes the file again.
                    await Manager.UnlockAsync(added, given);
                }

                d.Hide();
            }
            catch (Exception ex)
            {
                if (ex is UnidentifiedVaultException)
                {
                    credential.Panel.Visibility = Visibility.Visible;
                }

                error.Text = ex is SealDriveException c ? Dialogs.Describe(c) : ex.Message;
                error.Visibility = Visibility.Visible;
            }
            finally
            {
                d.IsPrimaryButtonEnabled = true;
                deferral.Complete();
            }
        };
        await d.ShowAsync();
        if (added is not null)
        {
            await UnlockAsync(added);
        }
    }
}

/// <summary>Asks for the password of a vault, or its recovery phrase.</summary>
internal sealed class CredentialForm
{
    private readonly PasswordBox _password = new() { Header = "Password" };
    private readonly TextBox _phrase = new() { Header = "Recovery phrase (24 words)", AcceptsReturn = false, Visibility = Visibility.Collapsed, TextWrapping = TextWrapping.Wrap };

    public CredentialForm()
    {
        var usePhrase = new HyperlinkButton { Content = "Use the recovery phrase instead", Padding = new Thickness(0) };
        usePhrase.Click += (_, _) =>
        {
            var showPhrase = _phrase.Visibility == Visibility.Collapsed;
            _phrase.Visibility = showPhrase ? Visibility.Visible : Visibility.Collapsed;
            _password.Visibility = showPhrase ? Visibility.Collapsed : Visibility.Visible;
            usePhrase.Content = showPhrase ? "Use the password instead" : "Use the recovery phrase instead";
        };
        Panel = new StackPanel { Spacing = 12 };
        Panel.Children.Add(_password);
        Panel.Children.Add(_phrase);
        Panel.Children.Add(usePhrase);
    }

    public StackPanel Panel { get; }

    public Credential Credential => _phrase.Visibility == Visibility.Visible
        ? new Credential.RecoveryKey(string.Join(' ', _phrase.Text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)))
        : new Credential.Password(_password.Password);
}

/// <summary>The folder where a vault is stored.</summary>
internal sealed class StorageForm
{
    private readonly TextBox _folder = new() { PlaceholderText = "A folder, for example in OneDrive", MinWidth = 300 };

    public StorageForm(Window window)
    {
        var browse = new Button { Content = "Browse…" };
        browse.Click += async (_, _) =>
        {
            if (await Dialogs.PickFolderAsync(window) is { } path)
            {
                _folder.Text = path;
            }
        };
        Panel = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        Panel.Children.Add(_folder);
        Panel.Children.Add(browse);
    }

    public StackPanel Panel { get; }

    public Storage Storage => new FolderStorage(_folder.Text.Trim());

    public string? Validate() => _folder.Text.Trim() is { Length: > 0 } f && Path.IsPathFullyQualified(f) ? null : "Choose the folder that holds the vault.";
}
