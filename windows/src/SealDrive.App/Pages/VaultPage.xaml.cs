using System.Collections.ObjectModel;
using SealDrive.Kit;
using SealDrive.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using Windows.System;

namespace SealDrive.App.Pages;

public sealed class FileRow(NodeInfo node, string? path = null)
{
    public NodeInfo Node { get; } = node;

    /// <summary>All that the row shows: two rows with the same key look the same.</summary>
    public (NodeInfo Node, string? Path) Key => (Node, path);

    public string Name => path ?? Node.Name;

    public string Glyph => Node.IsFolder ? "" : "";

    public string Modified => Format.Date(Node.ModifiedMs);

    public string SizeText => Node.IsFolder ? "" : Format.Size(Node.Size);

    public string Badge =>
        Node.Flags.HasFlag(NodeConditions.VersionConflict) ? "Conflict: see versions"
        : Node.Flags.HasFlag(NodeConditions.NameConflict) ? "Same name on another device"
        : Node.Flags.HasFlag(NodeConditions.Resurrected) ? "Restored: edited on another device"
        : Node.Flags.HasFlag(NodeConditions.Recovered) ? "Recovered"
        : "";
}

public sealed class TrashRow(TrashItem item)
{
    public TrashItem Item { get; } = item;

    public string Name => Item.Name;

    public string From => "From " + (Item.OriginalPath.Length == 0 ? "/" : Item.OriginalPath);

    public string Glyph => Item.IsFolder ? "" : "";

    public string Deleted => Format.Date(Item.TrashedMs);

    public string SizeText => Item.IsFolder ? $"{Item.ItemCount} items" : Format.Size(Item.SizeEstimate);
}

/// <summary>An unlocked vault: its files, recycle bin and settings.</summary>
public sealed partial class VaultPage : Page
{
    private readonly List<(string Id, string Name)> _path = [];
    private string _vaultId = "";
    private UnlockedVault _vault = null!;
    private bool _searching;

    // The change counter of the vault when the files, and the recycle bin, were last loaded.
    private ulong? _filesCounter;
    private ulong? _trashCounter;

    public VaultPage()
    {
        InitializeComponent();
    }

    private static VaultManager Manager => App.Current!.Manager;

    private Vault Vault => _vault.Vault;

    private string Folder => _path.Count == 0 ? "" : _path[^1].Id;

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        _vaultId = (string)e.Parameter;
        if (Manager.Unlocked(_vaultId) is not { } u)
        {
            Frame.GoBack();
            return;
        }

        _vault = u;
        Title.Text = u.Info.Title;
        Manager.Changed += OnManagerChanged;
        u.Provider.CycleCompleted += OnCycle;
        u.Provider.SyncProblemChanged += OnSyncProblem;
        ShowWarnings();
        _ = LoadFolderAsync();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        Manager.Changed -= OnManagerChanged;
        if (_vault is not null)
        {
            _vault.Provider.CycleCompleted -= OnCycle;
            _vault.Provider.SyncProblemChanged -= OnSyncProblem;
        }
    }

    private void OnManagerChanged(string vaultId)
    {
        if (vaultId == _vaultId && !Manager.IsUnlocked(_vaultId))
        {
            App.Current!.OnUi(() =>
            {
                if (ReferenceEquals(Frame.Content, this) && Frame.CanGoBack)
                {
                    Frame.GoBack();
                }
            });
        }
    }

    private void OnSyncProblem() => App.Current!.OnUi(ShowWarnings);

    private void OnCycle() => App.Current!.OnUi(() =>
    {
        ShowWarnings();
        _ = RefreshAsync();
    });

    /// <summary>
    /// Shows the changes from other devices or from File Explorer in the visible list. Most cycles bring none: the list is
    /// left alone then.
    /// </summary>
    private async Task RefreshAsync()
    {
        var counter = await Vault.ChangeCounterAsync();
        if (Tabs.SelectedIndex == 0 && !_searching && counter != _filesCounter)
        {
            await LoadFolderAsync(keepSelection: true);
        }
        else if (Tabs.SelectedIndex == 1 && counter != _trashCounter)
        {
            await LoadTrashAsync();
        }
    }

    private void ShowWarnings()
    {
        var sync = _vault.Provider.LastSync;
        KeysChanged.IsOpen = sync?.NeedsReunlock == true;
        UpdateNeeded.IsOpen = sync?.NeedsUpdate == true;
        RolledBack.IsOpen = sync?.RollbackSuspected == true;
        MarkerMissing.IsOpen = sync?.MarkerMissing == true;
        EncryptDrive.IsOpen = !App.Current!.Settings.DriveEncryptionAdviceDismissed;
        var problem = _vault.Provider.SyncProblem;
        SyncFailing.IsOpen = problem is not null;
        SyncFailing.Message = problem is null ? "" : $"What you change in its folder is only on this PC. SealDrive keeps trying. {Dialogs.Describe(problem.Error)}";
        var maintenance = App.Current!.MaintenanceProblem(_vaultId);
        MaintenanceFailed.IsOpen = maintenance is not null;
        MaintenanceFailed.Message = maintenance ?? "";
        var failing = _vault.Provider.UploadProblems;
        UploadsFailing.IsOpen = failing.Count > 0;
        List<string> lines = ["They are only on this PC. SealDrive keeps trying."];
        lines.AddRange(failing.Take(5).Select(p => $"{Path.GetRelativePath(_vault.Provider.RootDirectory, p.Path)}: {p.Message}"));
        if (failing.Count > 5)
        {
            lines.Add($"and {failing.Count - 5} more");
        }

        UploadsFailing.Message = string.Join(Environment.NewLine, lines);
        SavesPending.IsOpen = sync is { RecoveryPending: > 0 } or { RecoveryError: not null };
        SavesPending.Message = $"{sync?.RecoveryPending} save(s) pending on this PC. Keep the source files and local app data. Restore missing objects from backup; sync will retry. {sync?.RecoveryError}";
        PartialView.IsOpen = sync is { PendingTxns: > 0 } or { UnreadableLogs: > 0 } or { UnreadableCheckpoints: > 0 };
        ClockWarning.IsOpen = sync is { MaintenanceDeferred: true } or { ClockSkewDevices.Count: > 0 };
        ClockWarning.Message = sync?.MaintenanceDeferred == true
            ? "Automatic deletion is paused: this PC was away for a long time, or a device had a wrong date. It resumes by itself after two weeks, or now if the date of this PC is right."
            : "Some changes are dated in the future.";
        ConfirmDate.Visibility = sync?.MaintenanceDeferred == true ? Visibility.Visible : Visibility.Collapsed;
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822", Justification = "The code generated from the XAML calls it on the instance.")]
    private void OnEncryptDriveClosed(InfoBar sender, object args) =>
        App.Current!.SaveSettings(App.Current.Settings with { DriveEncryptionAdviceDismissed = true });

    private async void OnConfirmDate(object sender, RoutedEventArgs e)
    {
        if (await Dialogs.ConfirmAsync(XamlRoot, $"Is today {DateTime.Now:D}?", "Items that are in the recycle bin for too long, and versions over the limits of this vault, are then deleted for good. With a wrong date, that would be too early.", "Yes, resume the deletions"))
        {
            await RunAsync("Couldn't resume the automatic deletions", async () =>
            {
                await Vault.ConfirmDateAsync();
                await _vault.Provider.SyncNowAsync();
            });
        }
    }

    private async void OnAcceptRollback(object sender, RoutedEventArgs e)
    {
        if (await Dialogs.ConfirmAsync(XamlRoot, "Use the vault as it is now?", "Changes made after this state are lost if they don't come back. If your sync service is still working, cancel and wait for it instead.", "Use this state"))
        {
            await RunAsync("Couldn't accept the current state", async () =>
            {
                await Vault.AcceptRollbackAsync();
                await _vault.Provider.SyncNowAsync();
            });
        }
    }

    private async Task RunAsync(string failure, Func<Task> action)
    {
        Busy.Visibility = Visibility.Visible;
        try
        {
            await App.Current!.WorkAsync(action);
        }
        catch (Exception e)
        {
            await Dialogs.ErrorAsync(XamlRoot, failure, e);
        }
        finally
        {
            Busy.Visibility = Visibility.Collapsed;
        }
    }

    // ---- Files ----

    private async Task LoadFolderAsync(bool keepSelection = false)
    {
        var folder = Folder;
        List<NodeInfo> nodes;
        // Before the list: a change made in between is then loaded at the next cycle.
        var counter = await Vault.ChangeCounterAsync();
        try
        {
            nodes = await Vault.ListAsync(folder);
        }
        catch (SealDriveException e) when (e.Code == "NotFound")
        {
            // The folder was deleted or moved away on another device.
            if (folder != Folder)
            {
                return;
            }

            _path.Clear();
            folder = "";
            nodes = await Vault.ListAsync("");
        }

        // The user went to another folder, or searched, while this one was loading.
        if (folder != Folder || (keepSelection && _searching))
        {
            return;
        }

        var rows = nodes.OrderByDescending(n => n.IsFolder).ThenBy(n => n.Name, StringComparer.CurrentCultureIgnoreCase).Select(n => new FileRow(n)).ToList();
        Show(Files, rows, r => r.Key, r => r.Node.Id, keepSelection);
        _filesCounter = counter;
        Breadcrumb.ItemsSource = new[] { _vault.Info.Title }.Concat(_path.Select(p => p.Name)).ToList();
    }

    /// <summary>
    /// Shows <paramref name="rows"/> in a list. With <paramref name="keep"/>, only the rows that differ are changed, so that
    /// it keeps its scroll position, and the same items stay selected.
    /// </summary>
    private static void Show<T, TKey>(ListView list, List<T> rows, Func<T, TKey> key, Func<T, string> id, bool keep)
        where T : class
    {
        var selected = keep ? list.SelectedItems.Cast<T>().Select(id).ToHashSet() : [];
        if (!keep || list.ItemsSource is not ObservableCollection<T> shown || !ListUpdate.TryApply(shown, rows, key, maxChanges: 200))
        {
            shown = new ObservableCollection<T>(rows);
            list.ItemsSource = shown;
        }

        // Those that were replaced by a newer row are not selected any more.
        var still = list.SelectedItems.Cast<T>().Select(id).ToHashSet();
        foreach (var row in shown.Where(r => selected.Contains(id(r)) && !still.Contains(id(r))))
        {
            list.SelectedItems.Add(row);
        }
    }

    private List<NodeInfo> Selected() => [.. Files.SelectedItems.Cast<FileRow>().Select(r => r.Node)];

    private async Task OpenFolderAsync(NodeInfo folder)
    {
        if (_searching)
        {
            // From a search result: go to the folder's real location.
            _path.Clear();
            var path = await Vault.PathOfAsync(folder.Id) ?? "";
            var id = "";
            foreach (var part in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
            {
                id = await Vault.ResolvePathAsync("/" + string.Join('/', _path.Select(p => p.Name).Append(part)));
                _path.Add((id, part));
            }

            ClearSearch();
        }
        else
        {
            _path.Add((folder.Id, folder.Name));
        }

        await LoadFolderAsync();
    }

    private void ClearSearch()
    {
        _searching = false;
        Search.Text = "";
    }

    private void OnOpen(object sender, DoubleTappedRoutedEventArgs e) => OpenSelected();

    private void OpenSelected()
    {
        if (Files.SelectedItem is not FileRow row)
        {
            return;
        }

        if (row.Node.IsFolder)
        {
            _ = RunAsync("Couldn't open the folder", () => OpenFolderAsync(row.Node));
        }
        else
        {
            // Opened through the vault's File Explorer folder: decrypted on demand, edits sync back as new versions.
            _ = RunAsync("Couldn't open the file", async () =>
            {
                Shell.Open(await _vault.Provider.LocalPathAsync(row.Node.Id));
            });
        }
    }

    private void OnFilesKeyDown(object sender, KeyRoutedEventArgs e)
    {
        switch (e.Key)
        {
            case VirtualKey.Enter:
                OpenSelected();
                break;
            case VirtualKey.Delete:
                OnDelete(sender, e);
                break;
            case VirtualKey.F2:
                OnRename(sender, e);
                break;
            case VirtualKey.Back:
                OnUp(sender, e);
                break;
            default:
                return;
        }

        e.Handled = true;
    }

    private void OnUp(object sender, RoutedEventArgs e)
    {
        if (_searching)
        {
            ClearSearch();
        }
        else if (_path.Count > 0)
        {
            _path.RemoveAt(_path.Count - 1);
        }

        _ = LoadFolderAsync();
    }

    private void OnBreadcrumb(BreadcrumbBar sender, BreadcrumbBarItemClickedEventArgs args)
    {
        ClearSearch();
        _path.RemoveRange(args.Index, _path.Count - args.Index);
        _ = LoadFolderAsync();
    }

    private void OnSearchTextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
    {
        if (args.Reason == AutoSuggestionBoxTextChangeReason.UserInput && sender.Text.Length == 0 && _searching)
        {
            _searching = false;
            _ = LoadFolderAsync();
        }
    }

    private void OnSearch(AutoSuggestBox sender, AutoSuggestBoxQuerySubmittedEventArgs args) => _ = RunAsync("Search failed", async () =>
    {
        if (args.QueryText.Trim().Length == 0)
        {
            ClearSearch();
            await LoadFolderAsync();
            return;
        }

        var results = await Vault.SearchAsync(args.QueryText.Trim());
        _searching = true;
        Files.ItemsSource = results.Select(r => new FileRow(r.Node, r.Path)).ToList();
        Breadcrumb.ItemsSource = new[] { _vault.Info.Title, $"Search: {args.QueryText.Trim()} ({results.Count})" };
    });

    private async void OnNewFolder(object sender, RoutedEventArgs e)
    {
        if (await Dialogs.PromptAsync(XamlRoot, "New folder", "Name", "New folder", "Create") is { } name)
        {
            await RunAsync("Couldn't create the folder", async () =>
            {
                await Vault.CreateFolderAsync(Folder, name);
                await LoadFolderAsync();
            });
        }
    }

    private async void OnAddFiles(object sender, RoutedEventArgs e)
    {
        var files = await Dialogs.PickFilesAsync(App.Current!.Window!);
        if (files.Count == 0)
        {
            return;
        }

        var folder = Folder;
        await RunAsync("Couldn't add every file", async () =>
        {
            var result = await Transfers.ImportAsync(Vault, files, folder);
            await LoadFolderAsync();
            result.ThrowIfIncomplete();
        });
    }

    private async void OnAddFolder(object sender, RoutedEventArgs e)
    {
        if (await Dialogs.PickFolderAsync(App.Current!.Window!) is not { } source)
        {
            return;
        }

        var folder = Folder;
        await RunAsync("Couldn't add the whole folder", async () =>
        {
            var result = await Transfers.ImportAsync(Vault, new[] { source }, folder);
            await LoadFolderAsync();
            result.ThrowIfIncomplete();
        });
    }

    private async void OnExport(object sender, RoutedEventArgs e)
    {
        var selected = Selected();
        if (selected.Count == 0)
        {
            return;
        }

        // The save dialog needs a file type: files without an extension go through the folder dialog.
        if (selected is [{ IsFolder: false } single] && Path.GetExtension(LocalNames.For(single.Name)).Length > 1)
        {
            if (await Dialogs.PickSaveFileAsync(App.Current!.Window!, LocalNames.For(single.Name)) is { } dest)
            {
                await RunAsync("Couldn't save the file", () => Vault.ExportFileAsync(single.Id, dest));
            }

            return;
        }

        if (await Dialogs.PickFolderAsync(App.Current!.Window!) is not { } target)
        {
            return;
        }

        await RunAsync("Couldn't save every item", async () => (await Transfers.ExportAsync(Vault, selected, target)).ThrowIfIncomplete());
    }

    private async void OnRename(object sender, RoutedEventArgs e)
    {
        if (Selected() is not [var node])
        {
            return;
        }

        if (await Dialogs.PromptAsync(XamlRoot, "Rename", "New name", node.Name, "Rename") is { } name && name != node.Name)
        {
            await RunAsync("Couldn't rename", async () =>
            {
                await Vault.RenameAsync(node.Id, name);
                await LoadFolderAsync();
            });
        }
    }

    private async void OnDelete(object sender, RoutedEventArgs e)
    {
        var selected = Selected();
        if (selected.Count == 0)
        {
            return;
        }

        var what = selected.Count == 1 ? $"\"{selected[0].Name}\"" : $"{selected.Count} items";
        if (await Dialogs.ConfirmAsync(XamlRoot, "Move to the recycle bin?", $"{what} will be moved to the vault's recycle bin. You can restore them from there.", "Delete"))
        {
            await RunAsync("Couldn't delete", async () =>
            {
                await Vault.TrashAsync(selected.Select(n => n.Id));
                await LoadFolderAsync();
            });
        }
    }

    private async void OnSync(object sender, RoutedEventArgs e) => await RunAsync("Sync failed", async () =>
    {
        await _vault.Provider.SyncNowAsync();
        await LoadFolderAsync(keepSelection: true);
    });

    private void OnExplorer(object sender, RoutedEventArgs e) => Shell.OpenFolder(_vault.Info.SyncRoot);

    private async void OnLock(object sender, RoutedEventArgs e) => await RunAsync("Couldn't lock the vault", () => Manager.LockAsync(_vaultId));

    private async void OnVersions(object sender, RoutedEventArgs e)
    {
        if (Selected() is not [{ IsFolder: false } node])
        {
            return;
        }

        try
        {
            // Not with RunAsync: a dialog that stays open is not work in progress, and must not hold the idle lock back.
            await VersionsDialog.ShowAsync(XamlRoot, Vault, node);
        }
        catch (Exception ex)
        {
            await Dialogs.ErrorAsync(XamlRoot, "Couldn't load the versions", ex);
        }

        if (Manager.IsUnlocked(_vaultId))
        {
            await RunAsync("Couldn't refresh the list", () => LoadFolderAsync(keepSelection: true));
        }
    }

    // ---- Recycle bin ----

    private void OnTabChanged(object sender, SelectionChangedEventArgs e)
    {
        switch (Tabs.SelectedIndex)
        {
            case 0:
                if (!_searching)
                {
                    _ = LoadFolderAsync(keepSelection: true);
                }

                break;
            case 1:
                _ = RunAsync("Couldn't load the recycle bin", LoadTrashAsync);
                break;
            case 2:
                _ = RunAsync("Couldn't load the settings", () => VaultSettings.BuildAsync(SettingsPanel, _vault));
                break;
        }
    }

    private async Task LoadTrashAsync()
    {
        var counter = await Vault.ChangeCounterAsync();
        var items = await Vault.ListTrashAsync();
        Show(Trash, items.OrderByDescending(i => i.TrashedMs).Select(i => new TrashRow(i)).ToList(), r => r.Item, r => r.Item.Id, keep: true);
        _trashCounter = counter;
    }

    private List<TrashItem> SelectedTrash() => [.. Trash.SelectedItems.Cast<TrashRow>().Select(r => r.Item)];

    private async void OnRestore(object sender, RoutedEventArgs e)
    {
        var items = SelectedTrash();
        await RunAsync("Couldn't restore", async () =>
        {
            foreach (var i in items)
            {
                await Vault.RestoreAsync(i.Id);
            }

            await LoadTrashAsync();
        });
    }

    private async void OnPurge(object sender, RoutedEventArgs e)
    {
        var items = SelectedTrash();
        if (items.Count > 0 && await Dialogs.ConfirmAsync(XamlRoot, "Delete permanently?", $"{items.Count} item(s) will be deleted permanently, with all their versions. This can't be undone.", "Delete permanently"))
        {
            await RunAsync("Couldn't delete", async () =>
            {
                await Vault.PurgeAsync(items.Select(i => i.Id));
                await LoadTrashAsync();
            });
        }
    }

    private async void OnEmptyTrash(object sender, RoutedEventArgs e)
    {
        if (await Dialogs.ConfirmAsync(XamlRoot, "Empty the recycle bin?", "Everything in the recycle bin will be deleted permanently. This can't be undone.", "Empty"))
        {
            await RunAsync("Couldn't empty the recycle bin", async () =>
            {
                await Vault.EmptyTrashAsync();
                await LoadTrashAsync();
            });
        }
    }
}
