using SealDrive.Kit;
using SealDrive.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace SealDrive.App.Pages;

/// <summary>A file's versions: restore, save a copy, delete, and resolve a conflict between devices.</summary>
internal static class VersionsDialog
{
    public static async Task ShowAsync(XamlRoot root, Vault vault, NodeInfo node)
    {
        var list = new ListView { SelectionMode = ListViewSelectionMode.Single, MinWidth = 520, MaxHeight = 360 };
        var conflict = new InfoBar
        {
            Severity = InfoBarSeverity.Warning,
            Title = "Conflicting edits",
            Message = "This file was changed on two devices at the same time. Choose the version to keep; the other stays in the history.",
            IsClosable = false,
            IsOpen = node.Flags.HasFlag(NodeConditions.VersionConflict),
        };
        var restore = new Button { Content = "Make current" };
        var keep = new Button { Content = "Keep this version", IsEnabled = false };
        var save = new Button { Content = "Save a copy…" };
        var delete = new Button { Content = "Delete version" };
        var error = new TextBlock { TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        buttons.Children.Add(restore);
        buttons.Children.Add(keep);
        buttons.Children.Add(save);
        buttons.Children.Add(delete);
        var panel = new StackPanel { Spacing = 12 };
        panel.Children.Add(conflict);
        panel.Children.Add(list);
        panel.Children.Add(buttons);
        panel.Children.Add(error);

        // Only this holds the idle lock back, not the time the dialog is open.
        static Task Work(Func<Task> action) => App.Current!.WorkAsync(action);

        async Task LoadAsync()
        {
            List<VersionInfo> versions = [];
            await Work(async () => versions = await vault.VersionsAsync(node.Id));
            conflict.IsOpen = versions.Any(v => v.Conflict);
            keep.Visibility = conflict.IsOpen ? Visibility.Visible : Visibility.Collapsed;
            list.ItemsSource = versions.OrderByDescending(v => v.CreatedMs).Select(v => new ListViewItem
            {
                Tag = v,
                Content = $"{Format.Date(v.CreatedMs)} · {Format.Size(v.Size)} · {v.DeviceName}{(v.Current ? " · current" : "")}{(v.Conflict ? " · conflict" : "")}",
            }).ToList();
        }

        VersionInfo? Current() => (list.SelectedItem as ListViewItem)?.Tag as VersionInfo;
        list.SelectionChanged += (_, _) => keep.IsEnabled = Current() is { Current: true } or { Conflict: true };

        async Task Act(Func<VersionInfo, Task> action)
        {
            if (Current() is not { } v)
            {
                return;
            }

            error.Visibility = Visibility.Collapsed;
            try
            {
                await action(v);
                await LoadAsync();
            }
            catch (Exception e)
            {
                error.Text = e is SealDriveException c ? Dialogs.Describe(c) : e.Message;
                error.Visibility = Visibility.Visible;
            }
        }

        restore.Click += async (_, _) => await Act(v => Work(() => vault.RestoreVersionAsync(node.Id, v.Id)));
        keep.Click += async (_, _) => await Act(v => Work(() => vault.ResolveConflictAsync(node.Id, v.Id)));
        save.Click += async (_, _) => await Act(async v =>
        {
            var name = LocalNames.For(node.Name);
            var dest = Path.GetExtension(name).Length > 1
                ? await Dialogs.PickSaveFileAsync(App.Current!.Window!, name)
                : await Dialogs.PickFolderAsync(App.Current!.Window!) is { } folder ? LocalNames.FreePath(folder, node) : null;
            if (dest is not null)
            {
                await Work(() => vault.ExportFileAsync(node.Id, dest, v.Id));
            }
        });
        // Only one dialog can be open at a time: the question is in a flyout.
        var question = new TextBlock { TextWrapping = TextWrapping.Wrap, MaxWidth = 280 };
        var confirm = new Button { Content = "Delete permanently" };
        var ask = new Flyout { Content = new StackPanel { Spacing = 12, Children = { question, confirm } } };
        delete.Click += (_, _) =>
        {
            if (Current() is { } v)
            {
                question.Text = $"The version of {Format.Date(v.CreatedMs)} will be deleted permanently. This cannot be undone.";
                ask.ShowAt(delete);
            }
        };
        confirm.Click += async (_, _) =>
        {
            ask.Hide();
            await Act(v => Work(() => vault.DeleteVersionAsync(node.Id, v.Id)));
        };

        await LoadAsync();
        var dialog = new ContentDialog { XamlRoot = root, Title = $"Versions of {node.Name}", Content = panel, CloseButtonText = "Close" };
        void OnChanged(string id)
        {
            if (id == vault.VaultId && !App.Current!.Manager.IsUnlocked(id))
            {
                App.Current!.OnUi(dialog.Hide);
            }
        }

        App.Current!.Manager.Changed += OnChanged;
        try
        {
            await dialog.ShowAsync();
        }
        finally
        {
            App.Current!.Manager.Changed -= OnChanged;
        }
    }
}
