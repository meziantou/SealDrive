using System.Text.Json;
using SealDrive.Kit;
using SealDrive.Windows;
using SealDrive.Windows.Hello;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace SealDrive.App.Pages;

/// <summary>The Settings tab of a vault, built in code.</summary>
internal static class VaultSettings
{
    private static readonly (string Key, string Label, string Help, int Min)[] Retention =
    [
        ("trash.retention_days", "Recycle bin retention (days)", "0 keeps items until you empty the recycle bin.", 0),
        ("versions.max_count", "Versions kept per file", "0 keeps every version.", 0),
        ("versions.max_age_days", "Maximum version age (days)", "0 never expires versions.", 0),
        ("gc.grace_days", "Deletion grace period (days)", "Delay before unused data is physically deleted. Devices offline for longer must catch up before writing. Minimum 7.", 7),
    ];

    private static VaultManager Manager => App.Current!.Manager;

    /// <param name="message">Shown in the status bar of the rebuilt page.</param>
    public static async Task BuildAsync(StackPanel panel, UnlockedVault u, string? message = null, bool error = false)
    {
        var vault = u.Vault;
        var settings = await vault.SettingsAsync();
        var slots = await vault.KeySlotsAsync();
        var devices = await vault.DevicesAsync();
        var stats = await vault.StatsAsync();
        var root = panel.XamlRoot;
        panel.Children.Clear();

        var status = new InfoBar { IsClosable = true };
        void Report(string message, bool error = false)
        {
            status.Severity = error ? InfoBarSeverity.Error : InfoBarSeverity.Success;
            status.Message = message;
            status.IsOpen = true;
        }

        async Task Do(string? done, Func<Task> action, bool rebuild = false)
        {
            try
            {
                await App.Current!.WorkAsync(action);
                if (rebuild)
                {
                    await BuildAsync(panel, u, done);
                }
                else if (done is not null)
                {
                    Report(done);
                }
            }
            catch (Exception e)
            {
                Report(e is SealDriveException c ? Dialogs.Describe(c) : e.Message, error: true);
            }
        }

        panel.Children.Add(status);
        if (message is not null)
        {
            Report(message, error);
        }

        // Name and public label.
        Header(panel, "Vault");
        var name = new TextBox { Header = "Name", Text = await vault.DisplayNameAsync(), MinWidth = 320 };
        panel.Children.Add(Row(name, Button("Save", async () => await Do("Name saved.", async () =>
        {
            await vault.SetSettingAsync("vault.display_name", name.Text.Trim());
            Manager.Update((Manager.Registry.Find(u.Info.VaultId) ?? u.Info) with { DisplayName = name.Text.Trim() });
        }))));
        var label = new TextBox
        {
            Header = "Public label",
            Text = u.Info.PublicLabel ?? "",
            PlaceholderText = "None",
            Description = "Shown on new devices before the first unlock. Not encrypted: the storage provider can read it.",
            MinWidth = 320,
        };
        panel.Children.Add(Row(label, Button("Save", async () => await Do("Public label saved.", async () =>
        {
            var l = label.Text.Trim() is { Length: > 0 } t ? t : null;
            await vault.SetPublicLabelAsync(l);
            Manager.Update((Manager.Registry.Find(u.Info.VaultId) ?? u.Info) with { PublicLabel = l });
        }))));

        // Retention.
        Header(panel, "History and recycle bin");
        var boxes = new List<(string Key, NumberBox Box)>();
        foreach (var (key, text, help, min) in Retention)
        {
            var value = settings.TryGetValue(key, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetDouble() : double.NaN;
            var box = new NumberBox { Header = text, Description = help, Minimum = min, Value = value, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact, SmallChange = 1, MaxWidth = 420, HorizontalAlignment = HorizontalAlignment.Left };
            boxes.Add((key, box));
            panel.Children.Add(box);
        }

        panel.Children.Add(Button("Save retention settings", async () => await Do("Retention settings saved.", async () =>
        {
            foreach (var (key, box) in boxes)
            {
                if (!double.IsNaN(box.Value))
                {
                    await vault.SetSettingAsync(key, (ulong)Math.Max(0, Math.Round(box.Value)));
                }
            }
        })));

        // Adding files.
        Header(panel, "Adding files");
        var verify = new ToggleSwitch
        {
            Header = "Check files after writing them",
            IsOn = settings.TryGetValue("writes.verify", out var verifyValue) && verifyValue.ValueKind == JsonValueKind.True,
        };
        verify.Toggled += async (_, _) => await Do(verify.IsOn ? "Files are now checked after they are written." : "Files are no longer checked after they are written.", () => vault.SetSettingAsync("writes.verify", verify.IsOn));
        panel.Children.Add(verify);
        panel.Children.Add(Text("Reads the data back from the storage before a file is saved, which makes adding files slower. Applies to all devices."));

        // This PC.
        Header(panel, "On this PC");
        panel.Children.Add(Text($"File Explorer folder: {u.Info.SyncRoot}"));
        var evict = new ToggleSwitch { Header = "Remove downloaded copies of files when the vault locks", IsOn = u.Info.RemoveLocalCopiesOnLock };
        evict.Toggled += (_, _) => Manager.Update((Manager.Registry.Find(u.Info.VaultId) ?? u.Info) with { RemoveLocalCopiesOnLock = evict.IsOn });
        panel.Children.Add(evict);
        if (await WindowsHello.IsAvailableAsync())
        {
            var hello = new ToggleSwitch { Header = "Unlock with Windows Hello", IsOn = Manager.Registry.Find(u.Info.VaultId)?.RememberedWithHello == true };
            hello.Toggled += async (_, _) => await Do(hello.IsOn ? "Windows Hello can now unlock this vault." : "Windows Hello no longer unlocks this vault.", async () =>
            {
                if (hello.IsOn)
                {
                    var bundle = await vault.ExportKeyBundleAsync();
                    try
                    {
                        await WindowsHello.RememberAsync(Manager.Paths, u.Info.VaultId, bundle);
                    }
                    finally
                    {
                        Array.Clear(bundle);
                    }

                    Manager.Update((Manager.Registry.Find(u.Info.VaultId) ?? u.Info) with { RememberedWithHello = true });
                }
                else
                {
                    await Manager.ForgetHelloAsync(u.Info.VaultId);
                }
            });
            panel.Children.Add(hello);
        }

        // Unlock methods.
        Header(panel, "Unlock methods");
        foreach (var s in slots)
        {
            var kind = s.Kind switch
            {
                "password" => "Password",
                "recovery" => "Recovery phrase",
                "passkey" => $"Passkey ({s.RpId})",
                _ => s.Kind,
            };
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            row.Children.Add(new TextBlock { Text = kind + (s.Label is { Length: > 0 } l ? $" · {l}" : ""), VerticalAlignment = VerticalAlignment.Center, MinWidth = 260 });
            if (s.Kind == "password")
            {
                row.Children.Add(Button("Change…", async () =>
                {
                    if (await NewPasswordAsync(root, "Change password", RotateWarning("Changing the password"), "Also replace the vault key (replaces every other unlock method too)") is not { } p)
                    {
                        return;
                    }

                    if (p.Rotate)
                    {
                        await RotateAsync(p.Password, removeSlot: null);
                    }
                    else
                    {
                        await Do("Password changed. The old password still works with old copies of the key files until you replace the vault key.", () => vault.ChangePasswordAsync(s.Id, p.Password), rebuild: true);
                    }
                }));
            }

            if (slots.Count > 1)
            {
                row.Children.Add(Button("Remove", async () =>
                {
                    var confirm = new ContentDialog
                    {
                        XamlRoot = root,
                        Title = "Remove this unlock method?",
                        Content = new TextBlock { Text = $"{kind} will no longer unlock the vault. {RotateWarning("Removing it")}", TextWrapping = TextWrapping.Wrap },
                        PrimaryButtonText = "Remove",
                        SecondaryButtonText = "Remove and replace the vault key…",
                        CloseButtonText = "Cancel",
                        DefaultButton = ContentDialogButton.Close,
                    };
                    var choice = await confirm.ShowAsync();
                    if (choice == ContentDialogResult.Primary)
                    {
                        await Do("Unlock method removed.", () => vault.RemoveSlotAsync(s.Id), rebuild: true);
                    }
                    else if (choice == ContentDialogResult.Secondary && await NewPasswordAsync(root, "Password for the new vault key", ReplaceExplanation) is { } p)
                    {
                        await RotateAsync(p.Password, removeSlot: s.Id);
                    }
                }));
            }

            panel.Children.Add(row);
        }

        panel.Children.Add(Row(
            Button("Add a password…", async () =>
            {
                if (await NewPasswordAsync(root, "Add a password") is { } p)
                {
                    await Do("Password added.", () => vault.AddPasswordSlotAsync(p.Password), rebuild: true);
                }
            }),
            Button("Create a new recovery phrase", async () =>
            {
                string? phrase = null;
                await Do("Recovery phrase added.", async () => phrase = await vault.AddRecoverySlotAsync());
                if (phrase is not null)
                {
                    await Dialogs.ShowRecoveryPhraseAsync(root, phrase);
                    await BuildAsync(panel, u);
                }
            }),
            Button("Replace the vault key…", async () =>
            {
                if (await NewPasswordAsync(root, "Replace the vault key", ReplaceExplanation) is { } p)
                {
                    await RotateAsync(p.Password, removeSlot: null);
                }
            })));
        panel.Children.Add(Text("Changing a password or removing an unlock method does not, on its own, lock out someone who has the old password and a copy of the old key files. Replace the vault key to cut them off."));

        // Devices.
        Header(panel, "Devices");
        foreach (var d in devices)
        {
            panel.Children.Add(Text($"{d.Name}{(d.ThisDevice ? " (this PC)" : "")} · last seen {Format.Date(d.LastSeenMs)}"));
        }

        // Storage and maintenance.
        Header(panel, "Storage");
        panel.Children.Add(Text($"{stats.Files} files and {stats.Folders} folders · {Format.Size(stats.LogicalBytes)} of files, {Format.Size(stats.HistoryBytes)} of history, {Format.Size(stats.TrashBytes)} in the recycle bin"));
        panel.Children.Add(Text($"Stored: {Format.Size(stats.StoredBytes)} in {stats.Packs} packs"));
        panel.Children.Add(Button("Run maintenance now", () => Do(null, async () =>
        {
            var warning = App.MaintenanceWarning(await vault.MaintenanceAsync());
            App.Current!.SetMaintenanceProblem(u.Info.VaultId, warning);
            if (warning is not null)
            {
                Report(warning, error: true);
                return;
            }
            await BuildAsync(panel, u);
        })));
        panel.Children.Add(Row(Button("Check structure", () => VerifyAsync(full: false)), Button("Full check (reads everything)", () => VerifyAsync(full: true))));

        // Replaces every unlock method with `password` (plus a new recovery phrase if the vault keeps one),
        // then re-encrypts the vault and refreshes this PC's Windows Hello key.
        async Task RotateAsync(string password, string? removeSlot)
        {
            var recovery = slots.Any(x => x.Kind == "recovery" && x.Id != removeSlot);
            RotationResult? result = null;
            string? warning = null;
            await Do(null, async () =>
            {
                result = await vault.RotateMasterKeyAsync(password, recovery, removeSlot);
                if (Manager.Registry.Find(u.Info.VaultId)?.RememberedWithHello == true)
                {
                    try
                    {
                        var bundle = await vault.ExportKeyBundleAsync();
                        try
                        {
                            await WindowsHello.RememberAsync(Manager.Paths, u.Info.VaultId, bundle);
                        }
                        finally
                        {
                            Array.Clear(bundle);
                        }
                    }
                    catch
                    {
                        await Manager.ForgetHelloAsync(u.Info.VaultId);
                    }
                }
            });
            if (result is null)
                return;

            if (result.RecoveryKey is { } phrase)
            {
                await Dialogs.ShowRecoveryPhraseAsync(root, phrase);
            }

            // Re-encrypts the vault under the new key; if it fails, maintenance finishes it later.
            var problem = result.Problem;
            try
            {
                await App.Current!.WorkAsync(async () => warning = App.MaintenanceWarning(await vault.MigrateAsync()));
            }
            catch (Exception e)
            {
                warning = "re-encrypting the vault failed (maintenance will finish it): " + (e is SealDriveException c ? Dialogs.Describe(c) : e.Message);
            }

            problem ??= warning;
            await BuildAsync(panel, u, problem is null
                ? "Vault key replaced. Unlock the vault with the new password on your other devices, and add other passwords and passkeys again."
                : $"Vault key replaced, but {problem}", error: problem is not null);
        }

        async Task VerifyAsync(bool full)
        {
            VerifyReport? report = null;
            await Do(null, async () => report = await vault.VerifyAsync(full));
            if (report is null)
                return;

            if (report.Ok)
            {
                Report((report.Full ? $"No problem found ({report.PacksChecked} packs authenticated)." : "No structural problem found. File contents were not checked.") + (report.UnlockMethodsMessage is { } methods ? " " + methods : ""));
                return;
            }

            var message = (report.Incomplete ? "Check incomplete: " : "Problems found: ") +
                          $"{report.MissingPacks.Count} missing packs, {report.SizeMismatches.Count} size mismatches, {report.DamagedBlobs.Count} damaged blobs or packs, " +
                          $"{report.ChunksWithoutLocation.Count} missing chunks, {report.UnreadableLogs} unreadable logs, {report.UnreadableCheckpoints} unreadable checkpoints, " +
                          $"{report.PendingTransactions} pending transactions, {report.RecoveryPending} interrupted saves.";
            if (report.UnlockMethodsMessage is { } unlockMethods)
                message += " " + unlockMethods;
            if (report.RecoveryError is not null)
                message += " " + report.RecoveryError;
            if (report.RollbackSuspected)
                message += " The storage may have been rolled back.";
            if (report.NeedsReunlock)
                message += " The master key was changed on another device: unlock the vault again to check everything.";
            if (report.NeedsUpdate)
                message += " What a newer version of SealDrive wrote was not checked: update this app.";
            if (report.MarkerMissing)
                message += " The file sealdrive.json is missing or damaged, and could not be written again.";
            if (report.Full && !report.Incomplete && !report.RollbackSuspected && report.DamagedFiles.Count == 0)
                message += " All retained file versions were readable despite the storage damage.";
            Report(message + DamagedFiles(report), error: true);
        }
    }

    /// <summary>The files to restore from a backup, to replace or to delete.</summary>
    private static string DamagedFiles(VerifyReport report) => report.DamagedFiles.Count switch
    {
        0 => "",
        <= 10 => $" Damaged files: {string.Join(", ", report.DamagedFiles)}.",
        var n => $" {n} damaged files: {string.Join(", ", report.DamagedFiles.Take(10))}, and {n - 10} more.",
    };

    private const string ReplaceExplanation =
        "A new vault key replaces every unlock method: old passwords, recovery phrases, passkeys, copies of the old key files and other devices' Windows Hello keys stop working. " +
        "The vault will unlock with this password only (and a new recovery phrase if the vault has one); add other passwords and passkeys again afterwards.";

    private static string RotateWarning(string action) =>
        $"{action} does not lock out someone who already has the old password and a copy of the old key files (for example the storage provider), " +
        "nor devices that remember the vault. If the password may be compromised, replace the vault key.";

    /// <param name="note">Shown above the password boxes.</param>
    /// <param name="rotateOption">When set, a check box with this text whose state is returned as <c>Rotate</c>.</param>
    private static async Task<(string Password, bool Rotate)?> NewPasswordAsync(XamlRoot root, string title, string? note = null, string? rotateOption = null)
    {
        var password = new NewPasswordForm();
        var panel = new StackPanel { Spacing = 12, MinWidth = 320, MaxWidth = 480 };
        if (note is not null)
        {
            panel.Children.Add(new TextBlock { Text = note, TextWrapping = TextWrapping.Wrap });
        }

        panel.Children.Add(password.Panel);
        var rotate = rotateOption is null ? null : new CheckBox { Content = rotateOption };
        if (rotate is not null)
        {
            panel.Children.Add(rotate);
        }

        var d = new ContentDialog { XamlRoot = root, Title = title, Content = panel, PrimaryButtonText = "Save", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Primary, IsPrimaryButtonEnabled = false };
        password.Changed += () => d.IsPrimaryButtonEnabled = password.Validate() is null;
        return await d.ShowAsync() == ContentDialogResult.Primary ? (password.Password, rotate?.IsChecked == true) : null;
    }

    private static void Header(StackPanel panel, string text) =>
        panel.Children.Add(new TextBlock { Text = text, Style = (Style)Application.Current.Resources["SubtitleTextBlockStyle"], Margin = new Thickness(0, 16, 0, 0) });

    private static TextBlock Text(string text) => new() { Text = text, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };

    private static Button Button(string text, Func<Task> click)
    {
        var b = new Button { Content = text, VerticalAlignment = VerticalAlignment.Bottom };
        b.Click += async (_, _) =>
        {
            b.IsEnabled = false;
            try
            {
                await click();
            }
            finally
            {
                b.IsEnabled = true;
            }
        };
        return b;
    }

    private static StackPanel Row(params UIElement[] children)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        foreach (var c in children)
        {
            row.Children.Add(c);
        }

        return row;
    }
}
