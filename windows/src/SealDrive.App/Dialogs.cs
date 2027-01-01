using SealDrive.Kit;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;

namespace SealDrive.App;

/// <summary>The app's dialogs, built in code.</summary>
internal static class Dialogs
{
    private static ContentDialog New(XamlRoot root, string title, object content, string primary, string? close = "Cancel") => new()
    {
        XamlRoot = root,
        Title = title,
        Content = content,
        PrimaryButtonText = primary,
        CloseButtonText = close,
        DefaultButton = ContentDialogButton.Primary,
    };

    public static async Task ErrorAsync(XamlRoot root, string title, Exception e)
    {
        var message = Describe(e);
        await New(root, title, new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true }, "OK", null).ShowAsync();
    }

    public static string Describe(Exception e) => e is SealDriveException c ? Describe(c) : e.Message;

    public static string Describe(SealDriveException e) => e.Code switch
    {
        "WrongCredentials" => "The password or recovery phrase is wrong.",
        "NameConflict" => "An item with this name already exists here.",
        "NotFound" => "The item no longer exists (it may have been changed on another device).",
        "StorageUnavailable" => $"The vault's storage can't be reached: {e.Message}",
        "UnknownKeyEpoch" => "The vault's master key was changed on another device. Lock the vault if it is unlocked, then unlock it with its new password.",
        "UpdateRequired" => "A newer version of SealDrive has changed this vault. You can open your files, but nothing can be saved here until this app is updated.",
        "RollbackSuspected" => "The vault looks older than last time, so this is blocked. Check your sync service, or accept the current state on the vault's page.",
        _ => e.Message,
    };

    public static async Task<bool> ConfirmAsync(XamlRoot root, string title, string text, string primary)
    {
        var d = New(root, title, new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap }, primary);
        d.DefaultButton = ContentDialogButton.Close;
        return await d.ShowAsync() == ContentDialogResult.Primary;
    }

    public static async Task<string?> PromptAsync(XamlRoot root, string title, string label, string initial = "", string primary = "OK")
    {
        var box = new TextBox { Header = label, Text = initial };
        box.SelectAll();
        var d = New(root, title, box, primary);
        box.TextChanged += (_, _) => d.IsPrimaryButtonEnabled = box.Text.Trim().Length > 0;
        d.IsPrimaryButtonEnabled = initial.Length > 0;
        return await d.ShowAsync() == ContentDialogResult.Primary ? box.Text.Trim() : null;
    }

    /// <summary>Shows the recovery phrase, then asks for some of its words, until they are right or the user skips it.</summary>
    public static async Task ShowRecoveryPhraseAsync(XamlRoot root, string phrase)
    {
        do
        {
            await ShowWordsAsync(root, phrase);
        }
        while (await MustShowAgainAsync(root, new RecoveryPhraseCheck(phrase)));
    }

    /// <summary>Asks for some words of the phrase, which is no longer shown. Returns whether the user wants to see it again.</summary>
    private static async Task<bool> MustShowAgainAsync(XamlRoot root, RecoveryPhraseCheck check)
    {
        var words = check.Positions.Select(p => new TextBox { Header = $"Word {p}", IsSpellCheckEnabled = false }).ToList();
        var wrong = new TextBlock
        {
            Text = "These are not the right words. Look at what you wrote down, or show the phrase again.",
            TextWrapping = TextWrapping.Wrap,
            Visibility = Visibility.Collapsed,
        };
        var panel = new StackPanel { Spacing = 8, MinWidth = 320 };
        panel.Children.Add(new TextBlock { Text = "Type these words from what you wrote down. A mistake would only show on the day you need them.", TextWrapping = TextWrapping.Wrap });
        foreach (var word in words)
        {
            panel.Children.Add(word);
        }

        panel.Children.Add(wrong);
        var d = New(root, "Check your recovery phrase", panel, "Check", "Skip the check");
        d.SecondaryButtonText = "Show the phrase again";
        d.PrimaryButtonClick += (_, args) =>
        {
            args.Cancel = !check.Accepts(words.ConvertAll(w => w.Text));
            wrong.Visibility = args.Cancel ? Visibility.Visible : Visibility.Collapsed;
        };
        return await d.ShowAsync() == ContentDialogResult.Secondary;
    }

    /// <summary>The user must confirm that they saved the phrase.</summary>
    private static async Task ShowWordsAsync(XamlRoot root, string phrase)
    {
        var text = new TextBlock
        {
            Text = phrase,
            TextWrapping = TextWrapping.Wrap,
            IsTextSelectionEnabled = true,
            FontFamily = new FontFamily("Consolas"),
            FontSize = 16,
            Margin = new Thickness(0, 8, 0, 8),
        };
        var copy = new Button { Content = "Copy" };
        copy.Click += (_, _) =>
        {
            var data = new DataPackage();
            data.SetText(phrase);
            Clipboard.SetContentWithOptions(data, new ClipboardContentOptions { IsAllowedInHistory = false, IsRoamable = false });
        };
        var saved = new CheckBox { Content = "I have written down or printed my recovery phrase." };
        var panel = new StackPanel { Spacing = 8 };
        panel.Children.Add(new TextBlock
        {
            Text = "This phrase unlocks the vault if you forget your password. Keep it somewhere safe and offline. It won't be shown again: some of its words are asked next.",
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(text);
        panel.Children.Add(copy);
        panel.Children.Add(saved);
        var d = New(root, "Recovery phrase", panel, "Done", null);
        d.IsPrimaryButtonEnabled = false;
        saved.Checked += (_, _) => d.IsPrimaryButtonEnabled = true;
        saved.Unchecked += (_, _) => d.IsPrimaryButtonEnabled = false;
        // Escape would lose the phrase for good.
        d.Closing += (_, args) => args.Cancel = saved.IsChecked != true;
        await d.ShowAsync();
    }

    public static async Task<string?> PickFolderAsync(Window window)
    {
        var picker = new FolderPicker { SuggestedStartLocation = PickerLocationId.DocumentsLibrary };
        picker.FileTypeFilter.Add("*");
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(window));
        return (await picker.PickSingleFolderAsync())?.Path;
    }

    public static async Task<IReadOnlyList<string>> PickFilesAsync(Window window)
    {
        var picker = new FileOpenPicker { SuggestedStartLocation = PickerLocationId.DocumentsLibrary };
        picker.FileTypeFilter.Add("*");
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(window));
        return (await picker.PickMultipleFilesAsync()).Select(f => f.Path).ToList();
    }

    public static async Task<string?> PickSaveFileAsync(Window window, string name)
    {
        var picker = new FileSavePicker { SuggestedStartLocation = PickerLocationId.Downloads, SuggestedFileName = Path.GetFileNameWithoutExtension(name) };
        var ext = Path.GetExtension(name);
        picker.FileTypeChoices.Add(ext.TrimStart('.').ToUpperInvariant() + " file", new List<string> { ext });
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(window));
        return (await picker.PickSaveFileAsync())?.Path;
    }
}
