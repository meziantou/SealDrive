using SealDrive.Kit;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace SealDrive.App;

/// <summary>The two boxes of a new password, and how hard it is to guess.</summary>
internal sealed class NewPasswordForm
{
    private const string Explanation = "At least 12 characters: several random words are easy to remember.";
    private static readonly string[] Names = ["Too weak", "Weak", "Fair", "Good", "Strong"];

    private readonly PasswordBox _password = new() { Header = "Password" };
    private readonly PasswordBox _confirm = new() { Header = "Confirm password" };
    private readonly ProgressBar _score = new() { Maximum = 4 };
    private readonly TextBlock _hint = new() { Text = Explanation, TextWrapping = TextWrapping.Wrap, Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"] };
    private PasswordStrength _strength = new(Ok: false, 0, null);

    public NewPasswordForm()
    {
        Panel.Children.Add(_password);
        Panel.Children.Add(_score);
        Panel.Children.Add(_hint);
        Panel.Children.Add(_confirm);
        _password.PasswordChanged += (_, _) =>
        {
            _strength = PasswordStrength.Of(_password.Password);
            _score.Value = _strength.Score;
            _hint.Text = _password.Password.Length == 0 ? Explanation : $"{Names[_strength.Score]}. {_strength.Hint}".TrimEnd();
            Changed?.Invoke();
        };
        _confirm.PasswordChanged += (_, _) => Changed?.Invoke();
    }

    public StackPanel Panel { get; } = new() { Spacing = 8 };

    public string Password => _password.Password;

    public event Action? Changed;

    /// <summary>Why the password can't be used, or null.</summary>
    public string? Validate() =>
        !_strength.Ok ? _strength.Hint ?? Explanation
        : _password.Password != _confirm.Password ? "The passwords don't match."
        : null;
}
