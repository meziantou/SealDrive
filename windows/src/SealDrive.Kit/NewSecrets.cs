using System.Security.Cryptography;
using System.Text;

namespace SealDrive.Kit;

/// <summary>How hard a new password is to guess.</summary>
/// <param name="Ok">Whether the core accepts it for a vault.</param>
/// <param name="Score">From 0 (refused) to 4 (strong).</param>
/// <param name="Hint">What the user can do, unless it is strong.</param>
public sealed record PasswordStrength(bool Ok, int Score, string? Hint)
{
    public static PasswordStrength Of(string password)
    {
        var bytes = Encoding.UTF8.GetBytes(password);
        try
        {
            return Reply.Take(NativeMethods.sd_password_strength(bytes, (ulong)bytes.Length), KitJsonContext.Default.PasswordStrength);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}

/// <summary>
/// Asks for some words of a recovery phrase that was just shown: whoever didn't write it down finds out now, and not on the
/// day when the password is lost.
/// </summary>
public sealed class RecoveryPhraseCheck
{
    private readonly string[] _words;

    public RecoveryPhraseCheck(string phrase)
    {
        _words = phrase.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var positions = Enumerable.Range(1, _words.Length).ToArray();
        RandomNumberGenerator.Shuffle(positions.AsSpan());
        Positions = [.. positions.Take(3).Order()];
    }

    /// <summary>Three different ones, from 1.</summary>
    public IReadOnlyList<int> Positions { get; }

    /// <summary>Whether these are the words at <see cref="Positions"/>.</summary>
    public bool Accepts(IReadOnlyList<string> typed) =>
        typed.Count == Positions.Count &&
        !Positions.Where((position, i) => !string.Equals(typed[i].Trim(), _words[position - 1], StringComparison.OrdinalIgnoreCase)).Any();
}
