using System.Diagnostics.CodeAnalysis;

namespace SealDrive.Server;

/// <summary>A validated vault ID: 32 lowercase hex characters.</summary>
internal sealed record VaultId
{
    private VaultId(string value) => Value = value;

    public string Value { get; }

    public static bool TryParse([NotNullWhen(true)] string? value, [NotNullWhen(true)] out VaultId? result)
    {
        var valid = value is { Length: 32 } && value.All(char.IsAsciiHexDigitLower);
        result = valid ? new VaultId(value!) : null;
        return valid;
    }

    public override string ToString() => Value;
}
