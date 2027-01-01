using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Security.Credentials;

namespace SealDrive.Windows.Hello;

/// <summary>"Remember with Windows Hello": unlock a vault with the PIN, face or fingerprint (spec 16 §4.2).</summary>
public static class WindowsHello
{
    private static string KeyName(string vaultId) => $"SealDrive-{vaultId}";

    /// <summary>Whether this PC has Windows Hello set up for the user.</summary>
    public static async Task<bool> IsAvailableAsync() => await KeyCredentialManager.IsSupportedAsync();

    /// <summary>
    /// Creates the vault's Windows Hello key (the user confirms with Windows Hello) and stores <paramref name="keyBundle"/>
    /// protected by it.
    /// </summary>
    public static async Task RememberAsync(AppPaths paths, string vaultId, byte[] keyBundle)
    {
        var created = await KeyCredentialManager.RequestCreateAsync(KeyName(vaultId), KeyCredentialCreationOption.ReplaceExisting);
        if (created.Status != KeyCredentialStatus.Success)
        {
            throw new HelloException(created.Status);
        }

        var signature = await SignAsync(created.Credential, vaultId);
        var file = paths.Remembered(vaultId);
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        await File.WriteAllBytesAsync(file, RememberedKey.Protect(signature, vaultId, keyBundle));
    }

    /// <summary>The remembered key bundle, after the user confirms with Windows Hello.</summary>
    public static async Task<byte[]> UnlockAsync(AppPaths paths, string vaultId)
    {
        var file = await File.ReadAllBytesAsync(paths.Remembered(vaultId));
        var opened = await KeyCredentialManager.OpenAsync(KeyName(vaultId));
        if (opened.Status != KeyCredentialStatus.Success)
        {
            throw new HelloException(opened.Status);
        }

        var signature = await SignAsync(opened.Credential, vaultId);
        return RememberedKey.Unprotect(signature, vaultId, file);
    }

    /// <summary>Deletes the remembered key bundle and the Windows Hello key.</summary>
    public static async Task ForgetAsync(AppPaths paths, string vaultId)
    {
        File.Delete(paths.Remembered(vaultId));
        try
        {
            await KeyCredentialManager.DeleteAsync(KeyName(vaultId));
        }
        catch (Exception e) when (e is FileNotFoundException or ArgumentException or System.Runtime.InteropServices.COMException)
        {
            // No key (never created, or already deleted).
        }
    }

    private static async Task<byte[]> SignAsync(KeyCredential credential, string vaultId)
    {
        var signed = await credential.RequestSignAsync(RememberedKey.Challenge(vaultId).AsBuffer());
        if (signed.Status != KeyCredentialStatus.Success)
        {
            throw new HelloException(signed.Status);
        }

        return signed.Result.ToArray();
    }
}

/// <summary>Windows Hello refused or was cancelled.</summary>
public sealed class HelloException(KeyCredentialStatus status) : Exception($"Windows Hello: {status}")
{
    public KeyCredentialStatus Status { get; } = status;
}
