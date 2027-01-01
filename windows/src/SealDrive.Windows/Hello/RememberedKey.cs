using System.Security.Cryptography;
using System.Text;

namespace SealDrive.Windows.Hello;

/// <summary>
/// The file that keeps a vault's key bundle for Windows Hello unlock (spec 16 §4.2): the bundle encrypted under a key
/// derived from the Windows Hello signature, then protected with DPAPI for the current user.
/// </summary>
/// <remarks>
/// Layout before DPAPI: <c>"SDH1" ‖ salt (32) ‖ nonce (12) ‖ AES-256-GCM(kek, nonce, bundle, aad = vault ID) ‖ tag (16)</c>,
/// with <c>kek = HKDF-SHA256(ikm = signature, salt, info = "sealdrive windows hello kek")</c>.
/// </remarks>
public static class RememberedKey
{
    private static readonly byte[] Magic = "SDH1"u8.ToArray();
    private static readonly byte[] Info = "sealdrive windows hello kek"u8.ToArray();
    private const int SaltSize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;

    /// <summary>What Windows Hello signs: fixed per vault, so the same key always gives the same signature.</summary>
    public static byte[] Challenge(string vaultId) => Encoding.ASCII.GetBytes("SealDrive Windows Hello v1" + vaultId);

    public static byte[] Protect(ReadOnlySpan<byte> signature, string vaultId, ReadOnlySpan<byte> bundle)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var kek = Kek(signature, salt);
        var sealedData = new byte[Magic.Length + SaltSize + NonceSize + bundle.Length + TagSize];
        try
        {
            Magic.CopyTo(sealedData, 0);
            salt.CopyTo(sealedData, Magic.Length);
            nonce.CopyTo(sealedData, Magic.Length + SaltSize);
            var body = sealedData.AsSpan(Magic.Length + SaltSize + NonceSize);
            using var aes = new AesGcm(kek, TagSize);
            aes.Encrypt(nonce, bundle, body[..bundle.Length], body[bundle.Length..], Encoding.ASCII.GetBytes(vaultId));
            return ProtectedData.Protect(sealedData, Encoding.ASCII.GetBytes(vaultId), DataProtectionScope.CurrentUser);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>The key bundle; throws <see cref="CryptographicException"/> for another signature, vault or user.</summary>
    public static byte[] Unprotect(ReadOnlySpan<byte> signature, string vaultId, byte[] file)
    {
        var sealedData = ProtectedData.Unprotect(file, Encoding.ASCII.GetBytes(vaultId), DataProtectionScope.CurrentUser);
        if (sealedData.Length < Magic.Length + SaltSize + NonceSize + TagSize || !sealedData.AsSpan(0, Magic.Length).SequenceEqual(Magic))
        {
            throw new CryptographicException("not a SealDrive remembered key");
        }

        var salt = sealedData.AsSpan(Magic.Length, SaltSize);
        var nonce = sealedData.AsSpan(Magic.Length + SaltSize, NonceSize);
        var body = sealedData.AsSpan(Magic.Length + SaltSize + NonceSize);
        var kek = Kek(signature, salt);
        var bundle = new byte[body.Length - TagSize];
        try
        {
            using var aes = new AesGcm(kek, TagSize);
            aes.Decrypt(nonce, body[..bundle.Length], body[bundle.Length..], bundle, Encoding.ASCII.GetBytes(vaultId));
            return bundle;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(sealedData);
        }
    }

    private static byte[] Kek(ReadOnlySpan<byte> signature, ReadOnlySpan<byte> salt)
    {
        var kek = new byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, signature, kek, salt, Info);
        return kek;
    }
}
