using System.Text.Json.Nodes;

namespace SealDrive.Kit;

/// <summary>A vault's storage and this device's state (device identity, journal), used to create or unlock it.</summary>
public sealed record Connection(Storage Storage, string StateDirectory, string DeviceName)
{
    public Connection(Storage storage, string stateDirectory)
        : this(storage, stateDirectory, Environment.MachineName)
    {
    }

    internal string ConfigJson
    {
        get
        {
            JsonObject storage = Storage switch
            {
                FolderStorage f => new JsonObject { ["kind"] = "folder", ["path"] = f.Path },
                _ => throw new ArgumentException("unknown storage kind"),
            };
            return new JsonObject { ["storage"] = storage, ["state_dir"] = StateDirectory, ["device_name"] = DeviceName }.ToJsonString();
        }
    }

    /// <summary>The core's version.</summary>
    public static string CoreVersion => Reply.Take(NativeMethods.sd_version()).GetString() ?? "";

    /// <summary>Reads the vault's public information (no key needed).</summary>
    public Task<VaultInfo> ProbeAsync(CancellationToken cancellationToken = default)
    {
        var cfg = ConfigJson;
        return Blocking.Run(() => Reply.Take(NativeMethods.sd_vault_probe(cfg), KitJsonContext.Default.VaultInfo), cancellationToken: cancellationToken);
    }

    /// <summary>
    /// The ID of a vault that lost its <c>sealdrive.json</c>, for which <see cref="ProbeAsync"/> has none. Takes a password or
    /// a recovery phrase, and as long as <see cref="UnlockAsync"/>. Changes nothing.
    /// </summary>
    public Task<string> IdentifyAsync(Credential credential, CancellationToken cancellationToken = default)
    {
        var cfg = ConfigJson;
        var (kind, secret) = credential switch
        {
            Credential.Password p => ("password", p.Secret),
            Credential.RecoveryKey r => ("recovery", r.Phrase),
            _ => throw new ArgumentException("not a password nor a recovery phrase", nameof(credential)),
        };
        var cred = new JsonObject { ["kind"] = kind }.ToJsonString();
        return Blocking.Run(() => Reply.WithUtf8(secret, bytes =>
            Reply.Take(NativeMethods.sd_vault_identify(cfg, cred, bytes, (ulong)bytes.Length), KitJsonContext.Default.IdentifiedReply).VaultId), cancellationToken: cancellationToken);
    }

    /// <summary>
    /// Creates a vault. Returns it unlocked, and the recovery phrase when asked for. <c>Problem</c> is what could not be
    /// saved once the vault existed (its name, settings or label): the vault can be used, and its phrase must be shown.
    /// </summary>
    public Task<(Vault Vault, string? RecoveryKey, string? Problem)> CreateAsync(
        string name,
        string password,
        bool recoveryKey = true,
        string? publicLabel = null,
        bool dedup = true,
        CancellationToken cancellationToken = default)
    {
        var cfg = ConfigJson;
        var options = new JsonObject
        {
            ["name"] = name,
            ["recovery_key"] = recoveryKey,
            ["label"] = publicLabel ?? "",
            ["dedup"] = dedup,
        }.ToJsonString();
        return Blocking.Run(() => Reply.WithUtf8(password, bytes =>
        {
            var reply = NativeMethods.sd_vault_create_secret(cfg, options, bytes, (ulong)bytes.Length, out var phrase, out var handle);
            var created = Reply.Take(reply, KitJsonContext.Default.CreatedReply);
            return (new Vault(handle, created.VaultId), Reply.TakePhrase(phrase), created.Problem);
        }), cancellationToken: cancellationToken);
    }

    public Task<Vault> UnlockAsync(Credential credential, CancellationToken cancellationToken = default)
    {
        var cfg = ConfigJson;
        JsonObject kind = credential switch
        {
            Credential.Password => new JsonObject { ["kind"] = "password" },
            Credential.RecoveryKey => new JsonObject { ["kind"] = "recovery" },
            Credential.KeyBundle => new JsonObject { ["kind"] = "key_bundle" },
            Credential.Passkey k => new JsonObject { ["kind"] = "passkey", ["credential_id"] = Reply.Hex(k.CredentialId) },
            _ => throw new ArgumentException("unknown credential kind", nameof(credential)),
        };
        var cred = kind.ToJsonString();
        Vault Unlock(byte[] secret)
        {
            var reply = NativeMethods.sd_vault_unlock_secret(cfg, cred, secret, (ulong)secret.Length, out var handle);
            var unlocked = Reply.Take(reply, KitJsonContext.Default.UnlockedReply);
            return new Vault(handle, unlocked.VaultId);
        }

        return Blocking.Run(() => credential switch
        {
            Credential.Password p => Reply.WithUtf8(p.Secret, Unlock),
            Credential.RecoveryKey r => Reply.WithUtf8(r.Phrase, Unlock),
            Credential.KeyBundle b => Unlock(b.Bundle),
            Credential.Passkey k => Unlock(k.PrfOutput),
            _ => throw new ArgumentException("unknown credential kind", nameof(credential)),
        }, cancellationToken: cancellationToken);
    }
}

/// <summary>Runs blocking core calls off the caller's thread.</summary>
internal static class Blocking
{
    public static Task<T> Run<T>(Func<T> f, bool longRunning = false, CancellationToken cancellationToken = default) =>
        longRunning
            ? Task.Factory.StartNew(f, cancellationToken, TaskCreationOptions.LongRunning, TaskScheduler.Default)
            : Task.Run(f, cancellationToken);
}
