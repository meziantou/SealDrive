using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;

namespace SealDrive.Kit;

/// <summary>Decodes the core's JSON replies and encodes call arguments.</summary>
internal static class Reply
{
    /// <summary>Reads and frees a reply; throws <see cref="SealDriveException"/> for <c>{"error": …}</c>.</summary>
    public static JsonElement Take(nint reply)
    {
        if (reply == 0)
        {
            throw new SealDriveException("Error", "no reply from the core");
        }

        string text;
        try
        {
            text = Marshal.PtrToStringUTF8(reply) ?? "";
        }
        finally
        {
            NativeMethods.sd_string_free(reply);
        }

        using var doc = JsonDocument.Parse(text);
        var root = doc.RootElement;
        if (root.TryGetProperty("error", out var error))
        {
            var code = error.TryGetProperty("code", out var c) ? c.GetString() ?? "Error" : "Error";
            var message = error.TryGetProperty("message", out var m) ? m.GetString() ?? code : code;
            throw new SealDriveException(code, message);
        }

        return root.TryGetProperty("ok", out var ok) ? ok.Clone() : default;
    }

    public static T Take<T>(nint reply, JsonTypeInfo<T> type)
    {
        var ok = Take(reply);
        if (ok.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
        {
            throw new SealDriveException("Error", "missing result");
        }

        return ok.Deserialize(type) ?? throw new SealDriveException("Error", "missing result");
    }

    /// <summary>Copies and frees a secret of the core. Null for none.</summary>
    public static byte[]? TakeSecret(nint secret)
    {
        if (secret == 0)
        {
            return null;
        }

        try
        {
            var bytes = new byte[checked((int)NativeMethods.sd_secret_length(secret))];
            Marshal.Copy(NativeMethods.sd_secret_data(secret), bytes, 0, bytes.Length);
            return bytes;
        }
        finally
        {
            NativeMethods.sd_secret_free(secret);
        }
    }

    /// <summary>The same for the phrase of a recovery key, which is shown to the user.</summary>
    public static string? TakePhrase(nint secret)
    {
        if (TakeSecret(secret) is not { } bytes)
        {
            return null;
        }

        try
        {
            return Encoding.UTF8.GetString(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// Gives the UTF-8 bytes of a password or phrase to the core, then erases them. A .NET string can't be erased, but this
    /// leaves no other copy.
    /// </summary>
    public static T WithUtf8<T>(string secret, Func<byte[], T> f)
    {
        var bytes = Encoding.UTF8.GetBytes(secret);
        try
        {
            return f(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(bytes);

    public static string Json(JsonNode node) => node.ToJsonString();

    public static JsonArray Args(params ReadOnlySpan<JsonNode?> args) => new(args.ToArray());

    public static JsonArray Ids(IEnumerable<string> ids) => new([.. ids.Select(id => (JsonNode?)JsonValue.Create(id))]);

    public static string ToWire(this OnConflict c) => c switch
    {
        OnConflict.NewVersion => "new_version",
        OnConflict.KeepBoth => "keep_both",
        OnConflict.Skip => "skip",
        _ => "fail",
    };
}
