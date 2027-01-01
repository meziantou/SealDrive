using System.Text.Json.Serialization;

namespace SealDrive.Server;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower, RespectNullableAnnotations = true, RespectRequiredConstructorParameters = true)]
[JsonSerializable(typeof(ErrorResponse))]
[JsonSerializable(typeof(IReadOnlyList<VaultResponse>))]
[JsonSerializable(typeof(ObjectsResponse))]
internal sealed partial class ApiJsonContext : JsonSerializerContext;
