using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace SealDrive.Server;

/// <summary>In <c>/health</c>, not in <c>/alive</c>: restarting the server doesn't bring a drive back.</summary>
internal sealed class StorageHealthCheck(Store store) : IHealthCheck
{
    public Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
        => Task.FromResult(store.IsReadable()
            ? HealthCheckResult.Healthy()
            : new HealthCheckResult(context.Registration.FailureStatus, "A configured folder can't be read"));
}
