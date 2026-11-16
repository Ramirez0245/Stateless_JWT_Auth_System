using AuthApi.Data;
using Microsoft.EntityFrameworkCore;

namespace AuthApi.Services;

public class TokenCleanupService : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromHours(6);
    private static readonly TimeSpan Retention = TimeSpan.FromDays(7);

    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<TokenCleanupService> _log;

    public TokenCleanupService(IServiceScopeFactory scopes, ILogger<TokenCleanupService> log)
    {
        _scopes = scopes;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval);

        do
        {
            try
            {
                using var scope = _scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

                var cutoff = DateTime.UtcNow - Retention;
                var deleted = await db.RefreshTokens
                    .Where(t => t.ExpiresAtUtc < cutoff)
                    .ExecuteDeleteAsync(stoppingToken);

                _log.LogInformation("Token cleanup removed {Count} expired refresh tokens.", deleted);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Token cleanup failed.");
            }
        }
        while (await WaitAsync(timer, stoppingToken));
    }

    private static async Task<bool> WaitAsync(PeriodicTimer timer, CancellationToken ct)
    {
        try { return await timer.WaitForNextTickAsync(ct); }
        catch (OperationCanceledException) { return false; }
    }
}