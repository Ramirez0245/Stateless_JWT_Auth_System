Account lockout: Temporarily blocks an account from logging in after too many failed password attempts. For example, after five wrong passwords, the account might be locked for 15 minutes. This helps slow password guessing, though the policy should avoid making it easy to lock out someone else’s account.
Rate limiting: Limits how often a client can make requests, such as login attempts from one IP address or account within a set time. It helps slow automated guessing and reduces excessive traffic. It’s often applied to login and password-reset endpoints.
Role policies: Rules that decide what an authenticated user is allowed to do. For example, an AdminOnly policy might allow only users with the Admin role to access an admin endpoint. Authentication asks “Who are you?”; authorization asks “May you do this?”
Security headers: HTTP response headers that tell browsers to apply safer rules. Examples include X-Content-Type-Options to reduce unsafe content-type guessing, and Strict-Transport-Security to tell browsers to use HTTPS. They mainly protect browser-facing apps; which headers you need depends on how your API is used.
In short, they protect against repeated login attempts, excessive requests, unauthorized actions, and some browser-based attacks. The note about no migration means the database already has fields needed to track lockout status or failed attempts, so this change doesn’t need to add columns


Step 7: Hardening
This step adds five things: account lockout, rate limiting, role policies, security headers, and a cleanup job for old refresh tokens. No new migration is needed, because the lockout columns already exist on User.

1. Account lockout
Options/LockoutOptions.cs

csharp
namespace AuthApi.Options;

public class LockoutOptions
{
    public const string Section = "Lockout";

    public int MaxFailedAttempts { get; set; } = 5;
    public int LockoutMinutes { get; set; } = 15;
}
appsettings.json (add a section)

json
"Lockout": {
  "MaxFailedAttempts": 5,
  "LockoutMinutes": 15
}
Services/AuthService.cs: update the constructor to inject the options

csharp
private readonly LockoutOptions _lockout;

public AuthService(
    AppDbContext db,
    IPasswordService passwords,
    ITokenService tokens,
    IOptions<JwtOptions> jwt,
    IOptions<LockoutOptions> lockout)
{
    _db = db;
    _passwords = passwords;
    _tokens = tokens;
    _jwt = jwt.Value;
    _lockout = lockout.Value;
}
Services/AuthService.cs: replace LoginAsync with this version, and add the helper below it

csharp
public async Task<AuthResult<AuthResponse>> LoginAsync(
    LoginRequest request, string? ipAddress, CancellationToken ct)
{
    var invalid = new AuthResult<AuthResponse>(null, AuthFailure.InvalidCredentials, InvalidCredsMessage);

    if (request.Password.Length > PasswordPolicy.MaxLength)
        return invalid;

    var email = NormalizeEmail(request.Email);
    var user = await _db.Users.SingleOrDefaultAsync(u => u.Email == email, ct);

    if (user is null)
    {
        _passwords.Verify(_passwords.DummyHash, request.Password);
        return invalid;
    }

    var now = DateTime.UtcNow;

    // Locked: same generic error and same CPU cost, so lockout state isn't revealed
    if (user.LockoutEndUtc is { } lockoutEnd && lockoutEnd > now)
    {
        _passwords.Verify(_passwords.DummyHash, request.Password);
        return invalid;
    }

    var verify = _passwords.Verify(user.PasswordHash, request.Password);
    if (verify == PasswordVerifyResult.Failed)
    {
        await RegisterFailedLoginAsync(user.Id, now, ct);
        return invalid;
    }

    if (verify == PasswordVerifyResult.SuccessRehashNeeded)
        user.PasswordHash = _passwords.Hash(request.Password);

    user.FailedLoginCount = 0;
    user.LockoutEndUtc = null;

    var (response, refreshEntity) = BuildTokens(user, ipAddress);
    _db.RefreshTokens.Add(refreshEntity);
    await _db.SaveChangesAsync(ct);

    return new(response);
}

private async Task RegisterFailedLoginAsync(Guid userId, DateTime now, CancellationToken ct)
{
    // Atomic increment: concurrent guesses can't overwrite each other's count
    await _db.Users
        .Where(u => u.Id == userId)
        .ExecuteUpdateAsync(s => s.SetProperty(u => u.FailedLoginCount, u => u.FailedLoginCount + 1), ct);

    var lockedUntil = now.AddMinutes(_lockout.LockoutMinutes);
    var max = _lockout.MaxFailedAttempts;

    // Only fires once the threshold is reached; resets the counter when it does
    await _db.Users
        .Where(u => u.Id == userId && u.FailedLoginCount >= max)
        .ExecuteUpdateAsync(s => s
            .SetProperty(u => u.LockoutEndUtc, lockedUntil)
            .SetProperty(u => u.FailedLoginCount, 0), ct);
}
Lockout is a double-edged tool. An attacker can deliberately lock out someone else’s account by failing logins on purpose. That’s why we keep lockouts short (15 minutes), return the same generic 401 either way, and add IP rate limiting on top.

2. Rate limiting
ASP.NET has this built in, so no package is needed.

Controllers/AuthController.cs: add the attribute to register, login, and refresh

csharp
using Microsoft.AspNetCore.RateLimiting;

[HttpPost("login")]
[AllowAnonymous]
[EnableRateLimiting("auth")]
public async Task<IActionResult> Login(...)
Do the same for Register and Refresh. The policy itself is defined in Program.cs below.

If the API runs behind a reverse proxy or load balancer, RemoteIpAddress will be the proxy’s address, and every client will share one rate-limit bucket. In that case add app.UseForwardedHeaders(...) with KnownProxies or KnownNetworks configured, before UseRateLimiter. Don’t trust forwarded headers from arbitrary clients, since that lets attackers spoof their IP.

3. Role-based policies
The role claim is already mapped via RoleClaimType = "role", so the standard role checks work.

Controllers/AdminController.cs

csharp
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AuthApi.Controllers;

[ApiController]
[Route("api/admin")]
[Authorize(Policy = "AdminOnly")]
public class AdminController : ControllerBase
{
    [HttpGet("ping")]
    public IActionResult Ping() => Ok(new { message = "You are an admin." });
}
There’s deliberately no endpoint to create admins. Promote one manually:

sql
UPDATE Users SET Role = 'Admin' WHERE Email = 'you@example.com';
The new role appears in the access token after the next login or refresh.

4. Security headers and cache control
These go in Program.cs below. Of the headers, Cache-Control: no-store matters most here, because it keeps token responses out of any browser or proxy cache.

5. Refresh token cleanup job
Services/TokenCleanupService.cs

csharp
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
This deletes tokens that expired more than 7 days ago. Recently revoked and rotated rows are kept, so reuse detection keeps working. If you run several API instances, every instance runs this job. That’s harmless, since the delete is idempotent.

Final Program.cs
This is the complete file, so nothing gets missed this time.

csharp
using System.Threading.RateLimiting;
using AuthApi.Data;
using AuthApi.Options;
using AuthApi.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

// ---- Options (fail fast on bad config) ----
builder.Services.Configure<JwtOptions>(
    builder.Configuration.GetSection(JwtOptions.Section));
builder.Services.Configure<LockoutOptions>(
    builder.Configuration.GetSection(LockoutOptions.Section));

var jwt = builder.Configuration.GetSection(JwtOptions.Section).Get<JwtOptions>()
    ?? throw new InvalidOperationException("Missing 'Jwt' configuration.");

byte[] keyBytes;
try { keyBytes = Convert.FromBase64String(jwt.Key); }
catch { throw new InvalidOperationException("Jwt:Key must be a base64 string."); }
if (keyBytes.Length < 32)
    throw new InvalidOperationException("Jwt:Key must decode to at least 32 bytes.");

// ---- Database ----
var connectionString = builder.Configuration.GetConnectionString("Default")
    ?? throw new InvalidOperationException("Missing connection string 'Default'.");

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseMySql(connectionString, new MySqlServerVersion(new Version(8, 4, 0))));

// ---- Services ----
builder.Services.AddSingleton<IPasswordService, PasswordService>();
builder.Services.AddSingleton<ITokenService, TokenService>();
builder.Services.AddScoped<IAuthService, AuthService>();
builder.Services.AddHostedService<TokenCleanupService>();

// ---- Authentication / Authorization ----
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.MapInboundClaims = false;
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwt.Issuer,
            ValidateAudience = true,
            ValidAudience = jwt.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(keyBytes),
            ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 },
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromSeconds(30),
            NameClaimType = "sub",
            RoleClaimType = "role"
        };
    });

builder.Services.AddAuthorization(o =>
{
    o.AddPolicy("AdminOnly", p => p.RequireRole("Admin"));
});

// ---- Rate limiting ----
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    o.AddPolicy("auth", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 10,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));
});

builder.Services.AddControllers();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
    app.UseHsts();

app.UseHttpsRedirection();

// ---- Security headers ----
app.Use(async (ctx, next) =>
{
    ctx.Response.OnStarting(() =>
    {
        var h = ctx.Response.Headers;
        h["X-Content-Type-Options"] = "nosniff";
        h["X-Frame-Options"] = "DENY";
        h["Referrer-Policy"] = "no-referrer";

        if (ctx.Request.Path.StartsWithSegments("/api/auth"))
        {
            h["Cache-Control"] = "no-store";
            h["Pragma"] = "no-cache";
        }
        return Task.CompletedTask;
    });
    await next();
});

app.UseRateLimiter();
app.UseAuthentication();   // before UseAuthorization
app.UseAuthorization();
app.MapControllers();

app.Run();
Try it out
bash
# Lockout: 5 wrong passwords, then even the correct one gets 401 for 15 minutes
for i in 1 2 3 4 5 6; do
  curl -k -s -o /dev/null -w "%{http_code}\n" -X POST https://localhost:5001/api/auth/login \
    -H "Content-Type: application/json" \
    -d '{"email":"test@example.com","password":"wrong-password-123"}'
done

# Rate limit: the 11th request within a minute returns 429
for i in $(seq 1 12); do
  curl -k -s -o /dev/null -w "%{http_code}\n" -X POST https://localhost:5001/api/auth/login \
    -H "Content-Type: application/json" \
    -d '{"email":"nobody@example.com","password":"wrong-password-123"}'
done

# Roles: a normal user gets 403 on /api/admin/ping; after the SQL promotion and a fresh login, 200
curl -k https://localhost:5001/api/admin/ping -H "Authorization: Bearer <accessToken>"
To reset a locked account while testing:

sql
UPDATE Users SET FailedLoginCount = 0, LockoutEndUtc = NULL WHERE Email = 'test@example.com';
Because the rate limiter runs first, the lockout loop and the rate-limit loop interact. Space them out or restart the app between tests.

Final directory structure
AuthApi/
├── AuthApi.csproj
├── Program.cs                      ✎ updated
├── appsettings.json                ✎ updated
├── appsettings.Development.json
├── Controllers/
│   ├── AuthController.cs           ✎ updated
│   └── AdminController.cs          ★ new
├── Data/
│   ├── AppDbContext.cs
│   └── Migrations/
├── Models/
│   ├── User.cs
│   └── RefreshToken.cs
├── DTOs/
│   ├── RegisterRequest.cs
│   ├── LoginRequest.cs
│   ├── AuthResponse.cs
│   └── RefreshTokenRequest.cs
├── Services/
│   ├── IPasswordService.cs
│   ├── PasswordService.cs
│   ├── PasswordPolicy.cs
│   ├── ITokenService.cs
│   ├── TokenService.cs
│   ├── IAuthService.cs
│   ├── AuthService.cs              ✎ updated
│   └── TokenCleanupService.cs      ★ new
└── Options/
    ├── JwtOptions.cs
    └── LockoutOptions.cs           ★ new
What’s still worth adding before production
Email verification and password reset. These need an email provider, so they’re a separate piece of work.
MFA (TOTP). The usual next step for sensitive accounts.
Audit logging. Log logins, failures, lockouts, and reuse detection events, without logging passwords or tokens.
Key rotation. Move to asymmetric signing (RS256 or ES256) with a kid header if other services need to validate your tokens without holding the signing secret.
Tests. Integration tests with WebApplicationFactory for the login, refresh-rotation, and lockout flows.
Production config. Secrets from a secrets manager, a least-privilege DB user, and migrations run by a separate account in CI/CD.
That completes the backend. If you’d like, I can write the integration tests next, or switch the signing to RS256.