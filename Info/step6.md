Step 6: Refresh tokens, rotation, and logout

Every /refresh call does three things:

Revokes the presented refresh token and issues a new one, so each token is single-use.
Records which token replaced it (ReplacedByTokenHash).
If a token that was already rotated shows up again, treats it as theft and revokes every active token for that user. Either the attacker or the real client holds a stale token, and we can’t tell which.
New DTO

DTOs/RefreshTokenRequest.cs

csharp
using System.ComponentModel.DataAnnotations;

namespace AuthApi.DTOs;

public class RefreshTokenRequest
{
    [Required, StringLength(256)]
    public string RefreshToken { get; set; } = "";
}
Service interface

Services/IAuthService.cs (add InvalidToken to the enum and three methods)

csharp
using AuthApi.DTOs;

namespace AuthApi.Services;

public enum AuthFailure { None, InvalidInput, EmailTaken, InvalidCredentials, InvalidToken }  // ✎

public record AuthResult<T>(T? Value, AuthFailure Failure = AuthFailure.None, string? Message = null)
{
    public bool Succeeded => Failure == AuthFailure.None;
}

public record RegisteredUser(Guid Id, string Email);

public interface IAuthService
{
    Task<AuthResult<RegisteredUser>> RegisterAsync(RegisterRequest request, CancellationToken ct);
    Task<AuthResult<AuthResponse>> LoginAsync(LoginRequest request, string? ipAddress, CancellationToken ct);
    Task<AuthResult<AuthResponse>> RefreshAsync(string rawRefreshToken, string? ipAddress, CancellationToken ct);  // ★
    Task LogoutAsync(string rawRefreshToken, CancellationToken ct);                                                // ★
    Task LogoutAllAsync(Guid userId, CancellationToken ct);                                                        // ★
}
AuthService changes

First, extract the token-building code into a helper so login and refresh share it. Replace the bottom half of LoginAsync (everything after the rehash check) and add the new methods.

Services/AuthService.cs: updated end of LoginAsync

csharp
        if (verify == PasswordVerifyResult.SuccessRehashNeeded)
            user.PasswordHash = _passwords.Hash(request.Password);

        var (response, refreshEntity) = BuildTokens(user, ipAddress);
        _db.RefreshTokens.Add(refreshEntity);
        await _db.SaveChangesAsync(ct);

        return new(response);
    }

Services/AuthService.cs: new members (add inside the class)

csharp
    private const string InvalidTokenMessage = "Invalid or expired refresh token.";

    // Builds an access token + a new (unsaved) refresh token entity
    private (AuthResponse Response, RefreshToken Entity) BuildTokens(User user, string? ip)
    {
        var access = _tokens.CreateAccessToken(user);
        var refresh = _tokens.GenerateRefreshToken();
        var refreshExpires = DateTime.UtcNow.AddDays(_jwt.RefreshTokenDays);

        var entity = new RefreshToken
        {
            UserId = user.Id,
            TokenHash = refresh.Hash,
            ExpiresAtUtc = refreshExpires,
            CreatedByIp = ip
        };

        var response = new AuthResponse
        {
            AccessToken = access.Token,
            AccessTokenExpiresAtUtc = access.ExpiresAtUtc,
            RefreshToken = refresh.Raw,
            RefreshTokenExpiresAtUtc = refreshExpires
        };

        return (response, entity);
    }

    public async Task<AuthResult<AuthResponse>> RefreshAsync(
        string rawRefreshToken, string? ipAddress, CancellationToken ct)
    {
        var invalid = new AuthResult<AuthResponse>(null, AuthFailure.InvalidToken, InvalidTokenMessage);

        var hash = _tokens.HashToken(rawRefreshToken);
        var existing = await _db.RefreshTokens
            .Include(t => t.User)
            .SingleOrDefaultAsync(t => t.TokenHash == hash, ct);

        if (existing is null)
            return invalid;

        if (existing.RevokedAtUtc is not null)
        {
            // A token that was already rotated is being replayed: assume compromise
            if (existing.ReplacedByTokenHash is not null)
                await RevokeAllForUserAsync(existing.UserId, ct);

            return invalid;
        }

        if (existing.IsExpired)
            return invalid;

        var (response, newToken) = BuildTokens(existing.User, ipAddress);
        var now = DateTime.UtcNow;

        await using var tx = await _db.Database.BeginTransactionAsync(ct);

        // Atomic "claim": only one concurrent request can revoke this token
        var claimed = await _db.RefreshTokens
            .Where(t => t.Id == existing.Id && t.RevokedAtUtc == null)
            .ExecuteUpdateAsync(s => s
                .SetProperty(t => t.RevokedAtUtc, now)
                .SetProperty(t => t.ReplacedByTokenHash, newToken.TokenHash), ct);

        if (claimed == 0)
            return invalid; // lost a race with another refresh using the same token

        _db.RefreshTokens.Add(newToken);
        await _db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);

        return new(response);
    }

    public async Task LogoutAsync(string rawRefreshToken, CancellationToken ct)
    {
        var hash = _tokens.HashToken(rawRefreshToken);
        var now = DateTime.UtcNow;

        await _db.RefreshTokens
            .Where(t => t.TokenHash == hash && t.RevokedAtUtc == null)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAtUtc, now), ct);
    }

    public Task LogoutAllAsync(Guid userId, CancellationToken ct) =>
        RevokeAllForUserAsync(userId, ct);

    private async Task RevokeAllForUserAsync(Guid userId, CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        await _db.RefreshTokens
            .Where(t => t.UserId == userId && t.RevokedAtUtc == null)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAtUtc, now), ct);
    }

Notes:

ExecuteUpdateAsync runs a single UPDATE ... WHERE RevokedAtUtc IS NULL, so the check and the revoke can’t be split by a concurrent request. That prevents two parallel refreshes from both succeeding with the same token.
Logout is idempotent and reveals nothing. An unknown token is silently ignored.
Only a rotated token (one with ReplacedByTokenHash) triggers the full revocation. Replaying a token that was merely logged out is just rejected.
Refresh tokens here are sliding: each rotation grants a fresh 7 days. If you want an absolute session cap (say 30 days regardless of activity), carry the original expiry onto the new token instead of recomputing it.
The new access token is built from the user row at refresh time, so role changes take effect within one rotation.
Controller

Controllers/AuthController.cs: add these actions

csharp
    [HttpPost("refresh")]
    [AllowAnonymous]
    public async Task<IActionResult> Refresh(RefreshTokenRequest request, CancellationToken ct)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var result = await _auth.RefreshAsync(request.RefreshToken, ip, ct);

        return result.Succeeded
            ? Ok(result.Value)
            : Unauthorized(new { error = result.Message });
    }

    // AllowAnonymous on purpose: the access token may already be expired
    [HttpPost("logout")]
    [AllowAnonymous]
    public async Task<IActionResult> Logout(RefreshTokenRequest request, CancellationToken ct)
    {
        await _auth.LogoutAsync(request.RefreshToken, ct);
        return NoContent();
    }

    [HttpPost("logout-all")]
    [Authorize]
    public async Task<IActionResult> LogoutAll(CancellationToken ct)
    {
        if (!Guid.TryParse(User.FindFirst("sub")?.Value, out var userId))
            return Unauthorized();

        await _auth.LogoutAllAsync(userId, ct);
        return NoContent();
    }

No Program.cs changes this step.

Try it out
bash
# 1. Login and keep both tokens (call them REFRESH_1)
curl -k -X POST https://localhost:5001/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"test@example.com","password":"correct-horse-battery"}'

# 2. Refresh: returns a new pair (REFRESH_2)
curl -k -X POST https://localhost:5001/api/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refreshToken":"<REFRESH_1>"}'

# 3. Replay REFRESH_1: 401, and the whole chain is now revoked
curl -k -X POST https://localhost:5001/api/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refreshToken":"<REFRESH_1>"}'

# 4. REFRESH_2 is now dead too: 401
curl -k -X POST https://localhost:5001/api/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refreshToken":"<REFRESH_2>"}'

Step 4 returning 401 confirms reuse detection works. You can also check the RefreshTokens table: the rows should show RevokedAtUtc set and ReplacedByTokenHash linking the chain.

Things to be aware of:

Logout doesn’t invalidate access tokens already issued. They live until they expire (15 minutes max). That’s the standard trade-off for stateless JWTs, and it’s why the lifetime is short.
Clients should serialize refresh calls. If two tabs refresh with the same token at once, one wins and the other gets a 401.
Expired and revoked rows pile up over time. A periodic cleanup job (delete rows expired for more than N days) is worth adding before production.
Directory structure so far
AuthApi/
├── AuthApi.csproj
├── Program.cs
├── appsettings.json
├── appsettings.Development.json
├── Controllers/
│   └── AuthController.cs           ✎ updated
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
│   └── RefreshTokenRequest.cs      ★ new
├── Services/
│   ├── IPasswordService.cs
│   ├── PasswordService.cs
│   ├── PasswordPolicy.cs
│   ├── ITokenService.cs
│   ├── TokenService.cs
│   ├── IAuthService.cs             ✎ updated
│   └── AuthService.cs              ✎ updated
└── Options/
    └── JwtOptions.cs

Next is Step 7, the hardening pass:

Account lockout using the FailedLoginCount and LockoutEndUtc fields we already added
Rate limiting on the auth endpoints
Role-based authorization policies
Security headers
A background cleanup job for old refresh tokens