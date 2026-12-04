using AuthApi.Data;
using AuthApi.DTOs;
using AuthApi.Models;
using AuthApi.Options;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.Data.Sqlite;     

namespace AuthApi.Services;

public class AuthService : IAuthService
{
    private const string InvalidCredsMessage = "Invalid email or password.";

    private readonly AppDbContext _db;
    private readonly IPasswordService _passwords;
    private readonly ITokenService _tokens;
    private readonly JwtOptions _jwt;
    private readonly LockoutOptions _lockout;
    private const string InvalidTokenMessage = "Invalid or expired refresh token.";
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

    // 
    public async Task<AuthResult<RegisteredUser>> RegisterAsync(
        RegisterRequest request, CancellationToken ct)
    {
        var passwordError = PasswordPolicy.Validate(request.Password);
        if (passwordError is not null)
            return new(null, AuthFailure.InvalidInput, passwordError);

        var email = NormalizeEmail(request.Email);

        if (await _db.Users.AnyAsync(u => u.Email == email, ct))
            return new(null, AuthFailure.EmailTaken, "Email is already registered.");

        var user = new User
        {
            Email = email,
            PasswordHash = _passwords.Hash(request.Password),
            Role = "User" // never taken from the request
        };

        _db.Users.Add(user);

        try
        {
            await _db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex)
            when (ex.InnerException is SqliteException { SqliteErrorCode: 19 }) // SQLITE_CONSTRAINT
        {
            // Lost a race with a concurrent registration of the same email
            return new(null, AuthFailure.EmailTaken, "Email is already registered.");
        }

        return new(new RegisteredUser(user.Id, user.Email));
    }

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
    private static string NormalizeEmail(string email) =>
        email.Trim().ToLowerInvariant();
}