Step 4: JWT service

We’ll sign access tokens with HS256 using the key from user-secrets. The service also generates refresh tokens (raw value for the client, SHA-256 hash for the DB), which Step 6 will use.

Services/ITokenService.cs

csharp
using AuthApi.Models;

namespace AuthApi.Services;

public record AccessToken(string Token, DateTime ExpiresAtUtc);
public record RefreshTokenPair(string Raw, string Hash);

public interface ITokenService
{
    AccessToken CreateAccessToken(User user);
    RefreshTokenPair GenerateRefreshToken();
    string HashToken(string rawToken);
}

Services/TokenService.cs

csharp
using System.Security.Cryptography;
using System.Text;
using AuthApi.Models;
using AuthApi.Options;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthApi.Services;

public class TokenService : ITokenService
{
    private readonly JwtOptions _opts;
    private readonly JsonWebTokenHandler _handler = new();
    private readonly SigningCredentials _creds;

    public TokenService(IOptions<JwtOptions> options)
    {
        _opts = options.Value;
        var keyBytes = Convert.FromBase64String(_opts.Key);
        _creds = new SigningCredentials(
            new SymmetricSecurityKey(keyBytes), SecurityAlgorithms.HmacSha256);
    }

    public AccessToken CreateAccessToken(User user)
    {
        var expires = DateTime.UtcNow.AddMinutes(_opts.AccessTokenMinutes);

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = _opts.Issuer,
            Audience = _opts.Audience,
            IssuedAt = DateTime.UtcNow,
            NotBefore = DateTime.UtcNow,
            Expires = expires,
            SigningCredentials = _creds,
            Claims = new Dictionary<string, object>
            {
                [JwtRegisteredClaimNames.Sub] = user.Id.ToString(),
                [JwtRegisteredClaimNames.Email] = user.Email,
                [JwtRegisteredClaimNames.Jti] = Guid.NewGuid().ToString(),
                ["role"] = user.Role
            }
        };

        return new AccessToken(_handler.CreateToken(descriptor), expires);
    }

    public RefreshTokenPair GenerateRefreshToken()
    {
        var raw = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(64));
        return new RefreshTokenPair(raw, HashToken(raw));
    }

    // SHA-256 is fine here: the input is 512 bits of randomness, not a password.
    public string HashToken(string rawToken) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(rawToken)));
}

Notes:

JsonWebTokenHandler is the modern, faster handler and the default in recent ASP.NET versions.
Keep the payload minimal: ID, email, role. Never put secrets or PII beyond that in a JWT, since it’s only signed, not encrypted.
The refresh token is a random opaque string, not a JWT, so it can be revoked server-side.
A hex SHA-256 is 64 chars, which fits our HasMaxLength(128) columns.

Program.cs (replace with the version below)

csharp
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

// ---- Authentication / Authorization ----
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.MapInboundClaims = false; // keep "sub" and "role" as-is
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

builder.Services.AddAuthorization();
builder.Services.AddControllers();

var app = builder.Build();

app.UseHttpsRedirection();
app.UseAuthentication();   // must come before UseAuthorization
app.UseAuthorization();
app.MapControllers();

app.Run();

Details worth knowing:

ValidAlgorithms pins HS256, which blocks algorithm-confusion attacks.
ClockSkew defaults to 5 minutes, which quietly extends token life. 30 seconds is tighter and still tolerant.
The app now refuses to start with a missing or weak key.
Directory structure so far
AuthApi/
├── AuthApi.csproj
├── Program.cs                      ✎ updated
├── appsettings.json
├── appsettings.Development.json
├── Controllers/
├── Data/
│   ├── AppDbContext.cs
│   └── Migrations/
├── Models/
│   ├── User.cs
│   └── RefreshToken.cs
├── DTOs/
├── Services/
│   ├── IPasswordService.cs
│   ├── PasswordService.cs
│   ├── PasswordPolicy.cs
│   ├── ITokenService.cs            ★ new
│   └── TokenService.cs             ★ new
└── Options/
    └── JwtOptions.cs

Next is Step 5: DTOs, AuthService, and the register/login endpoints (plus a protected /me endpoint to test the tokens). Say “Next” when you’re ready.