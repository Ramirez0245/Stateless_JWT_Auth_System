Step 3: Password hashing

We’ll use ASP.NET’s built-in PasswordHasher<T>. It’s part of the shared framework (no extra package), uses PBKDF2-HMAC-SHA512 with a random per-password salt, and embeds the algorithm and iteration count in the hash. That last part lets us upgrade parameters later without breaking existing users. It sits behind our own interface so you can swap in Argon2id later without touching the rest of the app.

Services/IPasswordService.cs

csharp
namespace AuthApi.Services;

public enum PasswordVerifyResult { Failed, Success, SuccessRehashNeeded }

public interface IPasswordService
{
    string Hash(string password);
    PasswordVerifyResult Verify(string hash, string password);
}

Services/PasswordService.cs

csharp
using AuthApi.Models;
using Microsoft.AspNetCore.Identity;

namespace AuthApi.Services;

public class PasswordService : IPasswordService
{
    // OWASP guidance for PBKDF2-HMAC-SHA512 is 210,000+ iterations.
    private readonly PasswordHasher<User> _hasher = new(
        Microsoft.Extensions.Options.Options.Create(
            new PasswordHasherOptions { IterationCount = 210_000 }));

    // The user argument is unused by the default hasher.
    public string Hash(string password) =>
        _hasher.HashPassword(null!, password);

    public PasswordVerifyResult Verify(string hash, string password) =>
        _hasher.VerifyHashedPassword(null!, hash, password) switch
        {
            PasswordVerificationResult.Success => PasswordVerifyResult.Success,
            PasswordVerificationResult.SuccessRehashNeeded => PasswordVerifyResult.SuccessRehashNeeded,
            _ => PasswordVerifyResult.Failed
        };
}

SuccessRehashNeeded is returned when a stored hash uses weaker parameters than the current settings. In Step 5 we’ll re-hash and save on a successful login.

Services/PasswordPolicy.cs

csharp
namespace AuthApi.Services;

public static class PasswordPolicy
{
    public const int MinLength = 12;
    public const int MaxLength = 128; // caps hashing cost per request

    public static string? Validate(string? password)
    {
        if (string.IsNullOrEmpty(password))
            return "Password is required.";
        if (password.Length < MinLength)
            return $"Password must be at least {MinLength} characters.";
        if (password.Length > MaxLength)
            return $"Password must be at most {MaxLength} characters.";
        return null;
    }
}

This follows NIST SP 800-63B: favor length over arbitrary complexity rules, and enforce a maximum so nobody can submit megabyte-sized passwords to burn CPU. For extra hardening, add a breached-password check (for example, the Have I Been Pwned range API) later.

Program.cs (add the registration)

csharp
using AuthApi.Services;
// ...
builder.Services.AddSingleton<IPasswordService, PasswordService>();
Argon2id alternative

Argon2id is the current OWASP first choice, but it requires a third-party package (for example Konscious.Security.Cryptography.Argon2) and you manage the salt and encoding format yourself. PBKDF2 with a high iteration count is FIPS-compliant, fully supported, and perfectly acceptable. If you want Argon2id later, only PasswordService changes.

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
│   ├── IPasswordService.cs         ★ new
│   ├── PasswordService.cs          ★ new
│   └── PasswordPolicy.cs           ★ new
└── Options/
    └── JwtOptions.cs

Next is Step 4: the JWT service (token creation, claims, signing, and wiring up AddAuthentication().AddJwtBearer()). Say “Next” when you’re ready.