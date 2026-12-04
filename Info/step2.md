Step 2: Entities, DbContext, and the first migration

Models/User.cs

csharp
namespace AuthApi.Models;

public class User
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Email { get; set; } = "";            // stored lowercase
    public string PasswordHash { get; set; } = "";
    public string Role { get; set; } = "User";

    // Lockout fields (used in Step 7)
    public int FailedLoginCount { get; set; }
    public DateTime? LockoutEndUtc { get; set; }

    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public List<RefreshToken> RefreshTokens { get; set; } = new();
}

Models/RefreshToken.cs

csharp
namespace AuthApi.Models;

public class RefreshToken
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public User User { get; set; } = null!;

    // We store a SHA-256 hash, never the raw token
    public string TokenHash { get; set; } = "";

    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime ExpiresAtUtc { get; set; }
    public DateTime? RevokedAtUtc { get; set; }
    public string? ReplacedByTokenHash { get; set; }
    public string? CreatedByIp { get; set; }

    public bool IsExpired => DateTime.UtcNow >= ExpiresAtUtc;
    public bool IsActive => RevokedAtUtc == null && !IsExpired;
}

Storing only the hash means a database leak doesn’t expose usable refresh tokens. ReplacedByTokenHash lets us detect reuse of a rotated token in Step 6.

Data/AppDbContext.cs

csharp
using AuthApi.Models;
using Microsoft.EntityFrameworkCore;

namespace AuthApi.Data;

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }

    public DbSet<User> Users => Set<User>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<User>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.Email).IsUnique();
            e.Property(x => x.Email).HasMaxLength(255).IsRequired();
            e.Property(x => x.PasswordHash).HasMaxLength(255).IsRequired();
            e.Property(x => x.Role).HasMaxLength(50).IsRequired();
        });

        b.Entity<RefreshToken>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.Property(x => x.TokenHash).HasMaxLength(128).IsRequired();
            e.Property(x => x.ReplacedByTokenHash).HasMaxLength(128);
            e.Property(x => x.CreatedByIp).HasMaxLength(45);
            e.Ignore(x => x.IsExpired);
            e.Ignore(x => x.IsActive);

            e.HasOne(x => x.User)
             .WithMany(u => u.RefreshTokens)
             .HasForeignKey(x => x.UserId)
             .OnDelete(DeleteBehavior.Cascade);
        });
    }
}

Program.cs (register the DbContext and options; we’ll extend this each step)

csharp
using AuthApi.Data;
using AuthApi.Options;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<JwtOptions>(
    builder.Configuration.GetSection(JwtOptions.Section));

var connectionString = builder.Configuration.GetConnectionString("Default")
    ?? throw new InvalidOperationException("Missing connection string 'Default'.");

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseMySql(connectionString, new MySqlServerVersion(new Version(8, 4, 0))));

builder.Services.AddControllers();

var app = builder.Build();

app.UseHttpsRedirection();
app.MapControllers();

app.Run();

Adjust the MySqlServerVersion to match your server. I use a fixed version instead of AutoDetect so the app doesn’t need a live DB connection at startup.

Create the database and user (MySQL)
sql
CREATE DATABASE authdb CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE USER 'authuser'@'localhost' IDENTIFIED BY 'CHANGE_ME';
GRANT ALL PRIVILEGES ON authdb.* TO 'authuser'@'localhost';

Using a dedicated user rather than root is standard practice. For production, trim the grant down to what the app needs, and run migrations with a separate, more privileged account.

Run the first migration
bash
dotnet ef migrations add InitialCreate --output-dir Data/Migrations
dotnet ef database update

You should now have Users and RefreshTokens tables.

Directory structure so far
AuthApi/
├── AuthApi.csproj
├── Program.cs                  ✎ updated
├── appsettings.json
├── appsettings.Development.json
├── Controllers/
├── Data/
│   ├── AppDbContext.cs         ★ new
│   └── Migrations/             ★ new (generated)
├── Models/
│   ├── User.cs                 ★ new
│   └── RefreshToken.cs         ★ new
├── DTOs/
├── Services/
└── Options/
    └── JwtOptions.cs

Next is Step 3: password hashing (PBKDF2 via ASP.NET’s built-in hasher, plus a look at Argon2id as an alternative). Say “Next” when you’re ready.