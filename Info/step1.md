Here’s the plan and the target structure. We’ll build it in this order:

Project setup and packages
Entities and DbContext (MySQL)
Password hashing
JWT service
Register/login endpoints
Refresh tokens with rotation
Hardening (lockout, rate limiting, roles)
Target directory structure
AuthApi/
├── AuthApi.csproj
├── Program.cs
├── appsettings.json
├── appsettings.Development.json
├── Controllers/
│   └── AuthController.cs
├── Data/
│   ├── AppDbContext.cs
│   └── Migrations/
├── Models/
│   ├── User.cs
│   └── RefreshToken.cs
├── DTOs/
│   ├── RegisterRequest.cs
│   ├── LoginRequest.cs
│   └── AuthResponse.cs
├── Services/
│   ├── ITokenService.cs
│   ├── TokenService.cs
│   ├── IAuthService.cs
│   └── AuthService.cs
└── Options/
    └── JwtOptions.cs
Step 1: Project setup
bash
dotnet new webapi -n AuthApi --framework net10.0 --use-controllers
cd AuthApi

dotnet add package Microsoft.AspNetCore.Authentication.JwtBearer
dotnet add package Microsoft.EntityFrameworkCore.Design
dotnet add package Pomelo.EntityFrameworkCore.MySql
dotnet tool install --global dotnet-ef

Pomelo is the most widely used MySQL provider for EF Core. Make sure the version you install targets EF Core 10.

appsettings.json

json
{
  "ConnectionStrings": {
    "Default": "Server=localhost;Port=3306;Database=authdb;User=authuser;Password=CHANGE_ME;"
  },
  "Jwt": {
    "Issuer": "AuthApi",
    "Audience": "AuthApiClients",
    "AccessTokenMinutes": 15,
    "RefreshTokenDays": 7
  }
}

The JWT signing key does not go in this file. Store it with user-secrets in development:

bash
dotnet user-secrets init
dotnet user-secrets set "Jwt:Key" "$(openssl rand -base64 64)"

In production, use environment variables or a secrets manager (Azure Key Vault, AWS Secrets Manager).

Options/JwtOptions.cs

csharp
namespace AuthApi.Options;

public class JwtOptions
{
    public const string Section = "Jwt";

    public string Issuer { get; set; } = "";
    public string Audience { get; set; } = "";
    public string Key { get; set; } = "";
    public int AccessTokenMinutes { get; set; } = 15;
    public int RefreshTokenDays { get; set; } = 7;
}

Short-lived access tokens (15 min) plus rotating refresh tokens is the industry standard pattern we’ll build toward.

Want me to move on to Step 2 (entities, DbContext, and the first migration)?