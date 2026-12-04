Dockerizing AuthApi for production behind Nginx

The setup is: Nginx on the Ubuntu host terminates TLS and proxies to the container on 127.0.0.1:8080. The container serves plain HTTP and talks to MySQL over the network. It doesn't run MySQL itself.

Two code changes are required for this setup:

Forwarded headers. Behind a proxy, RemoteIpAddress is the proxy's address, so without this change the rate limiter and lockout would see every client as one IP. I flagged this in Step 7.
HTTPS redirect and HSTS move to Nginx. The container never sees TLS, so the app-level redirect only produces the port warning you hit earlier.
Directory structure
AuthApi/
├── AuthApi.csproj
├── Program.cs                      ✎ updated
├── appsettings.json                ✎ updated
├── appsettings.Development.json    ✎ updated
├── Dockerfile                      ★ new
├── .dockerignore                   ★ new
├── docker-compose.yml              ★ new
├── .env.production                 ★ new (server only, never committed)
├── deploy/
│   ├── nginx/
│   │   └── authapi.conf            ★ new
│   └── migrate.sql                 ★ new (generated)
├── Controllers/
├── Data/
├── Models/
├── DTOs/
├── Services/
└── Options/
1. Move secrets out of the image

Anything in appsettings.json is baked into the image. Remove the ConnectionStrings block from it and keep that block only in appsettings.Development.json, which the .dockerignore below excludes.

appsettings.json

json
{
  "Jwt": {
    "Issuer": "AuthApi",
    "Audience": "AuthApiClients",
    "AccessTokenMinutes": 15,
    "RefreshTokenDays": 7
  },
  "Lockout": {
    "MaxFailedAttempts": 5,
    "LockoutMinutes": 15
  },
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft.AspNetCore": "Warning"
    }
  },
  "AllowedHosts": "api.example.com"
}

appsettings.Development.json

json
{
  "ConnectionStrings": {
    "Default": "Server=localhost;Port=3306;Database=authdb;User=authuser;Password=CHANGE_ME;"
  }
}

Because the production connection string is now only supplied by the environment, the app's existing ?? throw check makes it fail fast if you forget it. Replace api.example.com in AllowedHosts with your real domain.

2. Program.cs

This is the full file again, so nothing gets missed. The changes are the forwarded-headers block, the health check, and the dev-only HTTPS redirect (HSTS is gone, because Nginx sets it).

csharp
using System.Threading.RateLimiting;
using AuthApi.Data;
using AuthApi.Options;
using AuthApi.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.HttpOverrides;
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

// ---- Forwarded headers (trust only the configured proxy networks) ----
var proxyNetworks = builder.Configuration
    .GetSection("ForwardedHeaders:KnownNetworks").Get<string[]>() ?? [];

builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.ForwardLimit = 1;
    o.KnownIPNetworks.Clear();
    o.KnownProxies.Clear();
    foreach (var network in proxyNetworks)
        o.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(network));
});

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

builder.Services.AddHealthChecks();   // liveness only: no DB call
builder.Services.AddControllers();

var app = builder.Build();

// Must be first: everything below (rate limiter, lockout IPs) needs the real client IP
app.UseForwardedHeaders();

// In production TLS ends at Nginx, which also sets HSTS
if (app.Environment.IsDevelopment())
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
app.UseAuthentication();
app.UseAuthorization();
app.MapHealthChecks("/health");
app.MapControllers();

app.Run();

In .NET 10, KnownNetworks is obsolete in favor of KnownIPNetworks, which is what the code uses. If your SDK version complains about the type, that line is the one to adjust.

3. Dockerfile
dockerfile
# syntax=docker/dockerfile:1

# ---- Build ----
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Copy the csproj first so the restore layer is cached until dependencies change
COPY AuthApi.csproj ./
RUN dotnet restore

COPY . .
RUN dotnet publish AuthApi.csproj -c Release -o /app/publish --no-restore /p:UseAppHost=false

# ---- Runtime ----
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app
COPY --from=build /app/publish .

ENV ASPNETCORE_ENVIRONMENT=Production

# The image ships a non-root "app" user; never run the API as root
USER $APP_UID

# The image listens on 8080 by default (ASPNETCORE_HTTP_PORTS=8080)
EXPOSE 8080
ENTRYPOINT ["dotnet", "AuthApi.dll"]

.dockerignore

**/bin/
**/obj/
.git/
.vs/
.vscode/
*.user
.env*
appsettings.Development.json
Dockerfile
docker-compose*.yml
deploy/
4. docker-compose.yml
yaml
services:
  api:
    image: authapi:${TAG:-latest}
    build: .
    restart: unless-stopped
    env_file: .env.production
    environment:
      ASPNETCORE_ENVIRONMENT: Production
      # Trust X-Forwarded-* only from the Docker network below (where Nginx's traffic arrives from)
      ForwardedHeaders__KnownNetworks__0: 172.28.0.0/16
    ports:
      - "127.0.0.1:8080:8080"     # loopback only: reachable by Nginx, not the internet
    networks:
      - backend
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    healthcheck:
      # The runtime image has no curl, so this uses bash's /dev/tcp
      test: ["CMD", "bash", "-c", 'exec 3<>/dev/tcp/127.0.0.1/8080; printf "GET /health HTTP/1.0\r\n\r\n" >&3; head -n 1 <&3 | grep -q " 200 "']
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 20s
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

networks:
  backend:
    ipam:
      config:
        - subnet: 172.28.0.0/16

A few details:

The fixed subnet gives you a known range to trust for forwarded headers. When Nginx (on the host) connects to the published port, the container sees the source as the bridge gateway, which falls inside that range.
127.0.0.1:8080:8080 matters. Without the 127.0.0.1 prefix, Docker publishes the port on all interfaces and bypasses your firewall rules (Docker edits iptables directly, so ufw doesn't block it).
Logs go to stdout, which docker compose logs reads, and rotation keeps them from filling the disk.
5. Environment file (on the server only)

.env.production

bash
ConnectionStrings__Default='Server=DB_HOST;Port=3306;Database=authdb;User=authuser;Password=REAL_PASSWORD;SslMode=Required;'
Jwt__Key='PASTE_GENERATED_KEY'
Jwt__Issuer=AuthApi
Jwt__Audience=AuthApiClients

Generate the key without line breaks, because openssl rand -base64 64 wraps its output and a newline would break the file:

bash
openssl rand -base64 64 | tr -d '\n'

Then lock the file down and keep it out of git:

bash
chmod 600 .env.production
echo ".env.production" >> .gitignore

The double underscore (__) is how environment variables map to nested config sections. Use single quotes so a $ in a password isn't treated as a variable.

MySQL location notes:

Managed or remote MySQL: put its hostname in DB_HOST and keep SslMode=Required.
MySQL on the same Ubuntu host: add extra_hosts: ["host.docker.internal:host-gateway"] to the service and use Server=host.docker.internal. MySQL must listen on the Docker bridge address (not just 127.0.0.1), and the grant must allow that range, for example 'authuser'@'172.28.%'. Allow port 3306 only from that subnet in your firewall.
6. Nginx

deploy/nginx/authapi.conf (copy to /etc/nginx/sites-available/, then symlink into sites-enabled/)

nginx
upstream authapi {
    server 127.0.0.1:8080;
    keepalive 16;
}

server {
    listen 80;
    server_name api.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    http2 on;
    server_name api.example.com;

    ssl_certificate     /etc/letsencrypt/live/api.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/api.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    client_max_body_size 64k;       # auth payloads are tiny

    # Keep the health endpoint internal
    location = /health { return 404; }

    location / {
        proxy_pass http://authapi;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;   # not $proxy_add_x_forwarded_for
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 30s;
    }
}

X-Forwarded-For $remote_addr overwrites whatever the client sent. With $proxy_add_x_forwarded_for, a client could prepend a fake IP and dodge the rate limiter. Since Nginx is your only edge here, overwriting is correct.

If you don't have a certificate yet, sudo certbot --nginx -d api.example.com will obtain one and configure renewal.

7. Database migrations

Don't call Database.Migrate() at app startup in production. With multiple instances they race, and the app would need schema-altering privileges, which we said it shouldn't have. Generate an idempotent script instead and apply it with an admin account:

bash
# On your dev machine
dotnet ef migrations script --idempotent -o deploy/migrate.sql

# Apply from a machine that can reach the DB
mysql -h DB_HOST -u admin_user -p authdb < deploy/migrate.sql

The script is safe to run repeatedly, so run it on every deploy that includes a new migration, before starting the new container. The app's authuser then only needs SELECT, INSERT, UPDATE, DELETE on authdb.

8. Deploy

On the Ubuntu server, with Docker Engine and the Compose plugin installed:

bash
# Get the code onto the server (git clone, or copy the project folder), then:
docker compose build
docker compose up -d

docker compose ps          # STATUS should become "healthy"
docker compose logs -f api

sudo nginx -t && sudo systemctl reload nginx

For updates, rebuild and recreate: docker compose up -d --build. To keep rollbacks easy, build with a version tag (TAG=1.0.1 docker compose build) and start the one you want (TAG=1.0.1 docker compose up -d). If you have a CI pipeline, build there, push to a registry, and have the server just docker compose pull && docker compose up -d.

Verify it works
bash
# Should be 401 (the route exists and auth is enforced)
curl -s -o /dev/null -w "%{http_code}\n" https://api.example.com/api/auth/me

# Should be 404 externally (health is blocked at Nginx)
curl -s -o /dev/null -w "%{http_code}\n" https://api.example.com/health

Then confirm forwarded headers work: register, log in through the public URL, and check the RefreshTokens table.

sql
SELECT CreatedByIp, CreatedAtUtc FROM RefreshTokens ORDER BY CreatedAtUtc DESC LIMIT 1;

CreatedByIp should be your real public IP. If it shows 172.28.0.1, the proxy headers aren't being trusted. Re-check that ForwardedHeaders__KnownNetworks__0 matches the compose subnet. This matters because the rate limiter and audit trail depend on it.

Also keep in mind that with read_only: true, the container can't write anywhere except /tmp. If you later add something that writes files (file logging, uploads), mount a volume for it.

If you want to continue, I can set up a GitHub Actions pipeline that builds the image, pushes it to a registry, and deploys over SSH, or a local docker-compose.dev.yml that adds a MySQL container for development.