# syntax=docker/dockerfile:1

# ---------- Build stage ----------
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Copy the csproj alone first so the restore layer is cached until packages change
COPY AuthApi.csproj ./
RUN dotnet restore

COPY . .
RUN dotnet publish AuthApi.csproj -c Release -o /app/publish --no-restore /p:UseAppHost=false

# ---------- Runtime stage ----------
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app

# Data directory for SQLite, owned by the non-root app user
RUN mkdir /data && chown $APP_UID /data

COPY --from=build /app/publish .

ENV ASPNETCORE_ENVIRONMENT=Production \
    ConnectionStrings__Default="Data Source=/data/authdb.sqlite;Default Timeout=30"

VOLUME /data
USER $APP_UID
EXPOSE 8080

ENTRYPOINT ["dotnet", "AuthApi.dll"]