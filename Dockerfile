# syntax=docker/dockerfile:1

# ---- Build stage ----
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Copy only the csproj first so the restore layer is cached until packages change
COPY AuthApi.csproj ./
RUN dotnet restore

COPY . .
RUN dotnet publish AuthApi.csproj -c Release -o /app/publish --no-restore /p:UseAppHost=false

# ---- Runtime stage ----
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app
COPY --from=build /app/publish .

# Plain HTTP inside the container; TLS is terminated by a reverse proxy (see below)
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080

# The aspnet image ships a non-root "app" user; never run the API as root
USER $APP_UID

ENTRYPOINT ["dotnet", "AuthApi.dll"]