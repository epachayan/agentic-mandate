# syntax=docker/dockerfile:1.7
FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
WORKDIR /src
COPY Directory.Build.props Directory.Packages.props ./
COPY src/ src/
RUN --mount=type=cache,target=/root/.nuget/packages \
    dotnet publish src/Mandate.Bank.Api -c Release -o /out --nologo -p:TreatWarningsAsErrors=true

# Chiseled: no shell, no package manager, non-root by default.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled
WORKDIR /app
COPY --from=build /out .
ENV DOTNET_gcServer=1 ASPNETCORE_ENVIRONMENT=Production
EXPOSE 8080 8443
ENTRYPOINT ["dotnet", "Mandate.Bank.Api.dll"]
