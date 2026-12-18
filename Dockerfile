# Етап збірки
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src

COPY ["Crypto.Shared/Crypto.Shared.csproj", "Crypto.Shared/"]
COPY ["Crypto.Server/Crypto.Server.csproj", "Crypto.Server/"]
RUN dotnet restore "Crypto.Server/Crypto.Server.csproj"

COPY Crypto.Shared/ Crypto.Shared/
COPY Crypto.Server/ Crypto.Server/
WORKDIR "/src/Crypto.Server"
RUN dotnet publish "Crypto.Server.csproj" -c Release -o /app/publish /p:UseAppHost=false

# Фінальний образ
FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS final
WORKDIR /app
EXPOSE 8080
ENV ASPNETCORE_URLS=http://+:8080
COPY --from=build /app/publish .
ENTRYPOINT ["dotnet", "Crypto.Server.dll"]