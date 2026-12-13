FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY src/Cw.Contracts/Cw.Contracts.csproj src/Cw.Contracts/
COPY src/Cw.Server/Cw.Server.csproj src/Cw.Server/
RUN dotnet restore src/Cw.Server/Cw.Server.csproj

COPY src/Cw.Contracts/ src/Cw.Contracts/
COPY src/Cw.Server/ src/Cw.Server/
RUN dotnet publish src/Cw.Server/Cw.Server.csproj -c Release --no-restore -o /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app/publish/ ./
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "Cw.Server.dll"]
