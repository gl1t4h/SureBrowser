@echo off
setlocal
cd /d "%~dp0"
set "SUREBROWSER_ADMIN_KEY=%~dp0admin-keys.dat"
dotnet run --project "%~dp0AdminServer.csproj" -c Release -- %*
endlocal
