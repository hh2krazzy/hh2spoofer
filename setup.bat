@echo off
echo [hh2spoofer] Setting up dependencies...

if not exist vendor\imgui (
    echo Cloning Dear ImGui v1.91.8...
    git clone --depth 1 --branch v1.91.8 https://github.com/ocornut/imgui.git vendor/imgui
    if errorlevel 1 (
        echo ERROR: git clone failed. Install Git and retry.
        exit /b 1
    )
) else (
    echo Dear ImGui already present.
)

echo.
echo [hh2spoofer] Setup complete.
echo.
echo Build with:
echo   mkdir build ^&^& cd build
echo   cmake .. -G "Visual Studio 17 2022" -A x64
echo   cmake --build . --config Release
echo.
pause
