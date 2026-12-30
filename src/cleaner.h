#pragma once
#include <windows.h>
#include <string>
#include <vector>

class Cleaner {
public:
    bool CleanGeneral();
    bool CleanDrivers();
    bool CleanSteam();
    bool CleanApex();
    bool CleanCOD();
    bool CleanEFT();
    bool CleanFortnite();
    bool CleanPUBG();
    bool CleanRoblox();
    bool CleanRobRun();
    bool CleanSiege();
    bool CleanRust();

    std::vector<std::string>& GetLog() { return log_; }

private:
    std::vector<std::string> log_;
    void Log(const std::string& msg);
    int CleanDir(const std::string& path);
    int CleanReg(HKEY root, const char* subkey);
};
