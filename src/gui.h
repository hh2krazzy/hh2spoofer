#pragma once
#include "spoofer.h"
#include "cleaner.h"
#include "hvbridge.h"
#include <windows.h>
#include <string>
#include <vector>

class GUI {
public:
    void Init(HWND hwnd);
    void Render();
    bool ShouldClose() const { return close_requested_; }

private:
    enum class Tab { Setup, Spoofer, Cleaners, Info };
    Tab tab_ = Tab::Setup;

    Spoofer spoofer_;
    Cleaner cleaner_;
    HWND hwnd_ = NULL;

    bool close_requested_ = false;
    bool dragging_ = false;
    float drag_x_ = 0, drag_y_ = 0;

    bool spoof_mac_ = true;
    bool spoof_bios_ = true;
    bool spoof_disks_ = true;
    bool spoof_volumes_ = true;
    bool spoof_compname_ = true;
    bool spoof_registry_ = true;
    bool spoof_smbios_ = true;
    bool spoof_gpu_ = true;
    bool spoof_monitors_ = true;
    bool spoof_forensics_ = true;

    bool hv_connected_ = false;
    bool show_reboot_popup_ = false;

    // Info tab cache — invalidate (hwinfo_loaded_ = false) after any spoof
    HWInfo hwinfo_cache_{};
    bool hwinfo_loaded_ = false;

    std::vector<std::string> status_log_;
    void PushLog(const std::string& msg);
    void FlushLogs();

    void ApplyStyle();
    void RenderTitleBar();
    void RenderNav();
    void RenderSetup();
    void RenderSpoofer();
    void RenderCleaners();
    void RenderInfo();
    void RenderLog();
};
