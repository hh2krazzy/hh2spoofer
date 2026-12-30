#include "gui.h"
#include "utils.h"
#include "imgui.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"
#include <cstdio>

static ImFont* font_main = nullptr;
static ImFont* font_title = nullptr;

void GUI::PushLog(const std::string& msg) {
    status_log_.push_back(msg);
    if (status_log_.size() > 200)
        status_log_.erase(status_log_.begin());
}

void GUI::FlushLogs() {
    for (auto& m : spoofer_.GetLog()) PushLog(m);
    spoofer_.GetLog().clear();
    for (auto& m : cleaner_.GetLog()) PushLog(m);
    cleaner_.GetLog().clear();
}

void GUI::ApplyStyle() {
    ImGuiStyle& s = ImGui::GetStyle();

    s.WindowPadding     = {10, 10};
    s.FramePadding      = {8, 5};
    s.ItemSpacing       = {8, 6};
    s.ItemInnerSpacing  = {6, 4};
    s.ScrollbarSize     = 10;
    s.GrabMinSize       = 8;

    s.WindowRounding    = 0;
    s.ChildRounding     = 3;
    s.FrameRounding     = 3;
    s.GrabRounding      = 2;
    s.ScrollbarRounding = 2;
    s.TabRounding       = 2;

    s.WindowBorderSize  = 0;
    s.ChildBorderSize   = 1;
    s.FrameBorderSize   = 0;

    ImVec4* c = s.Colors;

    c[ImGuiCol_WindowBg]             = {0.051f, 0.051f, 0.051f, 1.0f};
    c[ImGuiCol_ChildBg]              = {0.067f, 0.067f, 0.067f, 1.0f};
    c[ImGuiCol_PopupBg]              = {0.082f, 0.082f, 0.082f, 1.0f};
    c[ImGuiCol_Border]               = {0.14f, 0.14f, 0.14f, 1.0f};

    c[ImGuiCol_FrameBg]              = {0.098f, 0.098f, 0.098f, 1.0f};
    c[ImGuiCol_FrameBgHovered]       = {0.13f, 0.13f, 0.13f, 1.0f};
    c[ImGuiCol_FrameBgActive]        = {0.16f, 0.16f, 0.16f, 1.0f};

    c[ImGuiCol_TitleBg]              = {0.051f, 0.051f, 0.051f, 1.0f};
    c[ImGuiCol_TitleBgActive]        = {0.051f, 0.051f, 0.051f, 1.0f};

    c[ImGuiCol_Button]               = {0.118f, 0.118f, 0.118f, 1.0f};
    c[ImGuiCol_ButtonHovered]        = {0.17f, 0.17f, 0.17f, 1.0f};
    c[ImGuiCol_ButtonActive]         = {0.22f, 0.22f, 0.22f, 1.0f};

    c[ImGuiCol_Header]               = {0.118f, 0.118f, 0.118f, 1.0f};
    c[ImGuiCol_HeaderHovered]        = {0.17f, 0.17f, 0.17f, 1.0f};
    c[ImGuiCol_HeaderActive]         = {0.22f, 0.22f, 0.22f, 1.0f};

    c[ImGuiCol_Text]                 = {0.78f, 0.78f, 0.78f, 1.0f};
    c[ImGuiCol_TextDisabled]         = {0.33f, 0.33f, 0.33f, 1.0f};

    c[ImGuiCol_Separator]            = {0.14f, 0.14f, 0.14f, 1.0f};
    c[ImGuiCol_SeparatorHovered]     = {0.22f, 0.22f, 0.22f, 1.0f};

    c[ImGuiCol_ScrollbarBg]          = {0.051f, 0.051f, 0.051f, 1.0f};
    c[ImGuiCol_ScrollbarGrab]        = {0.17f, 0.17f, 0.17f, 1.0f};
    c[ImGuiCol_ScrollbarGrabHovered] = {0.22f, 0.22f, 0.22f, 1.0f};
    c[ImGuiCol_ScrollbarGrabActive]  = {0.28f, 0.28f, 0.28f, 1.0f};

    c[ImGuiCol_CheckMark]            = {0.55f, 0.55f, 0.55f, 1.0f};
    c[ImGuiCol_SliderGrab]           = {0.33f, 0.33f, 0.33f, 1.0f};

    c[ImGuiCol_Tab]                  = {0.067f, 0.067f, 0.067f, 1.0f};
    c[ImGuiCol_TabHovered]           = {0.15f, 0.15f, 0.15f, 1.0f};
    c[ImGuiCol_TabSelected]          = {0.118f, 0.118f, 0.118f, 1.0f};

    c[ImGuiCol_ResizeGrip]           = {0.14f, 0.14f, 0.14f, 0.0f};
}

void GUI::Init(HWND hwnd) {
    hwnd_ = hwnd;
    ApplyStyle();

    ImGuiIO& io = ImGui::GetIO();
    font_main = io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeui.ttf", 15.0f);
    font_title = io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeuib.ttf", 15.0f);
    if (!font_main) font_main = io.Fonts->AddFontDefault();
    if (!font_title) font_title = font_main;

    PushLog("Ready");
    if (Utils::IsAdmin())
        PushLog("Running as administrator");
    else
        PushLog("WARNING: Not running as admin");

    hv_connected_ = HVBridge::IsLoaded();
    if (hv_connected_)
        PushLog("Hypervisor connected");
    else
        PushLog("WARNING: driver required");
}

void GUI::RenderTitleBar() {
    ImVec2 size = ImGui::GetWindowSize();

    ImGui::PushFont(font_title);
    ImGui::SetCursorPos({12, 8});
    ImGui::TextColored({0.45f, 0.45f, 0.45f, 1.0f}, "hh2spoofer");
    ImGui::PopFont();

    float btn_w = 28;
    float btn_h = 20;
    ImDrawList* dl = ImGui::GetWindowDrawList();

    ImGui::SetCursorPos({size.x - btn_w * 2 - 16, 6});
    ImVec2 min_pos = ImGui::GetCursorScreenPos();
    if (ImGui::Button("##min", {btn_w, btn_h}))
        ShowWindow(hwnd_, SW_MINIMIZE);
    dl->AddLine({min_pos.x + 7, min_pos.y + btn_h * 0.5f},
                {min_pos.x + btn_w - 7, min_pos.y + btn_h * 0.5f},
                IM_COL32(200, 200, 200, 255), 1.5f);

    ImGui::SameLine();
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, {0.6f, 0.15f, 0.15f, 1.0f});
    ImVec2 cls_pos = ImGui::GetCursorScreenPos();
    if (ImGui::Button("##close", {btn_w, btn_h}))
        close_requested_ = true;
    float cx = cls_pos.x + btn_w * 0.5f;
    float cy = cls_pos.y + btn_h * 0.5f;
    dl->AddLine({cx - 5, cy - 5}, {cx + 5, cy + 5}, IM_COL32(200, 200, 200, 255), 1.5f);
    dl->AddLine({cx + 5, cy - 5}, {cx - 5, cy + 5}, IM_COL32(200, 200, 200, 255), 1.5f);
    ImGui::PopStyleColor();

    RECT wr;
    GetWindowRect(hwnd_, &wr);
    POINT cursor;
    GetCursorPos(&cursor);
    bool in_title = cursor.y >= wr.top && cursor.y <= wr.top + 34 &&
                    cursor.x >= wr.left && cursor.x <= wr.right - (int)(btn_w * 2 + 20);

    if (in_title && ImGui::IsMouseClicked(0)) {
        dragging_ = true;
        drag_x_ = (float)(cursor.x - wr.left);
        drag_y_ = (float)(cursor.y - wr.top);
    }
    if (dragging_ && ImGui::IsMouseDown(0)) {
        SetWindowPos(hwnd_, NULL, (int)(cursor.x - drag_x_), (int)(cursor.y - drag_y_),
                     0, 0, SWP_NOSIZE | SWP_NOZORDER);
    }
    if (!ImGui::IsMouseDown(0)) dragging_ = false;

    ImGui::SetCursorPosY(34);
    ImGui::Separator();
    ImGui::Spacing();
}

void GUI::RenderNav() {
    ImGui::BeginChild("##nav", {110, -26}, ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar);
    ImGui::Spacing();

    auto NavBtn = [&](const char* label, Tab t) {
        bool selected = (tab_ == t);
        if (selected) {
            ImGui::PushStyleColor(ImGuiCol_Button, {0.17f, 0.17f, 0.17f, 1.0f});
            ImGui::PushStyleColor(ImGuiCol_Text, {0.9f, 0.9f, 0.9f, 1.0f});
        }
        if (ImGui::Button(label, {94, 28})) tab_ = t;
        if (selected) ImGui::PopStyleColor(2);
    };

    NavBtn("SETUP", Tab::Setup);
    NavBtn("SPOOFER", Tab::Spoofer);
    NavBtn("CLEANERS", Tab::Cleaners);
    NavBtn("INFO", Tab::Info);

    ImGui::EndChild();
}

void GUI::RenderSetup() {
    ImGui::BeginChild("##setup_content", {0, -26}, ImGuiChildFlags_Borders);
    ImGui::Spacing();

    ImGui::PushFont(font_title);
    ImGui::TextColored({0.5f, 0.5f, 0.5f, 1.0f}, "SETUP");
    ImGui::PopFont();
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    DWORD hvci = Utils::RegGetDword(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        "Enabled", 0);

    DWORD blocklist = Utils::RegGetDword(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
        "VulnerableDriverBlocklistEnable", 0);

    DWORD secboot = Utils::RegGetDword(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        "UEFISecureBootEnabled", 0);

    auto StatusRow = [](const char* label, bool good, const char* bad_text, const char* good_text) {
        ImGui::Text("%s", label);
        ImGui::SameLine(200);
        if (good)
            ImGui::TextColored({0.3f, 0.7f, 0.3f, 1.0f}, "%s", good_text);
        else
            ImGui::TextColored({0.7f, 0.3f, 0.3f, 1.0f}, "%s", bad_text);
    };

    ImGui::TextColored({0.4f, 0.4f, 0.4f, 1.0f}, "SYSTEM CHECKS");
    ImGui::Spacing();

    HVBridge::CpuVendor cpuVendor = HVBridge::DetectCpuVendor();
    bool hyperv = HVBridge::IsHyperVPresent();

    ImGui::Text("CPU");
    ImGui::SameLine(200);
    if (cpuVendor == HVBridge::VendorAMD)
        ImGui::TextColored({0.3f, 0.7f, 0.3f, 1.0f}, "AMD SVM");
    else if (cpuVendor == HVBridge::VendorIntel)
        ImGui::TextColored({0.3f, 0.7f, 0.3f, 1.0f}, "Intel VT-x");
    else
        ImGui::TextColored({0.7f, 0.3f, 0.3f, 1.0f}, "UNSUPPORTED");
    ImGui::Spacing();

    StatusRow("HVCI", hvci == 0, "ENABLED", "DISABLED");
    ImGui::Spacing();
    StatusRow("Driver Blocklist", blocklist == 0, "ENABLED", "DISABLED");
    ImGui::Spacing();
    StatusRow("Secure Boot", secboot == 0, "ENABLED", "DISABLED");
    ImGui::Spacing();
    StatusRow("Hyper-V / VBS", !hyperv, "ACTIVE (blocks HV)", "OFF");
    ImGui::Spacing();

    ImGui::Text("Hypervisor");
    ImGui::SameLine(200);
    if (hv_connected_)
        ImGui::TextColored({0.3f, 0.7f, 0.3f, 1.0f}, "CONNECTED");
    else
        ImGui::TextColored({0.7f, 0.3f, 0.3f, 1.0f}, "NOT LOADED");

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    bool needs_fix = (hvci != 0 || blocklist != 0 || hyperv);

    if (needs_fix) {
        ImGui::PushStyleColor(ImGuiCol_Button, {0.5f, 0.15f, 0.15f, 1.0f});
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, {0.6f, 0.2f, 0.2f, 1.0f});
        if (ImGui::Button("Disable & Reboot", {150, 30})) {
            show_reboot_popup_ = true;
        }
        ImGui::PopStyleColor(2);
    } else {
        ImGui::TextColored({0.3f, 0.7f, 0.3f, 1.0f}, "All protections disabled, ready to load driver");
    }

    ImGui::SameLine();
    if (ImGui::Button("Refresh", {80, 30})) {
        hv_connected_ = HVBridge::IsLoaded();
        if (hv_connected_)
            PushLog("Hypervisor connected");
    }

    if (secboot != 0) {
        ImGui::Spacing();
        ImGui::TextColored({0.6f, 0.5f, 0.2f, 1.0f}, "Secure Boot is ON. Disable in BIOS settings.");
    }

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    ImGui::TextColored({0.4f, 0.4f, 0.4f, 1.0f}, "STEPS");
    ImGui::Spacing();
    ImGui::TextColored({0.55f, 0.55f, 0.55f, 1.0f}, "1. Disable Secure Boot in BIOS");
    ImGui::TextColored({0.55f, 0.55f, 0.55f, 1.0f}, "2. Click Disable & Reboot above");
    ImGui::TextColored({0.55f, 0.55f, 0.55f, 1.0f}, "3. Load the hypervisor driver");
    ImGui::TextColored({0.55f, 0.55f, 0.55f, 1.0f}, "4. Launch hh2spoofer");
    ImGui::TextColored({0.55f, 0.55f, 0.55f, 1.0f}, "5. Go to SPOOFER tab and spoof");

    ImGui::EndChild();
}

void GUI::RenderSpoofer() {
    ImGui::BeginChild("##spoof_content", {0, -26}, ImGuiChildFlags_Borders);
    ImGui::Spacing();

    ImGui::PushFont(font_title);
    ImGui::TextColored({0.5f, 0.5f, 0.5f, 1.0f}, "SPOOFER");
    ImGui::PopFont();

    // Show "CONNECTED (AMD SVM)" / "CONNECTED (Intel VT-x)" / "NO DRIVER"
    char hv_buf[64];
    if (hv_connected_) {
        snprintf(hv_buf, sizeof(hv_buf), "CONNECTED (%s)",
                 HVBridge::VendorName(HVBridge::GetLoadedVendor()));
    } else {
        HVBridge::CpuVendor v = HVBridge::DetectCpuVendor();
        snprintf(hv_buf, sizeof(hv_buf), "NO DRIVER (%s)", HVBridge::VendorName(v));
    }
    ImVec4 hv_color = hv_connected_ ? ImVec4{0.3f, 0.7f, 0.3f, 1.0f} : ImVec4{0.7f, 0.3f, 0.3f, 1.0f};
    ImGui::SameLine(ImGui::GetContentRegionAvail().x - ImGui::CalcTextSize(hv_buf).x);
    ImGui::TextColored(hv_color, "%s", hv_buf);

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    float w = ImGui::GetContentRegionAvail().x;
    float btn_w = 70;

    auto SpoofRow = [&](const char* label, bool& checked, auto fn) {
        ImGui::Checkbox(("##" + std::string(label)).c_str(), &checked);
        ImGui::SameLine();
        ImGui::Text("%s", label);
        ImGui::SameLine(w - btn_w - 8);
        if (ImGui::Button(("Spoof##" + std::string(label)).c_str(), {btn_w, 0})) {
            fn();
            hwinfo_loaded_ = false;  // invalidate Info tab cache
            FlushLogs();
        }
    };

    SpoofRow("MAC Address", spoof_mac_, [&]{ spoofer_.SpoofMAC(); });
    ImGui::Spacing();
    SpoofRow("BIOS / SMBIOS", spoof_bios_, [&]{ spoofer_.SpoofBIOS(); });
    ImGui::Spacing();
    SpoofRow("Disk Serials", spoof_disks_, [&]{ spoofer_.SpoofDiskSerials(); });
    ImGui::Spacing();
    SpoofRow("Volume IDs", spoof_volumes_, [&]{ spoofer_.SpoofVolumes(); });
    ImGui::Spacing();
    SpoofRow("Computer Name", spoof_compname_, [&]{ spoofer_.SpoofComputerName(); });
    ImGui::Spacing();
    SpoofRow("Registry Traces", spoof_registry_, [&]{ spoofer_.SpoofRegistryTraces(); });
    ImGui::Spacing();
    SpoofRow("SMBIOS UUID", spoof_smbios_, [&]{ spoofer_.SpoofSMBIOS(); });
    ImGui::Spacing();
    SpoofRow("GPU / VBIOS", spoof_gpu_, [&]{ spoofer_.SpoofGPU(); });
    ImGui::Spacing();
    SpoofRow("Monitors / EDID", spoof_monitors_, [&]{ spoofer_.SpoofMonitors(); });
    ImGui::Spacing();
    SpoofRow("Forensic Traces", spoof_forensics_, [&]{ spoofer_.SpoofForensics(); });

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    if (ImGui::Button("Spoof Selected", {130, 30})) {
        if (!hv_connected_) {
            hv_connected_ = HVBridge::IsLoaded();
            if (hv_connected_)
                PushLog("Hypervisor connected");
        }

        if (!hv_connected_) {
            PushLog("ERROR: Driver not loaded");
        } else {
            bool hv_did_smbios = false, hv_did_disk = false, hv_did_mac = false;

            PushLog("Processing...");
            HWInfo hw = spoofer_.GetHWInfo();

            std::string hv_mfg, hv_prod, hv_serial, hv_brd, hv_ch;
            if (spoof_bios_ || spoof_smbios_) {
                hv_serial = Utils::RandomSerial(16);
                uint8_t uuid[16];
                for (int i = 0; i < 16; i++) uuid[i] = (uint8_t)(Utils::RNG()() & 0xFF);
                uuid[6] = (uuid[6] & 0x0F) | 0x40;
                uuid[8] = (uuid[8] & 0x3F) | 0x80;
                struct BP { const char* m; const char* p; };
                static const BP hv_boards[] = {
                    {"ASUSTeK Computer Inc.", "PRIME B550-PLUS"},
                    {"ASUSTeK Computer Inc.", "ROG STRIX B550-F GAMING"},
                    {"ASUSTeK Computer Inc.", "TUF GAMING B560M-PLUS"},
                    {"ASUSTeK Computer Inc.", "PRIME Z590-A"},
                    {"ASUSTeK Computer Inc.", "ProArt B660-CREATOR"},
                    {"ASUSTeK Computer Inc.", "ROG MAXIMUS Z790 HERO"},
                    {"Micro-Star International Co., Ltd.", "MAG B550 TOMAHAWK"},
                    {"Micro-Star International Co., Ltd.", "MAG Z690 TOMAHAWK"},
                    {"Gigabyte Technology Co., Ltd.", "B550 AORUS PRO AC"},
                    {"Gigabyte Technology Co., Ltd.", "Z690 GAMING X"},
                };
                auto& bp = hv_boards[Utils::RNG()() % 10];
                hv_mfg = bp.m;
                static const char* hv_prods[] = {
                    "System Product Name", "All Series", "To Be Filled By O.E.M.",
                    "Default string", "INVALID"
                };
                hv_prod = hv_prods[Utils::RNG()() % 5];
                hv_brd = Utils::RandomSerial(12);
                hv_ch = Utils::RandomSerial(12);
                bool ok = HVBridge::HVSpoofSMBIOS(hv_serial.c_str(), uuid, hv_mfg.c_str(),
                    hv_prod.c_str(), hv_brd.c_str(), hv_ch.c_str());
                PushLog(ok ? "Phase 1 OK" : "Phase 1 unavailable");
                hv_did_smbios = ok;
            }

            if (spoof_disks_ && !hw.disk_serials.empty()) {
                for (auto& ds : hw.disk_serials) {
                    std::string newSer = Utils::VendorDiskSerial(ds);
                    bool ok = HVBridge::HVSpoofDisk(ds.c_str(), newSer.c_str());
                    PushLog(ok ? "Phase 2 OK" : "Phase 2 unavailable");
                    if (ok) hv_did_disk = true;
                }
            }

            if (spoof_mac_ && !hw.mac_address.empty()) {
                uint8_t oldMAC[6] = {};
                unsigned int b[6];
                if (sscanf_s(hw.mac_address.c_str(), "%02X:%02X:%02X:%02X:%02X:%02X",
                    &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
                    for (int i = 0; i < 6; i++) oldMAC[i] = (uint8_t)b[i];
                    uint8_t newMAC[6];
                    static const uint8_t oui_table[][3] = {
                        {0x00,0x1B,0x21}, {0x3C,0x97,0x0E}, {0x48,0x21,0x0B},
                        {0x68,0x05,0xCA}, {0xA4,0xBB,0x6D}, {0x00,0xE0,0x4C},
                        {0xBC,0x5F,0xF4}, {0xD8,0xBB,0x2C}, {0x00,0x10,0x18},
                        {0x20,0x04,0x0F}, {0x00,0x0E,0x6D}, {0x9C,0x6B,0x00},
                        {0xF0,0xD5,0xBF}, {0x70,0x77,0x81},
                    };
                    auto& oui = oui_table[Utils::RNG()() % 14];
                    newMAC[0] = oui[0]; newMAC[1] = oui[1]; newMAC[2] = oui[2];
                    for (int i = 3; i < 6; i++) newMAC[i] = (uint8_t)(Utils::RNG()() & 0xFF);
                    bool ok = HVBridge::HVSpoofMAC(oldMAC, newMAC);
                    PushLog(ok ? "Phase 3 OK" : "Phase 3 unavailable");
                    hv_did_mac = ok;
                }
            }

            if (spoof_bios_) spoofer_.SpoofBIOS();
            if (spoof_disks_ && !hv_did_disk) spoofer_.SpoofDiskSerials();
            if (spoof_volumes_) spoofer_.SpoofVolumes();
            if (spoof_compname_) spoofer_.SpoofComputerName();
            if (spoof_registry_) spoofer_.SpoofRegistryTraces();
            if (spoof_smbios_) spoofer_.SpoofSMBIOS();
            if (spoof_mac_ && !hv_did_mac) spoofer_.SpoofMAC();
            if (spoof_gpu_) spoofer_.SpoofGPU();
            if (spoof_monitors_) spoofer_.SpoofMonitors();
            if (spoof_forensics_) spoofer_.SpoofForensics();

            PushLog("Complete");
        }
        hwinfo_loaded_ = false;  // invalidate Info tab cache
        FlushLogs();
    }

    ImGui::SameLine();

    ImGui::PushStyleColor(ImGuiCol_Button, {0.15f, 0.08f, 0.08f, 1.0f});
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, {0.25f, 0.1f, 0.1f, 1.0f});
    if (ImGui::Button("Unspoof All", {110, 30})) {
        if (hv_connected_) {
            HVBridge::HVUnspoofAll();
            PushLog("Low-level state cleared");
        }
        spoofer_.UnspoofAll();
        hwinfo_loaded_ = false;
        FlushLogs();
    }
    ImGui::PopStyleColor(2);

    ImGui::EndChild();
}

void GUI::RenderCleaners() {
    ImGui::BeginChild("##clean_content", {0, -26}, ImGuiChildFlags_Borders);
    ImGui::Spacing();

    ImGui::PushFont(font_title);
    ImGui::TextColored({0.5f, 0.5f, 0.5f, 1.0f}, "CLEANERS");
    ImGui::PopFont();
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    ImGui::TextColored({0.4f, 0.4f, 0.4f, 1.0f}, "SYSTEM");
    ImGui::Spacing();

    float btn_w = 110;
    float btn_h = 26;

    if (ImGui::Button("General", {btn_w, btn_h}))  { cleaner_.CleanGeneral(); FlushLogs(); }
    ImGui::SameLine();
    if (ImGui::Button("Drivers", {btn_w, btn_h}))  { cleaner_.CleanDrivers(); FlushLogs(); }

    ImGui::Spacing();
    ImGui::Spacing();
    ImGui::TextColored({0.4f, 0.4f, 0.4f, 1.0f}, "GAMES");
    ImGui::Spacing();

    if (ImGui::Button("Steam", {btn_w, btn_h}))    { cleaner_.CleanSteam(); FlushLogs(); }
    ImGui::SameLine();
    if (ImGui::Button("Apex", {btn_w, btn_h}))     { cleaner_.CleanApex(); FlushLogs(); }
    ImGui::SameLine();
    if (ImGui::Button("COD", {btn_w, btn_h}))      { cleaner_.CleanCOD(); FlushLogs(); }

    if (ImGui::Button("EFT", {btn_w, btn_h}))      { cleaner_.CleanEFT(); FlushLogs(); }
    ImGui::SameLine();
    if (ImGui::Button("Fortnite", {btn_w, btn_h})) { cleaner_.CleanFortnite(); FlushLogs(); }
    ImGui::SameLine();
    if (ImGui::Button("PUBG", {btn_w, btn_h}))     { cleaner_.CleanPUBG(); FlushLogs(); }

    if (ImGui::Button("Roblox", {btn_w, btn_h}))   { cleaner_.CleanRoblox(); FlushLogs(); }
    ImGui::SameLine();
    if (ImGui::Button("Rob Run", {btn_w, btn_h}))  { cleaner_.CleanRobRun(); FlushLogs(); }

    if (ImGui::Button("Siege", {btn_w, btn_h}))    { cleaner_.CleanSiege(); FlushLogs(); }
    ImGui::SameLine();
    if (ImGui::Button("Rust", {btn_w, btn_h}))     { cleaner_.CleanRust(); FlushLogs(); }

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    ImGui::PushStyleColor(ImGuiCol_Button, {0.15f, 0.08f, 0.08f, 1.0f});
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, {0.25f, 0.1f, 0.1f, 1.0f});
    if (ImGui::Button("Clean All", {130, 30})) {
        cleaner_.CleanGeneral();
        cleaner_.CleanDrivers();
        cleaner_.CleanSteam();
        cleaner_.CleanApex();
        cleaner_.CleanCOD();
        cleaner_.CleanEFT();
        cleaner_.CleanFortnite();
        cleaner_.CleanPUBG();
        cleaner_.CleanRoblox();
        cleaner_.CleanRobRun();
        cleaner_.CleanSiege();
        cleaner_.CleanRust();
        FlushLogs();
    }
    ImGui::PopStyleColor(2);

    ImGui::EndChild();
}

void GUI::RenderInfo() {
    ImGui::BeginChild("##info_content", {0, -26}, ImGuiChildFlags_Borders);
    ImGui::Spacing();

    ImGui::PushFont(font_title);
    ImGui::TextColored({0.5f, 0.5f, 0.5f, 1.0f}, "HARDWARE INFO");
    ImGui::PopFont();
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    if (!hwinfo_loaded_) {
        hwinfo_cache_ = spoofer_.GetHWInfo();
        hwinfo_loaded_ = true;
    }
    HWInfo& info = hwinfo_cache_;

    auto Row = [](const char* label, const std::string& val) {
        ImGui::TextColored({0.45f, 0.45f, 0.45f, 1.0f}, "%s", label);
        ImGui::SameLine(170);
        ImGui::Text("%s", val.empty() ? "(unavailable)" : val.c_str());
    };

    Row("Computer Name",   info.computer_name);
    Row("Machine GUID",    info.machine_guid);
    Row("Product ID",      info.product_id);
    Row("Install Date",    info.install_date);
    Row("MAC Address",     info.mac_address);

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    Row("BIOS Vendor",     info.bios_vendor);
    Row("BIOS Version",    info.bios_version);
    Row("System Mfg",      info.system_manufacturer);
    Row("System Product",  info.system_product);
    Row("Board Mfg",       info.baseboard_manufacturer);
    Row("Board Product",   info.baseboard_product);
    Row("SMBIOS UUID",     info.smbios_uuid);

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    ImGui::TextColored({0.45f, 0.45f, 0.45f, 1.0f}, "Disk Serials");
    if (info.disk_serials.empty()) {
        ImGui::SameLine(170);
        ImGui::Text("(none found)");
    } else {
        for (size_t i = 0; i < info.disk_serials.size(); i++) {
            char lbl[32];
            snprintf(lbl, sizeof(lbl), "  Disk %d", (int)i);
            Row(lbl, info.disk_serials[i]);
        }
    }

    ImGui::Spacing();
    ImGui::Spacing();

    if (ImGui::Button("Refresh", {90, 26})) {
        hwinfo_cache_ = spoofer_.GetHWInfo();
    }
    ImGui::SameLine();
    if (ImGui::Button("Copy All", {90, 26})) {
        std::string text;
        text += "Computer Name: " + info.computer_name + "\n";
        text += "Machine GUID: " + info.machine_guid + "\n";
        text += "Product ID: " + info.product_id + "\n";
        text += "Install Date: " + info.install_date + "\n";
        text += "MAC Address: " + info.mac_address + "\n";
        text += "BIOS Vendor: " + info.bios_vendor + "\n";
        text += "BIOS Version: " + info.bios_version + "\n";
        text += "System Mfg: " + info.system_manufacturer + "\n";
        text += "System Product: " + info.system_product + "\n";
        text += "Board Mfg: " + info.baseboard_manufacturer + "\n";
        text += "Board Product: " + info.baseboard_product + "\n";
        text += "SMBIOS UUID: " + info.smbios_uuid + "\n";
        for (size_t i = 0; i < info.disk_serials.size(); i++)
            text += "Disk " + std::to_string(i) + ": " + info.disk_serials[i] + "\n";

        if (OpenClipboard(hwnd_)) {
            EmptyClipboard();
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, text.size() + 1);
            if (hg) {
                void* p = GlobalLock(hg);
                if (p) {
                    memcpy(p, text.c_str(), text.size() + 1);
                    GlobalUnlock(hg);
                    SetClipboardData(CF_TEXT, hg);
                } else {
                    GlobalFree(hg);
                }
            }
            CloseClipboard();
            PushLog("Hardware info copied to clipboard");
        }
    }

    ImGui::EndChild();
}

void GUI::RenderLog() {
    ImGui::SetCursorPosY(ImGui::GetWindowHeight() - 24);
    ImGui::Separator();

    if (!status_log_.empty()) {
        ImGui::TextColored({0.35f, 0.35f, 0.35f, 1.0f}, "%s", status_log_.back().c_str());
    } else {
        ImGui::TextColored({0.25f, 0.25f, 0.25f, 1.0f}, "Ready");
    }
}

void GUI::Render() {
    ImGui::PushFont(font_main);

    ImGuiWindowFlags flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                             ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
                             ImGuiWindowFlags_NoBringToFrontOnFocus |
                             ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;

    ImGui::SetNextWindowPos({0, 0});
    ImGui::SetNextWindowSize(ImGui::GetIO().DisplaySize);
    ImGui::Begin("##main", nullptr, flags);

    RenderTitleBar();

    ImGui::BeginGroup();
    RenderNav();
    ImGui::EndGroup();

    ImGui::SameLine();

    ImGui::BeginGroup();
    switch (tab_) {
        case Tab::Setup:    RenderSetup();    break;
        case Tab::Spoofer:  RenderSpoofer();  break;
        case Tab::Cleaners: RenderCleaners(); break;
        case Tab::Info:     RenderInfo();     break;
    }
    ImGui::EndGroup();

    RenderLog();

    if (show_reboot_popup_) {
        ImGui::OpenPopup("Confirm Reboot");
        show_reboot_popup_ = false;
    }

    ImGui::SetNextWindowPos(
        {ImGui::GetIO().DisplaySize.x * 0.5f, ImGui::GetIO().DisplaySize.y * 0.5f},
        ImGuiCond_Appearing, {0.5f, 0.5f});

    if (ImGui::BeginPopupModal("Confirm Reboot", NULL,
            ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
        ImGui::Spacing();
        ImGui::Text("This will:");
        ImGui::Spacing();
        ImGui::BulletText("Disable HVCI");
        ImGui::BulletText("Disable Vulnerable Driver Blocklist");
        ImGui::BulletText("Reboot your PC");
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();

        ImGui::PushStyleColor(ImGuiCol_Button, {0.5f, 0.15f, 0.15f, 1.0f});
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, {0.6f, 0.2f, 0.2f, 1.0f});
        if (ImGui::Button("Yes, Reboot", {120, 28})) {
            bool r1 = Utils::RunCmd("reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity\" /v \"Enabled\" /t REG_DWORD /d 0 /f");
            bool r2 = Utils::RunCmd("reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config\" /v \"VulnerableDriverBlocklistEnable\" /t REG_DWORD /d 0 /f");
            if (r1 && r2) {
                PushLog("Protections disabled, rebooting in 15 seconds (shutdown /a to cancel)...");
                // 15s window so user can abort via "shutdown /a" if something went wrong
                if (!Utils::RunCmd("shutdown /r /t 15")) {
                    PushLog("Reboot command failed, reboot manually");
                }
            } else {
                PushLog("Failed to disable protections, check admin rights");
            }
            ImGui::CloseCurrentPopup();
        }
        ImGui::PopStyleColor(2);

        ImGui::SameLine();
        if (ImGui::Button("Cancel", {80, 28})) {
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }

    ImGui::End();
    ImGui::PopFont();
}
