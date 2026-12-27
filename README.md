# Chernobyl

Windows 10/11 x64 persistent screen locker. Execution locks the screen to the banner `YOU'RE PWNED` / `- TheLastRE2` with no normal interaction. Unlock by typing `TheLastRE2` anywhere (case-sensitive); `--cleanup` restores the system.

## Build

```bash
x86_64-w64-mingw32-g++ -std=c++17 -O2 -municode -mwindows -Wall -Wextra locker.cpp \
  -o pwned.exe -luser32 -lgdi32 -lshell32 -ladvapi32 -lwtsapi32 \
  -static-libstdc++ -static-libgcc
```

MSVC equivalent: compile `locker.cpp` as a Unicode GUI subsystem x64 binary and link `user32.lib gdi32.lib shell32.lib advapi32.lib wtsapi32.lib`.

## Files

- `locker.cpp` — bootstrap, input lock, watchdog, service, persistence, cleanup, UI
- `syscalls.hpp` — PEB/FNV-1a dynamic API resolution, clean on-disk ntdll SSNs, indirect syscall gates, ETW patch, compile-time XOR strings
- `pwned.exe` — compiled PE32+ x64 binary (MinGW-w64, zero warnings)
- `pwned.rar` — RAR5 archive of `pwned.exe`

## Behavior

- Silent elevation via fodhelper / eventvwr HKCU hijack, `runas` consent fallback
- `WH_KEYBOARD_LL` / `WH_MOUSE_LL` input swallow, hidden/clipped/inverted cursor
- `DisableCAD` (HKLM), `DisableTaskMgr` / `DisableLockWorkstation` / `NoWinKeys` (HKCU)
- `NtSetInformationProcess(ProcessBreakOnTermination)` via indirect syscall; `EtwEventWrite` patched
- Hidden SYSTEM copy at `C:\ProgramData\Microsoft\Windows\SystemSounds\svchost32.exe`
- `AudioSvcEndpoint` SYSTEM auto-start service, `AudioEndpointHost` HKCU Run key and onlogon scheduled task
- `reagentc /disable`, `bcdedit /set {default} recoveryenabled No`, `bootstatuspolicy ignoreallfailures`

## Limits

Hardware power button and offline disk access remain outside user-mode/kernel policy.
