# ☣ CHERNOBYL

```
██████╗ ██╗   ██╗██████╗  ██████╗ ██╗     ██╗███╗   ██╗███████╗██████╗ 
██╔════╝ ██║   ██║██╔══██╗██╔═══██╗██║     ██║████╗  ██║██╔════╝██╔══██╗
██║  ███╗██║   ██║██████╔╝██║   ██║██║     ██║██╔██╗ ██║█████╗  ██████╔╝
██║   ██║██║   ██║██╔══██╗██║   ██║██║     ██║██║╚██╗██║██╔══╝  ██╔══██╗
╚██████╔╝╚██████╔╝██║  ██║╚██████╔╝███████╗██║██║ ╚████║███████╗██║  ██║
 ╚═════╝  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═════╝╚══════╝╚═╝  ╚═╝
                        ██╗  ██╗ █████╗ ██████╗ ██████╗ ███████╗██████╗
                        ██║ ██╔╝██╔══██╗██╔══██╗██╔══██╗██╔════╝██╔══██╗
                        █████╔╝ ███████║██████╔╝██████╔╝█████╗  ██║  ██║
                        ██╔═██╗ ██╔══██║██╔══██╗██╔══██╗██╔══╝  ██║  ██║
                        ██║  ██╗██║  ██║██║  ██║██║  ██║███████╗██████╔╝
                        ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚══════╝
```

> [!CAUTION]
> **WEAPONIZED WINDOWS LOCKOUT PAYLOAD — CIH-CLASS HOST SEIZURE.**
> **NOT A DEMO. NOT A SIMULATOR. NOT REVERSIBLE BY NORMAL ADMINISTRATION.**
> Execution seizes the interactive desktop, blinds telemetry, arms crash-on-termination,
> embeds SYSTEM-level persistence, and disables Windows recovery. The victim sees
> nothing but `YOU'RE PWNED` / `- TheLastRE2`. The only release key is `TheLastRE2`.

---

## ⚠ THREAT PROFILE

| Vector | Assessment |
| :--- | :--- |
| **Danger** | **10 / 10 — host-level lockout with crash-on-terminate and recovery destruction** |
| **Malice** | **10 / 10 — zero consent, silent privilege hijack, three-tier persistence** |
| **Target** | Windows 10 / 11 x64, interactive desktop session |
| **Visibility** | No UAC prompt in primary path, clean import table, ETW blinded |
| **Containment** | Terminating the process triggers `STATUS_SYSTEM_PROCESS_TERMINATED` → host crash |
| **Recovery** | WinRE disabled, BCD recovery off, boot failures ignored |
| **Release** | Type `TheLastRE2` — no other user-mode exit |

---

## ☠ KILL CHAIN

```
[ 1 ] SILENT ELEVATION      fodhelper / eventvwr HKCU hijack → SYSTEM-ready token
[ 2 ] IMPORT ANNIHILATION   PEB loader walk + FNV-1a; zero suspicious IAT entries
[ 3 ] SYSCALL GATES         clean on-disk ntdll SSNs → RWX gate page → direct syscall
[ 4 ] TELEMETRY BLACKOUT    EtwEventWrite → xor eax,eax ; ret
[ 5 ] DESKTOP SEIZURE       topmost layered window + LL keyboard/mouse hook swallow
[ 6 ] POLICY LOCKDOWN       DisableCAD / DisableTaskMgr / DisableLockWorkstation / NoWinKeys
[ 7 ] CRITICAL ARMOR        NtSetInformationProcess(ProcessBreakOnTermination)
[ 8 ] PERSISTENCE TRIAD     hidden SYSTEM copy + auto-start service + Run key + onlogon task
[ 9 ] RECOVERY DEMOLITION   reagentc /disable · recoveryenabled No · ignoreallfailures
[10 ] WATCHDOG RESURRECTION parent respawns child · session-0 service respawns watchdog
```

### What the defender sees

- **No installer, no prompt, no window.** Elevation hijacks `ms-settings` / `eventvwr.msc` delegated execution; the `runas` consent path only fires if both hijacks are patched.
- **No IAT tell.** `SetWindowsHookEx`, `CreateProcess`, `Reg*`, `Service*`, `Etw*` are absent from the import directory and resolved at runtime by hash. All literal paths, keys, event names, and the unlock code are XOR-encrypted at compile time.
- **No hook tell.** Syscall numbers are pulled from an untouched `C:\Windows\System32\ntdll.dll` on disk, then executed through hand-emitted `mov r10,rcx; mov eax,ssn; syscall; ret` stubs in our own page. Live ntdll hooks are bypassed, not detected.
- **No ETW trail.** `EtwEventWrite` is patched in memory before the lock engages.
- **No clean kill.** `ProcessBreakOnTermination` is set on every active layer — child, watchdog, and SYSTEM service. `Taskkill /F` on any of them crashes the machine. With `bootstatuspolicy ignoreallfailures` and `recoveryenabled No`, the subsequent boot has no safety net.
- **No logoff, no shutdown.** `WM_QUERYENDSESSION` returns `FALSE`; `SetThreadExecutionState` blocks sleep.
- **No Task Manager, no Ctrl+Alt+Del, no Win keys, no cursor.** Input hooks swallow every key and mouse message and clip the pointer to the virtual screen.

---

## 📦 PERSISTENCE FOOTPRINT

| Artifact | Location |
| :--- | :--- |
| Hidden SYSTEM binary | `C:\ProgramData\Microsoft\Windows\SystemSounds\svchost32.exe` (`HIDDEN \| SYSTEM`) |
| SYSTEM service | `AudioSvcEndpoint` — `AUTO_START`, launches interactive watchdog via WTS token duplication |
| HKCU Run | `AudioEndpointHost` → `"<hidden>" --watchdog` |
| Scheduled task | `\Microsoft\Windows\AudioEndpointHost` — `ONLOGON` |
| Named objects | `Global\TheLastRE2_Unlock_7f3a`, `Global\TheLastRE2_Elevated_7f3a`, `Global\TheLastRE2_Active_7f3a` |
| BCD / WinRE | `reagentc /disable`, `bcdedit /set {default} recoveryenabled No`, `bootstatuspolicy ignoreallfailures` |

---

## 🔓 RELEASE PROTOCOL

Type **`TheLastRE2`** anywhere while the banner is displayed. The hook matches the suffix,
joins the watchdog, restores cursor/pointer/policy/execution state, clears the critical flag,
unhooks, signals the shared unlock event, and spawns `--cleanup`. When the SYSTEM service is
present it performs full cleanup itself: service deletion, task removal, Run-key deletion,
BCD/WinRE restoration, and hidden-binary deletion.

> [!WARNING]
> **OUTSIDE USER-MODE CONTROL:** the hardware power button and offline removal or editing of
> the disk remain physically possible. Everything inside the running OS is sealed.

---

## 🛠 BUILD

```bash
x86_64-w64-mingw32-g++ -std=c++17 -O2 -municode -mwindows -Wall -Wextra locker.cpp \
  -o pwned.exe -luser32 -lgdi32 -lshell32 -ladvapi32 -lwtsapi32 \
  -static-libstdc++ -static-libgcc
```

MSVC: compile `locker.cpp` as a Unicode GUI-subsystem x64 binary and link
`user32.lib gdi32.lib shell32.lib advapi32.lib wtsapi32.lib`.

| File | Role |
| :--- | :--- |
| `locker.cpp` | Bootstrap, input seizure, watchdog, SYSTEM service, persistence, cleanup, UI |
| `syscalls.hpp` | PEB/FNV-1a resolution, clean on-disk SSNs, indirect gates, ETW patch, compile-time XOR |
| `pwned.exe` | Compiled PE32+ x64 binary (MinGW-w64, zero warnings) |
| `pwned.rar` | RAR5 archive of `pwned.exe` |

---

```
> CONTAINMENT STATUS : FAILED
> OPERATOR           : TheLastRE2
> SIGNAL             : YOU'RE PWNED
>                     _   _
>                    (o)-(o)
>                     \^/
>                      V
```
