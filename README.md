# ☣ CHERNOBYL

```
████████████████████████████████████████████████████████████████████
██  C H E R N O B Y L   //   Y O U ' R E   P W N E D              ██
██  "the BIOS did it first"                                       ██
████████████████████████████████████████████████████████████████████
```

Hi.

Your desktop is now a very expensive screensaver.
The mouse is on strike. Ctrl+Alt+Del took the day off. Task Manager
is in a meeting it cannot leave. WinRE packed its bags and BCD told
everyone it has no idea what happened.

Don't worry. Everything is fine. Except literally all of it.

## THE PARTY TRICKS

- **Silent elevation** — no UAC popup. We knock once, then let ourselves in.
- **Input hijack** — every key and click goes on a one-way trip to nowhere.
- **Import ghost** — no juicy API names in the import table. The IAT is a clean crime scene.
- **Syscall gating** — SSNs copied from a fresh on-disk `ntdll.dll`, then executed from our own page. Hooks in memory can scream into the void.
- **ETW patch** — the security camera is now a tasteful painting of a security camera.
- **Crash-on-terminate** — kill our process and the whole machine takes a dramatic bow with you.
- **Three heads** — hidden SYSTEM copy, auto-start service, Run key, onlogon task. Cut one off, two more show up for dinner.
- **Recovery? Never heard of her** — `reagentc /disable`, `recoveryenabled No`, `bootstatuspolicy ignoreallfailures`. Even Windows shrugged.
- **Watchdog** — respawns faster than your IT ticket gets closed.

## THE SECRET HANDSHAKE

Type **`TheLastRE2`**. That's it. We're not monsters.

Or hold the power button like a caveman. We respect the classics.

## COOKBOOK

```bash
x86_64-w64-mingw32-g++ -std=c++17 -O2 -municode -mwindows -Wall -Wextra locker.cpp \
  -o pwned.exe -luser32 -lgdi32 -lshell32 -ladvapi32 -lwtsapi32 \
  -static-libstdc++ -static-libgcc
```

| File | What it is |
| :--- | :--- |
| `locker.cpp` | the lock, the watchdog, the service, the chaos |
| `syscalls.hpp` | hash-walked APIs, syscall gates, XOR strings, ETW nap |
| `pwned.exe` | ready-to-ruin-your-day PE32+ x64 |
| `pwned.rar` | same thing in a smaller hat |

---

```
> STATUS : YOU'RE PWNED
> OWNER  : - TheLastRE2
> QUOTE  : "your firewall called. it wants to be a screensaver too."
```
