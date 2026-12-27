Happy New Year!           

```bash
x86_64-w64-mingw32-g++ -std=c++17 -O2 -municode -mwindows -Wall -Wextra locker.cpp \
  -o pwned.exe -luser32 -lgdi32 -lshell32 -ladvapi32 -lwtsapi32 \
  -static-libstdc++ -static-libgcc
```

KEY: @TheLastRE2
