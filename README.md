# Coffre: a local password manager

Core in C, menu in C++, encryption by libsodium (Argon2id + XChaCha20-Poly1305).

## Build
Linux: `sudo apt install build-essential cmake pkg-config libsodium-dev`, then
`cmake -S . -B build && cmake --build build && ctest --test-dir build`, then `./build/coffre`.

Windows (PowerShell, Visual Studio + vcpkg): `vcpkg install libsodium:x64-windows`, then
`cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"`,
`cmake --build build --config Release`, `ctest --test-dir build -C Release`, then `.\build\Release\coffre.exe`.

## Files
Your vault is `.coffre.vlt` in your home folder; `.coffre.vlt.bak` is the previous version.
Back it up on another drive. Never put it on GitHub.
If `.coffre.vlt` is lost or damaged, copy `.coffre.vlt.bak` over it.

## Features
Menu in English, French, Spanish, Russian or Arabic (option 9). Reused password warning (6).
Date of the last change and 3 previous passwords (shown with 2). Encrypted export (7): to restore,
copy that file to `.coffre.vlt`. CSV import from Chrome or Firefox (8).
Change of master password (0). Similar site names are suggested when one is not found.
How it is protected: [docs/architecture.md](docs/architecture.md).
A vault saved by this version cannot be read by older versions.

## Limits
- Changes are detected, but someone with access to your files can delete the vault or restore an older copy.
- No protection against malware or keyloggers on your computer.
- Shown passwords may stay in some terminal logs or screen recordings.
- After changing the master password, old exports and copies still open with the old one.
- Not independently audited.
