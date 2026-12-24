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

## Limits
- Changes are detected, but someone with access to your files can delete the vault or restore an older copy.
- No protection against malware or keyloggers on your computer.
- Shown passwords may stay in the terminal history. Run only one copy at a time.
- Not independently audited.
