# Architecture

## Trust zones

```mermaid
flowchart LR
  U((You)) -->|master password, keyboard| M
  subgraph trusted["Trusted zone: your computer, while the program runs"]
    M["menu (main.cpp)"] --> C["vault core (vault.c)<br/>Argon2id + XChaCha20-Poly1305<br/>no network"]
  end
  subgraph disk["Untrusted zone: storage"]
    V[(".coffre.vlt and .bak<br/>encrypted and authenticated")]
    E[("exported copies<br/>encrypted")]
    CSV[/"browser CSV<br/>CLEAR TEXT, hostile input"/]
  end
  C <--> V
  C --> E
  CSV --> C
```

Anything stored on disk may be read, copied or modified by someone else. The vault is
therefore encrypted and authenticated: a modified file is refused. An imported CSV is
treated as hostile input, and should be deleted afterwards.

The computer itself is assumed to be clean. Malware or a keylogger running as you can
read the master password, and no password manager in this design can prevent it.
Someone who can write to your files can also delete the vault or put back an older copy.

## Decisions

| Decision | Choice | Reason |
|---|---|---|
| Cryptography | libsodium only | No home-made algorithm. |
| Key derivation | Argon2id (moderate) | Slows down password guessing. |
| Encryption | XChaCha20-Poly1305, random nonce at each save | Detects any modification. |
| File size | Fixed (200 entries) | Does not reveal how many accounts you have. |
| Saving | Temporary file, backup, atomic rename | A crash does not leave a half-written vault. |
| Concurrency | Lock file | Two windows cannot overwrite each other. |
| Secrets in memory | `sodium_malloc`, wiped on close and on auto-lock | Limits leftovers. |
| Network | None | Nothing to attack remotely. |
