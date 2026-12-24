#include "vault.h"
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

#define SALT crypto_pwhash_SALTBYTES
#define NONCE crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
#define HEADER (4 + SALT + NONCE)
#define PLAIN (sizeof(entry) * VAULT_ENTRIES) /* fixed size: hides the entry count */
#define SEALED (PLAIN + crypto_aead_xchacha20poly1305_ietf_ABYTES)

struct session {
    unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    unsigned char salt[SALT];
    char path[1024];
    entry entries[VAULT_ENTRIES];
};

static session *new_session(const char *path) {
    session *s;
    if (sodium_init() < 0 || strlen(path) >= sizeof s->path) return NULL;
    s = sodium_malloc(sizeof *s); /* guarded, locked if possible, wiped on free */
    if (s) { sodium_memzero(s, sizeof *s); strcpy(s->path, path); }
    return s;
}

static int derive(session *s, const char *master) {
    return crypto_pwhash(s->key, sizeof s->key, master, strlen(master), s->salt,
                         crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE,
                         crypto_pwhash_ALG_ARGON2ID13);
}

void vault_close(session *s) { sodium_free(s); }
entry *vault_entries(session *s) { return s->entries; }

/* Write a temporary file, flush it to disk, then swap it in atomically. */
int vault_save(session *s) {
    unsigned char *file = malloc(HEADER + SEALED);
    char tmp[1040], bak[1040];
    FILE *f;
    int ok;
    if (!file) return VAULT_MEMORY;
    memcpy(file, "VLT1", 4);
    memcpy(file + 4, s->salt, SALT);
    randombytes_buf(file + 4 + SALT, NONCE);
    crypto_aead_xchacha20poly1305_ietf_encrypt(
        file + HEADER, NULL, (const unsigned char *)s->entries, PLAIN,
        file, 4 + SALT, NULL, file + 4 + SALT, s->key);
    snprintf(tmp, sizeof tmp, "%s.tmp", s->path);
    snprintf(bak, sizeof bak, "%s.bak", s->path);
    remove(tmp);
    f = fopen(tmp, "wb");
    ok = f && fwrite(file, 1, HEADER + SEALED, f) == HEADER + SEALED && fflush(f) == 0;
#ifdef _WIN32
    ok = ok && _commit(_fileno(f)) == 0;
#else
    ok = ok && fsync(fileno(f)) == 0;
#endif
    if (f && fclose(f) != 0) ok = 0;
    free(file);
    if (ok) { /* keep the previous version as .bak */
#ifdef _WIN32
        CopyFileA(s->path, bak, FALSE);
        ok = MoveFileExA(tmp, s->path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
        if (access(s->path, F_OK) == 0) { /* keep .bak if the vault is gone */
            remove(bak);
            if (link(s->path, bak) != 0) { /* no hard links */ }
        }
        ok = rename(tmp, s->path) == 0;
#endif
    }
    if (!ok) remove(tmp);
    return ok ? VAULT_OK : VAULT_IO;
}

int vault_create(const char *path, const char *master, session **out) {
    session *s;
    FILE *f = fopen(path, "rb");
    char bak[1040];
    int result;
    if (f) { fclose(f); return VAULT_EXISTS; }
    if (!(s = new_session(path))) return VAULT_MEMORY;
    snprintf(bak, sizeof bak, "%s.bak", path);
    if ((f = fopen(bak, "rb"))) { /* creating a vault would destroy this backup */
        fclose(f);
        vault_close(s);
        return VAULT_EXISTS;
    }
    randombytes_buf(s->salt, SALT);
    result = derive(s, master) ? VAULT_MEMORY : vault_save(s);
    if (result) vault_close(s); else *out = s;
    return result;
}

int vault_open(const char *path, const char *master, session **out) {
    unsigned char *file = malloc(HEADER + SEALED + 1);
    session *s = new_session(path);
    FILE *f = fopen(path, "rb");
    int result = VAULT_IO, i;
    if (!file || !s) result = VAULT_MEMORY;
    else if (f) {
        size_t n = fread(file, 1, HEADER + SEALED + 1, f);
        if (ferror(f)) result = VAULT_IO;
        else if (n != HEADER + SEALED || memcmp(file, "VLT1", 4)) result = VAULT_AUTH;
        else {
            memcpy(s->salt, file + 4, SALT);
            if (derive(s, master)) result = VAULT_MEMORY;
            else result = crypto_aead_xchacha20poly1305_ietf_decrypt(
                (unsigned char *)s->entries, NULL, NULL, file + HEADER, SEALED,
                file, 4 + SALT, file + 4 + SALT, s->key) ? VAULT_AUTH : VAULT_OK;
        }
    }
    if (f) fclose(f);
    free(file);
    if (result) { vault_close(s); return result; }
    for (i = 0; i < VAULT_ENTRIES; i++) {
        entry *e = &s->entries[i];
        e->site[sizeof e->site - 1] = e->user[sizeof e->user - 1] = 0;
        e->password[sizeof e->password - 1] = 0;
    }
    *out = s;
    return VAULT_OK;
}

void vault_generate(char *out, size_t size) {
    static const char set[] = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#$%&*+-=?@";
    size_t i;
    if (!size || sodium_init() < 0) return;
    for (i = 0; i + 1 < size; i++) out[i] = set[randombytes_uniform(sizeof set - 1)];
    out[size - 1] = 0;
}
