#include "vault.h"
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define SALT crypto_pwhash_SALTBYTES
#define NONCE crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
#define HEADER (4 + SALT + NONCE)
#define PLAIN (sizeof(entry) * VAULT_ENTRIES) /* fixed size: hides the entry count */
#define SEALED (PLAIN + crypto_aead_xchacha20poly1305_ietf_ABYTES)

typedef struct { char site[64]; char user[96]; char password[128]; } entry_v1;
#define SEALED_V1 (sizeof(entry_v1) * VAULT_ENTRIES + crypto_aead_xchacha20poly1305_ietf_ABYTES)

struct session {
    unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    unsigned char salt[SALT];
    char path[1024];
#ifdef _WIN32
    HANDLE lock;
#else
    int lock;
#endif
    entry entries[VAULT_ENTRIES];
};

#ifdef _WIN32
static int widen(const char *path, wchar_t *out, int size) {
    return MultiByteToWideChar(CP_UTF8, 0, path, -1, out, size) > 0;
}
#endif

FILE *vault_fopen(const char *path, const char *mode) {
#ifdef _WIN32
    wchar_t wide[1100], wmode[8];
    return widen(path, wide, 1100) && widen(mode, wmode, 8) ? _wfopen(wide, wmode) : NULL;
#else
    return fopen(path, mode);
#endif
}

int vault_exists(const char *path) {
#ifdef _WIN32
    wchar_t wide[1100];
    if (!widen(path, wide, 1100)) return 1;
    if (GetFileAttributesW(wide) != INVALID_FILE_ATTRIBUTES) return 1;
    return GetLastError() != ERROR_FILE_NOT_FOUND && GetLastError() != ERROR_PATH_NOT_FOUND;
#else
    struct stat info;
    return lstat(path, &info) == 0 || errno != ENOENT;
#endif
}

int vault_remove(const char *path) {
#ifdef _WIN32
    wchar_t wide[1100];
    return widen(path, wide, 1100) ? _wremove(wide) : -1;
#else
    return remove(path);
#endif
}

/* Creates a file readable by its owner only; fails if anything is already there. */
static FILE *create_new(const char *path) {
    FILE *f;
#ifdef _WIN32
    wchar_t wide[1100];
    int fd;
    if (!widen(path, wide, 1100)) return NULL;
    fd = _wopen(wide, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0) return NULL;
    if (!(f = _fdopen(fd, "wb"))) { _close(fd); vault_remove(path); }
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return NULL;
    if (!(f = fdopen(fd, "wb"))) { close(fd); vault_remove(path); }
#endif
    return f;
}

/* Only one program may hold a vault: two would silently overwrite each other. */
static int lock_vault(session *s) {
    char name[1040];
    snprintf(name, sizeof name, "%s.lock", s->path);
#ifdef _WIN32
    {
        wchar_t wide[1100];
        if (!widen(name, wide, 1100)) return VAULT_IO;
        s->lock = CreateFileW(wide, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (s->lock != INVALID_HANDLE_VALUE) return VAULT_OK;
        return GetLastError() == ERROR_SHARING_VIOLATION ? VAULT_BUSY : VAULT_IO;
    }
#else
    s->lock = open(name, O_RDWR | O_CREAT, 0600);
    if (s->lock < 0) return VAULT_IO;
    if (flock(s->lock, LOCK_EX | LOCK_NB) == 0) return VAULT_OK;
    return errno == EWOULDBLOCK ? VAULT_BUSY : VAULT_IO;
#endif
}

static session *new_session(const char *path) {
    session *s;
    if (sodium_init() < 0 || strlen(path) >= sizeof s->path) return NULL;
    s = sodium_malloc(sizeof *s); /* guarded, locked if possible, wiped on free */
    if (s) {
        sodium_memzero(s, sizeof *s);
        strcpy(s->path, path);
#ifdef _WIN32
        s->lock = INVALID_HANDLE_VALUE;
#else
        s->lock = -1;
#endif
    }
    return s;
}

static int derive(session *s, const char *master) {
    return crypto_pwhash(s->key, sizeof s->key, master, strlen(master), s->salt,
                         crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE,
                         crypto_pwhash_ALG_ARGON2ID13);
}

void vault_close(session *s) {
    if (!s) return;
#ifdef _WIN32
    if (s->lock != INVALID_HANDLE_VALUE) CloseHandle(s->lock);
#else
    if (s->lock >= 0) close(s->lock);
#endif
    sodium_free(s);
}
entry *vault_entries(session *s) { return s->entries; }

/* Encrypts the entries into a new file and flushes it to disk. */
static int write_sealed(session *s, const char *path) {
    unsigned char *file = malloc(HEADER + SEALED);
    FILE *f;
    int ok;
    if (!file) return 0;
    memcpy(file, "VLT2", 4);
    memcpy(file + 4, s->salt, SALT);
    randombytes_buf(file + 4 + SALT, NONCE);
    crypto_aead_xchacha20poly1305_ietf_encrypt(
        file + HEADER, NULL, (const unsigned char *)s->entries, PLAIN,
        file, 4 + SALT, NULL, file + 4 + SALT, s->key);
    f = create_new(path);
    ok = f && fwrite(file, 1, HEADER + SEALED, f) == HEADER + SEALED && fflush(f) == 0;
#ifdef _WIN32
    ok = ok && _commit(_fileno(f)) == 0;
#else
    ok = ok && fsync(fileno(f)) == 0;
#endif
    if (f && fclose(f) != 0) ok = 0;
    if (f && !ok) vault_remove(path); /* only ever remove a file we created */
    free(file);
    return ok;
}

int vault_export(session *s, const char *path) {
    if (vault_exists(path)) return VAULT_EXISTS;
    return write_sealed(s, path) ? VAULT_OK : VAULT_IO;
}

/* Keeps the previous version as .bak. The old .bak survives any failure. */
static int keep_backup(const char *path) {
    char bak[1040], tmp[1048];
    int ok;
    if (!vault_exists(path)) return 1; /* keep the .bak if the vault is gone */
    snprintf(bak, sizeof bak, "%s.bak", path);
    snprintf(tmp, sizeof tmp, "%s.tmp", bak);
    vault_remove(tmp);
#ifdef _WIN32
    {
        wchar_t from[1100], to[1100], target[1100];
        ok = widen(path, from, 1100) && widen(tmp, to, 1100) && widen(bak, target, 1100) &&
             CopyFileW(from, to, TRUE) && MoveFileExW(to, target, MOVEFILE_REPLACE_EXISTING);
    }
#else
    ok = link(path, tmp) == 0;
    if (!ok) { /* filesystem without hard links (USB key): copy instead */
        FILE *in = fopen(path, "rb"), *out = in ? create_new(tmp) : NULL;
        char block[4096];
        size_t n;
        ok = out != NULL;
        while (ok && (n = fread(block, 1, sizeof block, in)) > 0) ok = fwrite(block, 1, n, out) == n;
        ok = ok && !ferror(in) && fflush(out) == 0 && fsync(fileno(out)) == 0;
        if (out && fclose(out) != 0) ok = 0;
        if (in) fclose(in);
    }
    ok = ok && rename(tmp, bak) == 0;
#endif
    vault_remove(tmp);
    return ok;
}

/* Atomic swap, flushed to disk. */
static int replace_file(const char *from, const char *to) {
#ifdef _WIN32
    wchar_t a[1100], b[1100];
    return widen(from, a, 1100) && widen(to, b, 1100) &&
           MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
    char folder[1024];
    char *slash;
    int fd;
    if (rename(from, to) != 0) return 0;
    snprintf(folder, sizeof folder, "%s", to);
    slash = strrchr(folder, '/');
    if (!slash) strcpy(folder, ".");
    else slash[slash == folder] = 0;
    if ((fd = open(folder, O_RDONLY)) >= 0) { /* make the rename itself durable */
        (void)fsync(fd);
        close(fd);
    }
    return 1;
#endif
}

/* Write a temporary file, then swap it in atomically. */
int vault_save(session *s) {
    char tmp[1040];
    int ok;
    snprintf(tmp, sizeof tmp, "%s.tmp", s->path);
    vault_remove(tmp);
    ok = write_sealed(s, tmp) && keep_backup(s->path) && replace_file(tmp, s->path);
    if (!ok) vault_remove(tmp);
    return ok ? VAULT_OK : VAULT_IO;
}

int vault_check_master(session *s, const char *master) {
    unsigned char key[sizeof s->key];
    int result;
    memcpy(key, s->key, sizeof key);
    if (derive(s, master)) result = VAULT_MEMORY;
    else result = sodium_memcmp(key, s->key, sizeof key) ? VAULT_AUTH : VAULT_OK;
    memcpy(s->key, key, sizeof key);
    sodium_memzero(key, sizeof key);
    return result;
}

int vault_change_master(session *s, const char *master) {
    unsigned char key[sizeof s->key], salt[sizeof s->salt];
    int result;
    memcpy(key, s->key, sizeof key);
    memcpy(salt, s->salt, sizeof salt);
    randombytes_buf(s->salt, SALT);
    result = derive(s, master) ? VAULT_MEMORY : vault_save(s);
    if (result) {
        memcpy(s->key, key, sizeof key);
        memcpy(s->salt, salt, sizeof salt);
    } else {
        result = vault_save(s); /* so the .bak no longer opens with the old password */
    }
    sodium_memzero(key, sizeof key);
    return result;
}

int vault_create(const char *path, const char *master, session **out) {
    session *s;
    char bak[1040];
    int result;
    snprintf(bak, sizeof bak, "%s.bak", path);
    /* creating a vault would destroy an existing one or its backup */
    if (vault_exists(path) || vault_exists(bak)) return VAULT_EXISTS;
    if (!(s = new_session(path))) return VAULT_MEMORY;
    result = lock_vault(s);
    if (!result && (vault_exists(path) || vault_exists(bak))) result = VAULT_EXISTS;
    if (!result) {
        randombytes_buf(s->salt, SALT);
        result = derive(s, master) ? VAULT_MEMORY : vault_save(s);
    }
    if (result) vault_close(s); else *out = s;
    return result;
}

int vault_open(const char *path, const char *master, session **out) {
    unsigned char *file = malloc(HEADER + SEALED + 1);
    session *s = new_session(path);
    FILE *f = NULL;
    int result = VAULT_IO, i;
    if (!file || !s) result = VAULT_MEMORY;
    else if ((result = lock_vault(s)) == VAULT_OK && !(f = vault_fopen(path, "rb"))) result = VAULT_IO;
    else if (f) {
        size_t n = fread(file, 1, HEADER + SEALED + 1, f);
        if (ferror(f)) result = VAULT_IO;
        else {
            int v1 = n == HEADER + SEALED_V1 && !memcmp(file, "VLT1", 4);
            if (!v1 && (n != HEADER + SEALED || memcmp(file, "VLT2", 4))) result = VAULT_AUTH;
            else {
                memcpy(s->salt, file + 4, SALT);
                if (derive(s, master)) result = VAULT_MEMORY;
                else result = crypto_aead_xchacha20poly1305_ietf_decrypt(
                    (unsigned char *)s->entries, NULL, NULL, file + HEADER, v1 ? SEALED_V1 : SEALED,
                    file, 4 + SALT, file + 4 + SALT, s->key) ? VAULT_AUTH : VAULT_OK;
                if (!result && v1) { /* upgrade in memory, from the last entry down */
                    for (i = VAULT_ENTRIES - 1; i >= 0; i--) {
                        entry_v1 old = ((entry_v1 *)s->entries)[i];
                        memset(&s->entries[i], 0, sizeof(entry));
                        memcpy(&s->entries[i], &old, sizeof old);
                        sodium_memzero(&old, sizeof old);
                    }
                }
            }
        }
    }
    if (f) fclose(f);
    free(file);
    if (result) { vault_close(s); return result; }
    for (i = 0; i < VAULT_ENTRIES; i++) {
        entry *e = &s->entries[i];
        e->site[sizeof e->site - 1] = e->user[sizeof e->user - 1] = 0;
        e->password[sizeof e->password - 1] = 0;
        for (int k = 0; k < VAULT_HISTORY; k++) e->old[k][sizeof e->old[k] - 1] = 0;
    }
    *out = s;
    return VAULT_OK;
}

void vault_generate(char *out, size_t size) {
    static const char set[] = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#$%&*+-=?@";
    size_t i;
    if (!size || sodium_init() < 0) return;
    for (;;) { /* draw again until every kind is present: many sites require it */
        int kinds = 0;
        for (i = 0; i + 1 < size; i++) {
            const char c = set[randombytes_uniform(sizeof set - 1)];
            out[i] = c;
            kinds |= c >= 'a' && c <= 'z' ? 1 : c >= 'A' && c <= 'Z' ? 2 : c >= '0' && c <= '9' ? 4 : 8;
        }
        out[size - 1] = 0;
        if (kinds == 15 || size < 5) return;
    }
}

void vault_set_password(entry *e, const char *password) {
    if (!strcmp(e->password, password)) return;
    if (e->password[0]) {
        memmove(e->old[1], e->old[0], sizeof e->old[0] * (VAULT_HISTORY - 1));
        memcpy(e->old[0], e->password, sizeof e->password);
    }
    snprintf(e->password, sizeof e->password, "%s", password);
    e->changed = (long long)time(NULL);
}

/* Reads one CSV field in place (quotes allowed). *end is set on the last field of a row. */
static char *field(char **p, int *end) {
    char *r = *p, *w = r, *start = r;
    int quoted = *r == '"';
    if (quoted) r++;
    while (*r) {
        if (quoted && *r == '"') {
            if (r[1] == '"') { *w++ = '"'; r += 2; } else { quoted = 0; r++; }
            continue;
        }
        if (!quoted && (*r == ',' || *r == '\r' || *r == '\n')) break;
        *w++ = *r++;
    }
    *end = *r != ',';
    if (*r == ',') r++;
    else { if (*r == '\r') r++; if (*r == '\n') r++; }
    *w = 0;
    *p = r;
    return start;
}

static int clean(const char *t, size_t size) {
    const unsigned char *c = (const unsigned char *)t;
    if (strlen(t) >= size) return 0;
    for (; *c; c++) if (*c < 32 || *c == 127) return 0;
    return 1;
}

/* Adds one login. Never overwrites: same site and user is skipped. */
static int add_login(session *s, const char *site, const char *user, const char *password) {
    char name[64];
    entry *slot = NULL;
    int i, pass;
    if (!*site || !*password || !clean(site, 64) || !clean(user, 96) || !clean(password, 128)) return 0;
    snprintf(name, sizeof name, "%s", site);
    for (pass = 0; pass < 2; pass++) {
        entry *same = NULL;
        for (i = 0; i < VAULT_ENTRIES; i++)
            if (!strcmp(s->entries[i].site, name)) same = &s->entries[i];
        if (!same) break;
        if (pass || !strcmp(same->user, user)) return 0;
        if (snprintf(name, sizeof name, "%s (%s)", site, user) >= (int)sizeof name) return 0;
    }
    for (i = 0; i < VAULT_ENTRIES && !slot; i++)
        if (!s->entries[i].site[0]) slot = &s->entries[i];
    if (!slot) return 0;
    memset(slot, 0, sizeof *slot);
    strcpy(slot->site, name);
    strcpy(slot->user, user);
    vault_set_password(slot, password);
    return 1;
}

int vault_import_csv(session *s, const char *path, int *added, int *skipped) {
    enum { MAX = 1 << 20 };
    static const char *names[4] = {"name", "url", "username", "password"};
    int column[4] = {-1, -1, -1, -1}, end = 0, i, k;
    char *data, *p;
    size_t n;
    FILE *f = vault_fopen(path, "rb");
    *added = *skipped = 0;
    if (!f) return VAULT_IO;
    if (!(data = malloc(MAX + 1))) { fclose(f); return VAULT_MEMORY; }
    setvbuf(f, NULL, _IONBF, 0);
    n = fread(data, 1, MAX, f);
    i = !ferror(f) && fgetc(f) == EOF;
    fclose(f);
    data[n] = 0;
    p = data;
    if (!strncmp(p, "\xEF\xBB\xBF", 3)) p += 3;
    for (k = 0; i && *p && !end; k++) {
        char *title = field(&p, &end);
        int c;
        for (c = 0; c < 4; c++) if (!strcmp(title, names[c])) column[c] = k;
    }
    if (column[2] < 0 || column[3] < 0 || (column[0] < 0 && column[1] < 0)) {
        sodium_memzero(data, n);
        free(data);
        return VAULT_AUTH; /* not a password export, or too big */
    }
    while (*p) {
        const char *v[4] = {"", "", "", ""};
        char *site;
        if (*p == '\r' || *p == '\n') { p++; continue; }
        for (k = 0, end = 0; !end; k++) {
            char *value = field(&p, &end);
            for (i = 0; i < 4; i++) if (column[i] == k) v[i] = value;
        }
        site = (char *)v[0];
        if (!*site) { /* Firefox has no name: use the host of the address */
            char *host = strstr(v[1], "://");
            site = host ? host + 3 : (char *)v[1];
            if (*site) site[strcspn(site, "/")] = 0;
        }
        if (add_login(s, site, v[2], v[3])) ++*added; else ++*skipped;
    }
    sodium_memzero(data, n);
    free(data);
    return VAULT_OK;
}
