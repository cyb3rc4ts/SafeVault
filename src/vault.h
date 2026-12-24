#ifndef VAULT_H
#define VAULT_H
#include <stddef.h>
#include <stdio.h>
#ifdef __cplusplus
extern "C" {
#endif
#define VAULT_ENTRIES 200
#define VAULT_HISTORY 3
typedef struct { char site[64]; char user[96]; char password[128]; char old[VAULT_HISTORY][128]; long long changed; } entry; /* site[0]==0: free */
typedef struct session session;
enum { VAULT_OK, VAULT_IO, VAULT_AUTH, VAULT_EXISTS, VAULT_MEMORY, VAULT_BUSY };

int vault_create(const char *path, const char *master, session **out);
int vault_open(const char *path, const char *master, session **out);
int vault_save(session *s);
int vault_check_master(session *s, const char *master);   /* VAULT_OK or VAULT_AUTH */
int vault_change_master(session *s, const char *master);  /* also re-encrypts the .bak */

/* Paths are UTF-8 on every system. */
FILE *vault_fopen(const char *path, const char *mode);
int vault_exists(const char *path); /* true even if the file cannot be read */
int vault_remove(const char *path);
entry *vault_entries(session *s);
void vault_set_password(entry *e, const char *password); /* keeps history and date */
int vault_export(session *s, const char *path); /* encrypted copy, never overwrites */
int vault_import_csv(session *s, const char *path, int *added, int *skipped);
void vault_close(session *s);
void vault_generate(char *out, size_t size);
#ifdef __cplusplus
}
#endif
#endif
