#ifndef VAULT_H
#define VAULT_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
#define VAULT_ENTRIES 200
typedef struct { char site[64]; char user[96]; char password[128]; } entry; /* site[0]==0: free */
typedef struct session session;
enum { VAULT_OK, VAULT_IO, VAULT_AUTH, VAULT_EXISTS, VAULT_MEMORY };

int vault_create(const char *path, const char *master, session **out);
int vault_open(const char *path, const char *master, session **out);
int vault_save(session *s);
entry *vault_entries(session *s);
void vault_close(session *s);
void vault_generate(char *out, size_t size);
#ifdef __cplusplus
}
#endif
#endif
