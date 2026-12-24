#include "vault.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { printf("FAILED line %d\n", __LINE__); return 1; } } while (0)
int main(void) {
    const char *p = "test.vlt";
    session *s = NULL;
    FILE *f;
    int c;
    remove(p); remove("test.vlt.bak");
    CHECK(vault_create(p, "correct horse battery", &s) == VAULT_OK);
    strcpy(vault_entries(s)[0].site, "example.com");
    CHECK(vault_save(s) == VAULT_OK);
    vault_close(s);
    CHECK(vault_create(p, "x", &s) == VAULT_EXISTS);
    CHECK(vault_open(p, "wrong password", &s) == VAULT_AUTH);
    CHECK(vault_open(p, "correct horse battery", &s) == VAULT_OK);
    CHECK(!strcmp(vault_entries(s)[0].site, "example.com"));
    vault_close(s);
    CHECK((f = fopen(p, "r+b")) != NULL); /* flip one bit: must be detected */
    fseek(f, 100, SEEK_SET); c = fgetc(f); fseek(f, 100, SEEK_SET); fputc(c ^ 1, f); fclose(f);
    CHECK(vault_open(p, "correct horse battery", &s) == VAULT_AUTH);
    remove(p); remove("test.vlt.bak");
    puts("All tests passed.");
    return 0;
}
