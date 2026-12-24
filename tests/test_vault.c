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
    /* vault lost, only the backup left: creating must not destroy it */
    remove(p);
    CHECK((f = fopen("test.vlt.bak", "rb")) != NULL); fclose(f);
    CHECK(vault_create(p, "another long password", &s) == VAULT_EXISTS);
    CHECK((f = fopen("test.vlt.bak", "rb")) != NULL); fclose(f);
    CHECK(rename("test.vlt.bak", p) == 0);
    CHECK(vault_open(p, "correct horse battery", &s) == VAULT_OK);
    vault_close(s);
    {
        char a[21], b[21];
        vault_generate(a, sizeof a); vault_generate(b, sizeof b);
        CHECK(strlen(a) == 20 && strlen(b) == 20 && strcmp(a, b));
    }
    remove(p); remove("test.vlt.bak");
    { /* history, CSV import, encrypted export */
        int added, skipped;
        entry *e;
        remove("copy.vlt");
        CHECK(vault_create(p, "correct horse battery", &s) == VAULT_OK);
        CHECK((f = fopen("test.csv", "wb")) != NULL);
        fputs("name,url,username,password\r\nsite,,me,\"a,\"\"b\"\r\nsite,,me,x\r\n,https://h.org/x,u,pw\r\n", f);
        fclose(f);
        CHECK(vault_import_csv(s, "test.csv", &added, &skipped) == VAULT_OK && added == 2 && skipped == 1);
        e = vault_entries(s);
        CHECK(!strcmp(e[0].password, "a,\"b") && !strcmp(e[1].site, "h.org") && e[0].changed);
        vault_set_password(e, "1"); vault_set_password(e, "2"); vault_set_password(e, "3");
        CHECK(!strcmp(e->old[0], "2") && !strcmp(e->old[2], "a,\"b"));
        CHECK(vault_export(s, "copy.vlt") == VAULT_OK && vault_export(s, "copy.vlt") == VAULT_EXISTS);
        vault_close(s);
        CHECK(vault_open("copy.vlt", "correct horse battery", &s) == VAULT_OK);
        CHECK(!strcmp(vault_entries(s)[0].old[0], "2"));
        vault_close(s);
        /* only one holder at a time, and the master password can be changed */
        {
            session *other = NULL;
            CHECK(vault_open(p, "correct horse battery", &s) == VAULT_OK);
            CHECK(vault_open(p, "correct horse battery", &other) == VAULT_BUSY);
            CHECK(vault_check_master(s, "wrong password") == VAULT_AUTH);
            CHECK(vault_check_master(s, "correct horse battery") == VAULT_OK);
            CHECK(vault_change_master(s, "a brand new passphrase") == VAULT_OK);
            vault_close(s);
            CHECK(vault_open(p, "correct horse battery", &s) == VAULT_AUTH);
            CHECK(vault_open("test.vlt.bak", "correct horse battery", &s) == VAULT_AUTH);
            CHECK(vault_open(p, "a brand new passphrase", &s) == VAULT_OK);
            vault_close(s);
            CHECK(!vault_exists("test.vlt.tmp") && !vault_exists("test.vlt.bak.tmp"));
        }
        {
            char g[21];
            for (int i = 0; i < 500; i++) {
                vault_generate(g, sizeof g);
                CHECK(strpbrk(g, "23456789") && strpbrk(g, "!#$%&*+-=?@"));
            }
        }
        remove(p); remove("test.vlt.bak"); remove("copy.vlt"); remove("test.csv");
        remove("test.vlt.lock"); remove("copy.vlt.lock"); remove("test.vlt.bak.lock");
    }
    puts("All tests passed.");
    return 0;
}
