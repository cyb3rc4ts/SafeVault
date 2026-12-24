#include "vault.h"
#include <sodium.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#ifdef _WIN32
#include <conio.h>
#include <io.h>
#else
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#endif

static void clear_screen() {
#ifdef _WIN32
    std::system("cls");
#else
    std::fputs("\033[3J\033[2J\033[H", stdout);
#endif
}

// Reads one line without control characters. Too long input is asked again.
static void ask(const char *prompt, char *out, size_t size, bool hidden = false) {
    for (;;) {
        std::printf("%s", prompt);
        std::fflush(stdout);
        size_t n = 0;
        bool too_long = false;
        int c;
#ifdef _WIN32
        while ((c = hidden ? _getch() : std::getchar()) != '\r' && c != '\n') {
            if (c == EOF || c == 3) std::exit(0);
            if (c == 0 || c == 224) { _getch(); continue; }
            if (c == '\b') { if (n) --n; continue; }
#else
        termios old{};
        tcgetattr(STDIN_FILENO, &old);
        termios quiet = old;
        if (hidden) quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
        while ((c = std::getchar()) != '\n') {
            if (c == EOF) { tcsetattr(STDIN_FILENO, TCSAFLUSH, &old); std::exit(0); }
#endif
            if (c < 32 || c == 127) continue;
            if (n + 1 < size) out[n++] = static_cast<char>(c); else too_long = true;
        }
#ifndef _WIN32
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
#endif
        out[n] = 0;
        if (hidden) std::puts("");
        if (!too_long) return;
        std::puts("Too long, please try again.");
    }
}

static entry *find(entry *all, const char *site) {
    for (int i = 0; i < VAULT_ENTRIES; ++i)
        if (all[i].site[0] && !std::strcmp(all[i].site, site)) return &all[i];
    return nullptr;
}

static void save(session *s) {
    std::puts(vault_save(s) == VAULT_OK ? "Saved." : "ERROR: not saved! Check your disk.");
}

static session *unlock(const std::string &path) {
    char master[256], again[256];
    session *s = nullptr;
    if (FILE *f = std::fopen(path.c_str(), "rb")) {
        std::fclose(f);
        for (int attempt = 0; attempt < 3 && !s; ++attempt) {
            ask("Master password: ", master, sizeof master, true);
            int r = vault_open(path.c_str(), master, &s);
            if (r == VAULT_AUTH) std::puts("Wrong password, or the file was modified or damaged.");
            else if (r != VAULT_OK) { std::puts("Cannot read the vault."); break; }
        }
    } else {
        std::puts("Welcome! Choose a master password: a sentence of several words is best.\n"
                  "If you forget it, NOBODY can recover your passwords.");
        for (;;) {
            ask("New master password (12+ characters): ", master, sizeof master, true);
            if (std::strlen(master) < 12) { std::puts("Too short."); continue; }
            ask("Type it again: ", again, sizeof again, true);
            if (!std::strcmp(master, again)) break;
            std::puts("They do not match.");
        }
        if (vault_create(path.c_str(), master, &s) != VAULT_OK) std::puts("Cannot create the vault.");
    }
    sodium_memzero(master, sizeof master);
    sodium_memzero(again, sizeof again);
    return s;
}

int main() {
#ifdef _WIN32
    const char *home = std::getenv("USERPROFILE");
    const bool terminal = _isatty(_fileno(stdin)) != 0;
#else
    const char *home = std::getenv("HOME");
    const bool terminal = isatty(STDIN_FILENO) != 0;
    umask(077); // only you can read the vault
#endif
    if (!home || !terminal) {
        std::puts("Please run this in PowerShell, Command Prompt or a Linux terminal (not Git Bash).");
        return 1;
    }
    std::setvbuf(stdin, nullptr, _IONBF, 0); // no hidden copy of what you type
    const std::string path = std::string(home) + "/.coffre.vlt";
    session *s = unlock(path);
    if (!s) return 1;
    entry *all = vault_entries(s);

    for (;;) {
        std::puts("\n1) Add or change  2) Show a password  3) List sites  4) Delete  5) Lock and quit");
        char choice[8], site[64];
        const std::time_t asked = std::time(nullptr);
        ask("Your choice: ", choice, sizeof choice);
        if (std::time(nullptr) - asked > 120) { std::puts("Locked after 2 minutes of inactivity."); break; }
        clear_screen();
        if (choice[0] == '5') break;
        if (choice[0] == '3') {
            for (int i = 0; i < VAULT_ENTRIES; ++i)
                if (all[i].site[0]) std::printf("- %s\n", all[i].site);
            continue;
        }
        if (choice[0] != '1' && choice[0] != '2' && choice[0] != '4') continue;
        ask("Site name: ", site, sizeof site);
        if (!site[0]) continue;
        entry *e = find(all, site);
        if (choice[0] == '1') {
            char answer[8];
            if (e) {
                ask("This site exists. Replace it? (y/n): ", answer, sizeof answer);
                if (answer[0] != 'y') continue;
            }
            for (int i = 0; !e && i < VAULT_ENTRIES; ++i)
                if (!all[i].site[0]) e = &all[i];
            if (!e) { std::puts("The vault is full."); continue; }
            std::memcpy(e->site, site, sizeof site);
            ask("Username or email: ", e->user, sizeof e->user);
            ask("Password (press Enter to generate a strong one): ", e->password, sizeof e->password, true);
            if (!e->password[0]) vault_generate(e->password, 21);
            save(s);
        } else if (!e) {
            std::puts("No such site (option 3 lists them).");
        } else if (choice[0] == '2') {
            std::printf("User: %s\nPassword: %s\n", e->user, e->password);
            ask("Press Enter to hide.", choice, sizeof choice);
            clear_screen();
        } else {
            ask("Type yes to delete: ", choice, sizeof choice);
            if (!std::strcmp(choice, "yes")) { sodium_memzero(e, sizeof *e); save(s); }
        }
    }
    vault_close(s);
    clear_screen();
    std::puts("Vault locked.");
    return 0;
}
