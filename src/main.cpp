#include "vault.h"
#include <sodium.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <csignal>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

static session *current = nullptr; // wiped before any early exit

static void clear_screen() {
#ifdef _WIN32
    // The escape sequence also erases the scrollback, which "cls" may keep.
    HANDLE console = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    std::fflush(stdout);
    if (!GetConsoleMode(console, &mode) || !SetConsoleMode(console, mode | 0x0004 /* VT */)) {
        std::system("cls");
        return;
    }
#endif
    std::fputs("\033[3J\033[2J\033[H", stdout);
    std::fflush(stdout);
}

enum {MENU,CHOICE,SITE,USER,PASS,REPLACE,SAVED,NOSAVE,FULL,NOSITE,HIDE,DEL,CHANGED_ON,OLD,REUSED,NOREUSE,EXPORT,EXPORTED,EXPFAIL,CSV,IMPORTED,IMPFAIL,DELCSV,DELETED,KEPT,MASTER,WRONG,READERR,WELCOME,NEWM,AGAIN,TOOSHORT,MISMATCH,CREATEERR,BACKUP,LOCKED,QUIT,TOOLONG,BUSY,SIMILAR,CHANGED_MASTER};
static const char *const TEXT[][5] = {
{"1) Add/change 2) Show 3) List 4) Delete 5) Quit 6) Reused 7) Export 8) Import CSV 9) Language 0) Master password","1) Ajouter/modifier 2) Afficher 3) Liste 4) Supprimer 5) Quitter 6) Réutilisés 7) Exporter 8) Importer CSV 9) Langue 0) Mot de passe maître","1) Añadir/cambiar 2) Mostrar 3) Lista 4) Borrar 5) Salir 6) Repetidas 7) Exportar 8) Importar CSV 9) Idioma 0) Contraseña maestra","1) Добавить/изменить 2) Показать 3) Список 4) Удалить 5) Выход 6) Повторы 7) Экспорт 8) Импорт CSV 9) Язык 0) Мастер-пароль","1) إضافة/تعديل 2) عرض 3) القائمة 4) حذف 5) خروج 6) المكررة 7) تصدير 8) استيراد CSV 9) اللغة 0) كلمة المرور الرئيسية"},
{"Your choice","Votre choix","Su opción","Ваш выбор","اختيارك"},
{"Site name","Nom du site","Nombre del sitio","Название сайта","اسم الموقع"},
{"Username or email","Identifiant ou e-mail","Usuario o correo","Логин или e-mail","اسم المستخدم أو البريد"},
{"Password (Enter = generate)","Mot de passe (Entrée = générer)","Contraseña (Intro = generar)","Пароль (Enter = создать)","كلمة المرور (Enter للتوليد)"},
{"This site exists. Replace? (y/n)","Ce site existe. Remplacer ? (y/n)","El sitio existe. ¿Reemplazar? (y/n)","Сайт уже есть. Заменить? (y/n)","الموقع موجود. استبدال؟ (y/n)"},
{"Saved.","Enregistré.","Guardado.","Сохранено.","تم الحفظ."},
{"ERROR: not saved! Check your disk.","ERREUR : non enregistré ! Vérifiez le disque.","ERROR: no guardado. Revise el disco.","ОШИБКА: не сохранено! Проверьте диск.","خطأ: لم يتم الحفظ! تحقق من القرص."},
{"The vault is full.","Le coffre est plein.","La caja está llena.","Хранилище заполнено.","الخزنة ممتلئة."},
{"No such site.","Site introuvable.","Sitio no encontrado.","Сайт не найден.","الموقع غير موجود."},
{"Press Enter to hide.","Entrée pour masquer.","Intro para ocultar.","Enter, чтобы скрыть.","اضغط Enter للإخفاء."},
{"Type yes to delete","Tapez yes pour supprimer","Escriba yes para borrar","Введите yes для удаления","اكتب yes للحذف"},
{"Last changed","Dernier changement","Último cambio","Изменён","آخر تغيير"},
{"Previous passwords","Anciens mots de passe","Contraseñas anteriores","Прежние пароли","كلمات المرور السابقة"},
{"WARNING, same password used by","ATTENTION, même mot de passe pour","AVISO, misma contraseña en","ВНИМАНИЕ, одинаковый пароль у","تحذير، نفس كلمة المرور في"},
{"No reused password.","Aucun mot de passe réutilisé.","Ninguna contraseña repetida.","Повторов паролей нет.","لا توجد كلمات مرور مكررة."},
{"Encrypted copy: file path","Copie chiffrée : chemin du fichier","Copia cifrada: ruta del archivo","Зашифрованная копия: путь к файлу","نسخة مشفرة: مسار الملف"},
{"Exported. Same master password.","Exporté. Même mot de passe maître.","Exportado. Misma contraseña maestra.","Экспортировано. Мастер-пароль тот же.","تم التصدير بنفس كلمة المرور الرئيسية."},
{"Export failed (file exists or bad path).","Export impossible (fichier existant ou chemin invalide).","Error al exportar (ya existe o ruta incorrecta).","Ошибка экспорта (файл есть или неверный путь).","فشل التصدير (الملف موجود أو المسار خطأ)."},
{"CSV file path","Chemin du fichier CSV","Ruta del archivo CSV","Путь к файлу CSV","مسار ملف CSV"},
{"Imported / skipped","Importés / ignorés","Importados / omitidos","Импортировано / пропущено","المستورد / المتجاهل"},
{"Cannot import this file.","Impossible d'importer ce fichier.","No se puede importar el archivo.","Не удалось импортировать файл.","تعذر استيراد الملف."},
{"The CSV shows your passwords in clear. Delete it? (y/n)","Le CSV contient vos mots de passe en clair. Le supprimer ? (y/n)","El CSV tiene sus contraseñas sin cifrar. ¿Borrarlo? (y/n)","В CSV пароли открытым текстом. Удалить файл? (y/n)","ملف CSV يكشف كلمات المرور. حذفه؟ (y/n)"},
{"File deleted.","Fichier supprimé.","Archivo borrado.","Файл удалён.","تم حذف الملف."},
{"File kept.","Fichier conservé.","Archivo conservado.","Файл сохранён.","تم الاحتفاظ بالملف."},
{"Master password","Mot de passe maître","Contraseña maestra","Мастер-пароль","كلمة المرور الرئيسية"},
{"Wrong password, or damaged file.","Mot de passe faux, ou fichier abîmé.","Contraseña errónea o archivo dañado.","Неверный пароль или файл повреждён.","كلمة مرور خاطئة أو ملف تالف."},
{"Cannot read the vault.","Impossible de lire le coffre.","No se puede leer la caja.","Не удаётся прочитать хранилище.","تعذرت قراءة الخزنة."},
{"Welcome! If you forget your master password, nobody can recover it.","Bienvenue ! Un mot de passe maître oublié est irrécupérable.","¡Bienvenido! Si olvida la contraseña maestra, no se puede recuperar.","Добро пожаловать! Забытый мастер-пароль восстановить нельзя.","مرحباً! لا يمكن استرجاع كلمة المرور الرئيسية إذا نسيتها."},
{"New master password (12+ characters)","Nouveau mot de passe maître (12 caractères min.)","Nueva contraseña maestra (mín. 12)","Новый мастер-пароль (от 12 символов)","كلمة مرور رئيسية جديدة (12 حرفاً على الأقل)"},
{"Type it again","Retapez-le","Repítala","Повторите","أعد كتابتها"},
{"Too short.","Trop court.","Demasiado corta.","Слишком коротко.","قصيرة جداً."},
{"They do not match.","Ils ne correspondent pas.","No coinciden.","Не совпадают.","غير متطابقتين."},
{"Cannot create the vault.","Impossible de créer le coffre.","No se puede crear la caja.","Не удаётся создать хранилище.","تعذر إنشاء الخزنة."},
{"Vault missing but a backup exists. Rename the .bak file, then restart.","Coffre absent mais sauvegarde présente. Renommez le fichier .bak puis relancez.","Falta la caja pero hay copia. Renombre el .bak y reinicie.","Хранилища нет, но есть копия. Переименуйте .bak и перезапустите.","الخزنة مفقودة وتوجد نسخة. أعد تسمية ملف .bak ثم أعد التشغيل."},
{"Locked after 2 minutes of inactivity.","Verrouillé après 2 minutes d'inactivité.","Bloqueado tras 2 minutos de inactividad.","Блокировка после 2 минут бездействия.","تم القفل بعد دقيقتين من الخمول."},
{"Vault locked.","Coffre verrouillé.","Caja bloqueada.","Хранилище заблокировано.","تم قفل الخزنة."},
{"Too long, try again.","Trop long, recommencez.","Demasiado largo, repita.","Слишком длинно, ещё раз.","طويل جداً، أعد المحاولة."},
{"The vault is already open in another window.","Le coffre est déjà ouvert dans une autre fenêtre.","La caja ya está abierta en otra ventana.","Хранилище уже открыто в другом окне.","الخزنة مفتوحة في نافذة أخرى."},
{"Similar sites:","Sites ressemblants :","Sitios parecidos:","Похожие сайты:","مواقع مشابهة:"},
{"Master password changed. Old exports still use the old one.","Mot de passe maître changé. Les anciens exports gardent l'ancien.","Contraseña maestra cambiada. Las copias exportadas usan la anterior.","Мастер-пароль изменён. Старые экспорты открываются прежним.","تم تغيير كلمة المرور. النسخ المصدرة القديمة تستخدم السابقة."},
};
static int lang = 0;
static const char *T(int id) { return TEXT[id][lang]; }

// Prints UTF-8. On Windows the console code page is left alone, so typing works as before.
static void show(const char *text) {
#ifdef _WIN32
    HANDLE console = GetStdHandle(STD_OUTPUT_HANDLE);
    wchar_t wide[1024];
    DWORD mode, written;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, wide, 1024);
    if (n > 0 && GetConsoleMode(console, &mode)) {
        std::fflush(stdout);
        WriteConsoleW(console, wide, n - 1, &written, nullptr);
        return;
    }
#endif
    std::fputs(text, stdout);
}
static void say(const char *text) { show(text); std::puts(""); }

static const int LOCK_SECONDS = 120;

#ifndef _WIN32
static termios original;
static void on_signal(int sig) { // never leave the terminal without echo
    tcsetattr(STDIN_FILENO, TCSANOW, &original);
    _exit(128 + sig);
}
#endif

[[noreturn]] static void lock_and_quit() {
    vault_close(current); // erases the key and the passwords
    current = nullptr;
    clear_screen();
    say(T(LOCKED));
    std::exit(0);
}

#ifdef _WIN32
static std::string utf8(const wchar_t *wide, int length) {
    const int size = WideCharToMultiByte(CP_UTF8, 0, wide, length, nullptr, 0, nullptr, nullptr);
    std::string out(size > 0 ? size : 0, '\0');
    if (size > 0) WideCharToMultiByte(CP_UTF8, 0, wide, length, &out[0], size, nullptr, nullptr);
    return out;
}

static void echo(const wchar_t *text, DWORD length) {
    DWORD written;
    WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), text, length, &written, nullptr);
}

// Reads key by key as Unicode, so that every keystroke restarts the lock timer.
static std::wstring read_line(bool hidden) {
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    std::wstring line;
    line.reserve(1024); // no reallocation leaving copies of a password behind
    for (;;) {
        if (WaitForSingleObject(input, LOCK_SECONDS * 1000) == WAIT_TIMEOUT) lock_and_quit();
        INPUT_RECORD record;
        DWORD count = 0;
        if (!ReadConsoleInputW(input, &record, 1, &count) || !count) lock_and_quit();
        if (record.EventType != KEY_EVENT) continue;
        const KEY_EVENT_RECORD &key = record.Event.KeyEvent;
        const wchar_t c = key.uChar.UnicodeChar;
        // Alt+numpad characters arrive when Alt is released.
        if (!c || (!key.bKeyDown && key.wVirtualKeyCode != VK_MENU)) continue;
        if (c == L'\r') break;
        if (c == 3) { vault_close(current); std::exit(0); }
        if (c == L'\b') {
            if (line.empty()) continue;
            const bool pair = line.back() >= 0xDC00 && line.back() <= 0xDFFF && line.size() > 1;
            line.resize(line.size() - (pair ? 2 : 1));
            if (!hidden) echo(L"\b \b", 3);
            continue;
        }
        if (c < 32 || c == 127 || line.size() >= 1000) continue;
        line += c;
        if (!hidden) echo(&c, 1);
    }
    echo(L"\r\n", 2);
    return line;
}
#else
// Locks and quits if nothing arrives for LOCK_SECONDS.
static void wait_for_input() {
    fd_set in;
    FD_ZERO(&in);
    FD_SET(STDIN_FILENO, &in);
    timeval limit{LOCK_SECONDS, 0};
    if (select(STDIN_FILENO + 1, &in, nullptr, nullptr, &limit) != 0) return;
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &original);
    lock_and_quit();
}
#endif

// Reads one line of UTF-8 without control characters. Too long input is asked again.
static void ask(const char *prompt, char *out, size_t size, bool hidden = false) {
    for (;;) {
        show(prompt);
        if (*prompt) std::fputs(": ", stdout);
        std::fflush(stdout);
        size_t n = 0;
        bool too_long = false;
#ifdef _WIN32
        std::wstring wide = read_line(hidden);
        std::string line = utf8(wide.data(), static_cast<int>(wide.size()));
        if (line.size() < size) { n = line.size(); std::memcpy(out, line.data(), n); }
        else too_long = true;
        if (!wide.empty()) sodium_memzero(&wide[0], wide.size() * sizeof wide[0]);
        if (!line.empty()) sodium_memzero(&line[0], line.size());
#else
        termios old{};
        tcgetattr(STDIN_FILENO, &old);
        termios quiet = old;
        if (hidden) quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
        for (;;) {
            wait_for_input();
            const int c = std::getchar();
            if (c == '\n') break;
            if (c == EOF) { tcsetattr(STDIN_FILENO, TCSAFLUSH, &old); vault_close(current); std::exit(0); }
            if (c < 32 || c == 127) continue;
            if (n + 1 < size) out[n++] = static_cast<char>(c); else too_long = true;
        }
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        if (hidden) std::puts("");
#endif
        out[n] = 0;
        if (!too_long) return;
        say(T(TOOLONG));
    }
}

static entry *find(entry *all, const char *site) {
    for (int i = 0; i < VAULT_ENTRIES; ++i)
        if (all[i].site[0] && !std::strcmp(all[i].site, site)) return &all[i];
    return nullptr;
}

static bool save(session *s) {
    const bool ok = vault_save(s) == VAULT_OK;
    say(T(ok ? SAVED : NOSAVE));
    return ok;
}

// Lists sites sharing a password: all of them, or only those matching one.
static void reused(const entry *all, const char *only = nullptr) {
    bool any = false;
    for (int i = 0; i < VAULT_ENTRIES; ++i) {
        if (!all[i].site[0] || (only && std::strcmp(all[i].password, only))) continue;
        int same = 0;
        for (int j = 0; j < VAULT_ENTRIES; ++j)
            same += all[j].site[0] && !std::strcmp(all[i].password, all[j].password);
        if (same < 2) continue;
        if (!any) say(T(REUSED));
        any = true;
        show("- "); say(all[i].site);
    }
    if (!any && !only) say(T(NOREUSE));
}

// Lists the sites containing the text (ASCII letters in any case).
static void similar(const entry *all, const char *text) {
    const auto lower = [](std::string s) {
        for (char &c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        return s;
    };
    const std::string wanted = lower(text);
    bool any = false;
    for (int i = 0; i < VAULT_ENTRIES; ++i) {
        if (!all[i].site[0] || lower(all[i].site).find(wanted) == std::string::npos) continue;
        if (!any) say(T(SIMILAR));
        any = true;
        show("- "); say(all[i].site);
    }
}

#ifdef _WIN32
// Older versions stored typed text in the console code page, not in UTF-8.
static std::string from_code_page(const char *text, UINT page) {
    wchar_t wide[512];
    const int n = MultiByteToWideChar(page, 0, text, -1, wide, 512);
    return n > 1 ? utf8(wide, n - 1) : std::string(text);
}

static std::string to_code_page(const char *text, UINT page) {
    wchar_t wide[512];
    char out[512];
    if (!MultiByteToWideChar(CP_UTF8, 0, text, -1, wide, 512) ||
        !WideCharToMultiByte(page, 0, wide, -1, out, 512, nullptr, nullptr)) return text;
    return out;
}

static void upgrade_field(char *field, size_t size) {
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, field, -1, nullptr, 0)) return;
    const std::string fixed = from_code_page(field, GetConsoleCP());
    if (fixed.size() < size) std::snprintf(field, size, "%s", fixed.c_str());
}

static void upgrade_encoding(entry *all) {
    for (int i = 0; i < VAULT_ENTRIES; ++i) {
        upgrade_field(all[i].site, sizeof all[i].site);
        upgrade_field(all[i].user, sizeof all[i].user);
        upgrade_field(all[i].password, sizeof all[i].password);
        for (auto &old : all[i].old) upgrade_field(old, sizeof old);
    }
}
#endif

// Opens the vault; on Windows also tries the encodings used by older versions.
static int open_vault(const char *path, const char *master, session **s) {
    int r = vault_open(path, master, s);
#ifdef _WIN32
    for (UINT page : {GetConsoleCP(), GetACP()}) {
        if (r != VAULT_AUTH) break;
        std::string old = to_code_page(master, page);
        if (old != master) r = vault_open(path, old.c_str(), s);
        if (!old.empty()) sodium_memzero(&old[0], old.size());
    }
#endif
    return r;
}

// Asks twice for a new master password of at least 12 characters (not bytes).
static void new_master(char *master, size_t size) {
    char again[256];
    for (;;) {
        ask(T(NEWM), master, size, true);
        int length = 0;
        for (const char *c = master; *c; ++c) length += (*c & 0xC0) != 0x80;
        if (length < 12) { say(T(TOOSHORT)); continue; }
        ask(T(AGAIN), again, sizeof again, true);
        if (!std::strcmp(master, again)) break;
        say(T(MISMATCH));
    }
    sodium_memzero(again, sizeof again);
}

static void change_master(session *s) {
    char master[256];
    ask(T(MASTER), master, sizeof master, true);
    int r = vault_check_master(s, master);
#ifdef _WIN32
    for (UINT page : {GetConsoleCP(), GetACP()})
        if (r == VAULT_AUTH) r = vault_check_master(s, to_code_page(master, page).c_str());
#endif
    if (r != VAULT_OK) say(T(WRONG));
    else {
        new_master(master, sizeof master);
        say(T(vault_change_master(s, master) == VAULT_OK ? CHANGED_MASTER : NOSAVE));
    }
    sodium_memzero(master, sizeof master);
}

// Asks for a file path; quotes added by drag and drop are removed.
static void ask_path(int prompt, char *path, size_t size) {
    ask(T(prompt), path, size);
    size_t n = std::strlen(path);
    while (n && path[n - 1] == ' ') path[--n] = 0;
    if (n > 1 && (path[0] == '"' || path[0] == '\'') && path[n - 1] == path[0]) {
        std::memmove(path, path + 1, n - 2);
        path[n - 2] = 0;
    }
}

static void choose_language(const std::string &file) {
    char answer[8];
    say("1) English  2) Français  3) Español  4) Русский  5) العربية");
    ask("1-5", answer, sizeof answer);
    if (answer[0] < '1' || answer[0] > '5') return;
    lang = answer[0] - '1';
    if (FILE *f = vault_fopen(file.c_str(), "w")) { std::fputc(answer[0], f); std::fclose(f); }
}

static session *unlock(const std::string &path) {
    char master[256];
    session *s = nullptr;
    const std::string backup = path + ".bak";
    if (vault_exists(path.c_str())) {
        for (int attempt = 0; attempt < 3 && !s; ++attempt) {
            ask(T(MASTER), master, sizeof master, true);
            const int r = open_vault(path.c_str(), master, &s);
            if (r == VAULT_AUTH) say(T(WRONG));
            else if (r != VAULT_OK) { say(T(r == VAULT_BUSY ? BUSY : READERR)); break; }
        }
    } else if (vault_exists(backup.c_str())) {
        say(T(BACKUP));
        say(backup.c_str());
        return nullptr;
    } else {
        say(T(WELCOME));
        new_master(master, sizeof master);
        const int r = vault_create(path.c_str(), master, &s);
        if (r != VAULT_OK) say(T(r == VAULT_BUSY ? BUSY : CREATEERR));
    }
    sodium_memzero(master, sizeof master);
    return s;
}

int main() {
#ifdef _WIN32
    const wchar_t *profile = _wgetenv(L"USERPROFILE");
    const std::string folder = profile ? utf8(profile, static_cast<int>(wcslen(profile))) : "";
    const char *home = folder.empty() ? nullptr : folder.c_str();
    const bool terminal = _isatty(_fileno(stdin)) != 0;
#else
    const char *home = std::getenv("HOME");
    const bool terminal = isatty(STDIN_FILENO) != 0;
    umask(077); // only you can read the vault
    const rlimit no_core{0, 0};
    setrlimit(RLIMIT_CORE, &no_core); // a crash must not write passwords to disk
#ifdef __linux__
    prctl(PR_SET_DUMPABLE, 0);
#endif
    if (terminal) {
        tcgetattr(STDIN_FILENO, &original);
        for (int sig : {SIGINT, SIGTERM, SIGHUP, SIGQUIT}) std::signal(sig, on_signal);
    }
#endif
    if (!home || !terminal) {
        std::puts("Please run this in PowerShell, Command Prompt or a Linux terminal (not Git Bash).");
        return 1;
    }
    std::setvbuf(stdin, nullptr, _IONBF, 0); // no hidden copy of what you type
    const std::string path = std::string(home) + "/.coffre.vlt";
    const std::string langfile = std::string(home) + "/.coffre.lang";
    if (FILE *f = vault_fopen(langfile.c_str(), "r")) {
        const int c = std::fgetc(f);
        if (c >= '1' && c <= '5') lang = c - '1';
        std::fclose(f);
    } else {
        choose_language(langfile);
    }
    session *s = unlock(path);
    if (!s) return 1;
    current = s;
    entry *all = vault_entries(s);
#ifdef _WIN32
    upgrade_encoding(all);
#endif

    for (;;) {
        std::puts("");
        say(T(MENU));
        char choice[8], site[64], file[1000];
        ask(T(CHOICE), choice, sizeof choice);
        clear_screen();
        const char c = choice[0] && !choice[1] ? choice[0] : 0;
        if (c == '5') break;
        if (c == '3') {
            for (int i = 0; i < VAULT_ENTRIES; ++i)
                if (all[i].site[0]) { show("- "); say(all[i].site); }
        } else if (c == '6') {
            reused(all);
        } else if (c == '7') {
            ask_path(EXPORT, file, sizeof file);
            if (file[0]) say(T(vault_export(s, file) == VAULT_OK ? EXPORTED : EXPFAIL));
        } else if (c == '8') {
            ask_path(CSV, file, sizeof file);
            if (!file[0]) continue;
            int added, skipped;
            if (vault_import_csv(s, file, &added, &skipped) != VAULT_OK) { say(T(IMPFAIL)); continue; }
            show(T(IMPORTED)); std::printf(": %d / %d\n", added, skipped);
            if (!save(s)) continue;
            reused(all);
            ask(T(DELCSV), choice, sizeof choice);
            const bool gone = choice[0] == 'y' && vault_remove(file) == 0;
            say(T(gone ? DELETED : KEPT));
        } else if (c == '9') {
            choose_language(langfile);
        } else if (c == '0') {
            change_master(s);
        }
        if (c != '1' && c != '2' && c != '4') continue;
        ask(T(SITE), site, sizeof site);
        if (!site[0]) continue;
        entry *e = find(all, site);
        if (c == '1') {
            char answer[8], user[96], password[128];
            if (e) {
                ask(T(REPLACE), answer, sizeof answer);
                if (answer[0] != 'y') continue;
            }
            const bool fresh = !e;
            for (int i = 0; !e && i < VAULT_ENTRIES; ++i)
                if (!all[i].site[0]) e = &all[i];
            if (!e) { say(T(FULL)); continue; }
            ask(T(USER), user, sizeof user);
            ask(T(PASS), password, sizeof password, true);
            if (!password[0]) vault_generate(password, 21);
            if (fresh) sodium_memzero(e, sizeof *e);
            std::snprintf(e->site, sizeof e->site, "%s", site);
            // Enter keeps the username of an existing entry.
            if (fresh || user[0]) std::snprintf(e->user, sizeof e->user, "%s", user);
            vault_set_password(e, password);
            sodium_memzero(password, sizeof password);
            if (save(s)) reused(all, e->password);
        } else if (!e) {
            say(T(NOSITE));
            similar(all, site);
        } else if (c == '2') {
            char date[16] = "?";
            const std::time_t when = static_cast<std::time_t>(e->changed);
            if (when) std::strftime(date, sizeof date, "%Y-%m-%d", std::localtime(&when));
            show(T(USER)); show(": "); say(e->user);
            show(T(CHANGED_ON)); show(": "); say(date);
            show("> "); say(e->password);
            if (e->old[0][0]) say(T(OLD));
            for (int i = 0; i < VAULT_HISTORY && e->old[i][0]; ++i) { show("  "); say(e->old[i]); }
            ask(T(HIDE), choice, sizeof choice, true);
            clear_screen();
        } else {
            ask(T(DEL), choice, sizeof choice);
            if (!std::strcmp(choice, "yes")) { sodium_memzero(e, sizeof *e); save(s); }
        }
    }
    vault_close(s);
    current = nullptr;
    clear_screen();
    say(T(QUIT));
    return 0;
}
