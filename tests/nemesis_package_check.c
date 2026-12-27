/* Host interoperability check. Link only the pinned upstream parsers, never
 * the daemon or installer. Run in an empty temporary directory against our
 * locally built, already verified USB archive. See android/README.md. */
#include "nemesis.h"

#define EXPECT(ok) do { if (!(ok)) { fprintf(stderr, "failed: %s\n", #ok); return 1; } } while (0)

static int field(const ini_file *ini, const char *section, const char *name, const char *expected) {
    const char *value = ini_get(ini, section, name);
    return value && !strcmp(value, expected);
}

/* The two fixed layouts have at most one subdirectory per extraction. */
int mkdir_p(const char *path, mode_t mode) {
    return mkdir(path, mode) == 0 || errno == EEXIST ? 0 : -1;
}

int read_file(const char *path, char *buffer, size_t size) {
    FILE *input = fopen(path, "rb");
    if (!input) return -1;
    size_t length = fread(buffer, 1, size - 1, input);
    buffer[length] = 0;
    int success = !ferror(input) && length == size - 1;
    fclose(input);
    return success ? (int)length : -1;
}

int main(int argc, char **argv) {
    ini_file ini;
    pkg_meta meta;
    char text[8192], error[256];
    const char *inner = "usb/packages/5w.bluelink.tethering.zip";
    EXPECT(argc == 3);
    EXPECT(!strcmp(NEMESIS_VERSION, "1.16.9"));
    EXPECT(mkdir("usb", 0700) == 0 && mkdir("package", 0700) == 0);
    EXPECT(zip_extract(argv[1], "usb") == 0);
    EXPECT(ini_load(&ini, "usb/NEMESIS.data") == 0);
    EXPECT(field(&ini, "nemesis", "type", "install"));
    EXPECT(field(&ini, "nemesis", "path", inner + strlen("usb/")));
    ini_free(&ini);
    EXPECT(zip_extract_file(inner, "NEMESIS.data", text, sizeof(text)) == 0);
    EXPECT(ini_load_mem(&ini, text) == 0);
    EXPECT(meta_parse(&ini, &meta, error, sizeof(error)) == 0);
    EXPECT(!strcmp(meta.id, "5w.bluelink.tethering"));
    EXPECT(!strcmp(meta.types, "application"));
    EXPECT(!strcmp(meta.pkg_ver, argv[2]));
    EXPECT(field(&ini, "nemesis", "postinstall", "bin/install.sh"));
    EXPECT(field(&ini, "app.0", "kind", "apk"));
    EXPECT(field(&ini, "app.0", "path", "app/diagnostics.apk"));
    EXPECT(field(&ini, "app.0", "package", "com.nemesis.bluelinktethering"));
    EXPECT(field(&ini, "app.0", "component",
                 "com.nemesis.bluelinktethering/com.nemesis.bluelinktethering.MainActivity"));
    EXPECT(!ini_has_section(&ini, "service.0"));
    ini_free(&ini);
    EXPECT(zip_extract(inner, "package") == 0);
    printf("NEMESIS %s accepted metadata for %s %s and extracted both ZIPs\n",
           NEMESIS_VERSION, meta.id, meta.pkg_ver);
    return 0;
}
