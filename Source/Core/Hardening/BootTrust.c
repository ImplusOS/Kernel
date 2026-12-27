#include "Core/Hardening/BootTrust.h"

#include <stdlib.h>
#include <string.h>

#include "Core/Hardening/TPM.h"
#include "Core/VFS/VFS.h"
#include "Crypto/Crypto.h"
#include "Debug/Serial/Serial.h"
#include "MMU/Paging.h"

#define HASH_DIGITS     (2u * TPM_DIGEST_BYTES)
#define NAME_AT         (HASH_DIGITS + 2u)
#define MANIFEST_MAX    (1024u * 1024u)
#define PCR_LOADED      9u
#define FILE_MAX        (64u * 1024u * 1024u)
#define DIRECT_MAP_END  (1ULL << 32)

static char *g_manifest;
static bool g_enforced;

void boot_trust_init(const BOOT_INFO *boot_info)
{
    const uint64_t size = boot_info->ManifestSize;
    g_enforced = boot_info->SecureBoot != 0u;
    if (g_enforced) {
        serial_write_string("[trust] secure boot is on\n");
    }
    if (boot_info->ManifestAddress == 0u || size == 0u || size > MANIFEST_MAX) {
        return;
    }
    const char *text = boot_info->ManifestAddress < DIRECT_MAP_END
                           ? (const char *)(uintptr_t)boot_info->ManifestAddress
                           : (const char *)map_mmio_virt(boot_info->ManifestAddress);
    g_manifest = text != NULL ? (char *)malloc((size_t)size + 1u) : NULL;
    if (g_manifest != NULL) {
        memcpy(g_manifest, text, (size_t)size);
        g_manifest[size] = '\0';
    }
}

static void write_digits(const uint8_t *hash, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (uint32_t i = 0u; i < TPM_DIGEST_BYTES; ++i) {
        out[2u * i] = digits[hash[i] >> 4];
        out[2u * i + 1u] = digits[hash[i] & 15u];
    }
}

static bool is_listed(const char *path, const char *hash)
{
    const size_t path_length = strlen(path);
    const char *line = g_manifest;
    while (line != NULL && *line != '\0') {
        const char *end = strchr(line, '\n');
        const size_t length = end != NULL ? (size_t)(end - line) : strlen(line);
        if (length == NAME_AT + path_length && strncasecmp(line + NAME_AT, path, path_length) == 0) {
            return memcmp(line, hash, HASH_DIGITS) == 0;
        }
        line = end != NULL ? end + 1 : NULL;
    }
    return false;
}

bool boot_trust_admit(const char *path, const void *data, size_t size)
{
    uint8_t hash[TPM_DIGEST_BYTES];
    char digits[HASH_DIGITS];
    crypto_sha256((const uint8_t *)data, size, hash);
    write_digits(hash, digits);
    if (is_listed(path[0] == '/' ? path + 1 : path, digits)) {
        return true;
    }
    if (g_enforced || g_manifest != NULL) {
        serial_write_string("[trust] not in the list: ");
        serial_write_string(path);
        serial_write_string(g_enforced ? " (refused)\n" : "\n");
    }
    if (g_enforced) {
        return false;
    }
    if (!tpm_extend(PCR_LOADED, hash)) {
        tpm_forbid();
    }
    return true;
}

bool boot_trust_admit_file(const char *path)
{
    vfs_file_t file;
    memset(&file, 0, sizeof(file));
    if (!vfs_find_file(path, &file)) {
        return false;
    }
    const uint64_t size = vfs_get_file_size(&file);
    uint8_t *data = size != 0u && size <= FILE_MAX ? (uint8_t *)malloc((size_t)size) : NULL;
    const bool good = data != NULL && vfs_read_at(&file, 0u, data, (uint32_t)size);
    (void)vfs_close_file(&file);
    const bool admitted = good && boot_trust_admit(path, data, (size_t)size);
    free(data);
    return admitted;
}
