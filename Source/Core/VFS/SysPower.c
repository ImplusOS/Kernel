#include "Core/VFS/SysPower.h"

#include <stdio.h>
#include <string.h>

#include "Core/Power/PowerManager.h"
#include "Core/Process/ProcessManager.h"
#include "Core/Syscall/Syscall_Clock.h"

#define POWER_ROOT  "/sys/power"
#define SUPPLY_ROOT "/sys/class/power_supply"
#define ZONE_ROOT   "/sys/class/thermal"
#define CLOCK_ROOT  "/sys/class/rtc"
#define CLOCK_NAME  "rtc0"
#define ZONE_PREFIX "thermal_zone"

#define MICRO 1000ull
#define NS_PER_S 1000000000ll
#define SECONDS_MAX 4000000000ll
#define WAIT_MS 50u
#define WRITE_MAX 32u

#define WRITE_ID_BASE  0x5057000000000000ull
#define WRITE_STATE    (WRITE_ID_BASE + 1u)
#define WRITE_KIND     (WRITE_ID_BASE + 2u)
#define WRITE_ALARM    (WRITE_ID_BASE + 3u)

#define ERROR_INTERRUPTED (-4)
#define ERROR_INPUT       (-5)
#define ERROR_NOT_ALLOWED (-1)
#define ERROR_BUSY        (-16)
#define ERROR_INVALID     (-22)

static const char *const g_power_files[] = { "mem_sleep", "state" };
static const char *const g_clock_files[] = { "name", "since_epoch", "wakealarm" };
static const char *const g_mains_files[] = { "online", "type", "uevent" };
static const char *const g_battery_files[] = {
    "alarm", "capacity", "capacity_level", "cycle_count", "energy_full", "energy_full_design",
    "energy_now", "manufacturer", "model_name", "power_now", "present", "scope",
    "serial_number", "status", "technology", "type", "uevent", "voltage_min_design",
    "voltage_now",
};
static const char *const g_charge_files[] = {
    "alarm", "capacity", "capacity_level", "charge_full", "charge_full_design", "charge_now",
    "current_now", "cycle_count", "manufacturer", "model_name", "present", "scope",
    "serial_number", "status", "technology", "type", "uevent", "voltage_min_design",
    "voltage_now",
};

#define COUNT(list) ((uint32_t)(sizeof(list) / sizeof((list)[0])))

typedef struct {
    const char *kind;
    bool known;
    int32_t temperature;
} trip_t;

#define TRIPS_MAX 3u

static const char *below(const char *path, const char *root)
{
    const size_t length = strlen(root);
    if (strncmp(path, root, length) != 0 || (path[length] != '/' && path[length] != '\0')) {
        return NULL;
    }
    return path[length] == '/' ? path + length + 1u : path + length;
}

static bool split(const char *rest, char *name, uint32_t capacity, const char **file)
{
    const char *slash = strchr(rest, '/');
    const size_t length = slash != NULL ? (size_t)(slash - rest) : strlen(rest);
    if (length == 0u || length >= capacity) {
        return false;
    }
    memcpy(name, rest, length);
    name[length] = '\0';
    *file = slash != NULL ? slash + 1u : "";
    return strchr(*file, '/') == NULL;
}

static bool find_supply(const char *rest, driver_power_supply_t *out, const char **file)
{
    char name[16];
    if (!split(rest, name, sizeof(name), file)) {
        return false;
    }
    for (uint32_t i = 0u; power_get_supply(i, out); ++i) {
        if (strcmp(out->name, name) == 0) {
            return true;
        }
    }
    return false;
}

static bool find_zone(const char *rest, driver_thermal_zone_t *out, const char **file)
{
    char name[24];
    const size_t prefix = strlen(ZONE_PREFIX);
    if (!split(rest, name, sizeof(name), file) || strncmp(name, ZONE_PREFIX, prefix) != 0 ||
        name[prefix] < '0' || name[prefix] > '9' || name[prefix + 1u] != '\0') {
        return false;
    }
    return power_get_zone((uint32_t)(name[prefix] - '0'), out);
}

static const char *const *files_of(const driver_power_supply_t *supply, uint32_t *count)
{
    if (supply->mains) {
        *count = COUNT(g_mains_files);
        return g_mains_files;
    }
    *count = supply->counts_charge ? COUNT(g_charge_files) : COUNT(g_battery_files);
    return supply->counts_charge ? g_charge_files : g_battery_files;
}

static uint32_t percent(const driver_power_supply_t *supply)
{
    const uint32_t full = supply->full != 0u ? supply->full : supply->design;
    const uint64_t value = full != 0u ? (uint64_t)supply->remaining * 100u / full : 0u;
    return value > 100u ? 100u : (uint32_t)value;
}

static const char *status_text(const driver_power_supply_t *supply)
{
    static const char *const names[] = {
        [DRIVER_POWER_STATE_UNKNOWN] = "Unknown",
        [DRIVER_POWER_STATE_DISCHARGING] = "Discharging",
        [DRIVER_POWER_STATE_CHARGING] = "Charging",
        [DRIVER_POWER_STATE_IDLE] = "Not charging",
        [DRIVER_POWER_STATE_FULL] = "Full",
    };
    return names[supply->state];
}

static const char *technology_text(const driver_power_supply_t *supply)
{
    static const char *const names[][2] = {
        { "LION", "Li-ion" }, { "LI-ION", "Li-ion" }, { "LiIon", "Li-ion" }, { "Li-ion", "Li-ion" },
        { "LiP", "Li-poly" }, { "LIPO", "Li-poly" }, { "Li-poly", "Li-poly" },
        { "LiFe", "LiFe" }, { "NiMH", "NiMH" }, { "NiCd", "NiCd" }, { "PbAc", "Lead-acid" },
    };
    for (uint32_t i = 0u; i < COUNT(names); ++i) {
        if (strcmp(supply->technology, names[i][0]) == 0) {
            return names[i][1];
        }
    }
    return "Unknown";
}

static bool supply_value(const driver_power_supply_t *supply, const char *file, char *out,
                         uint32_t cap)
{
    const uint32_t full = supply->full != 0u ? supply->full : supply->design;
    const struct {
        const char *name;
        uint64_t value;
    } numbers[] = {
        { "alarm", supply->warning * MICRO },
        { "capacity", percent(supply) },
        { "cycle_count", supply->cycles },
        { "charge_full", full * MICRO },
        { "charge_full_design", supply->design * MICRO },
        { "charge_now", supply->remaining * MICRO },
        { "current_now", supply->rate * MICRO },
        { "energy_full", full * MICRO },
        { "energy_full_design", supply->design * MICRO },
        { "energy_now", supply->remaining * MICRO },
        { "power_now", supply->rate * MICRO },
        { "online", supply->online ? 1u : 0u },
        { "present", supply->present ? 1u : 0u },
        { "voltage_min_design", supply->design_voltage * MICRO },
        { "voltage_now", supply->voltage * MICRO },
    };
    for (uint32_t i = 0u; i < COUNT(numbers); ++i) {
        if (strcmp(file, numbers[i].name) == 0) {
            (void)snprintf(out, cap, "%llu", (unsigned long long)numbers[i].value);
            return true;
        }
    }
    const uint32_t left = percent(supply);
    const struct {
        const char *name;
        const char *text;
    } texts[] = {
        { "capacity_level", left >= 100u ? "Full" : supply->remaining <= supply->warning
                                               ? "Low" : "Normal" },
        { "manufacturer", supply->maker },
        { "model_name", supply->model },
        { "scope", "System" },
        { "serial_number", supply->serial },
        { "status", status_text(supply) },
        { "technology", technology_text(supply) },
        { "type", supply->mains ? "Mains" : "Battery" },
    };
    for (uint32_t i = 0u; i < COUNT(texts); ++i) {
        if (strcmp(file, texts[i].name) == 0) {
            (void)snprintf(out, cap, "%s", texts[i].text);
            return true;
        }
    }
    return false;
}

static bool supply_event(const driver_power_supply_t *supply, char *out, uint32_t cap)
{
    uint32_t count = 0u;
    const char *const *files = files_of(supply, &count);
    int used = snprintf(out, cap, "POWER_SUPPLY_NAME=%s\n", supply->name);
    for (uint32_t i = 0u; i < count; ++i) {
        char value[48];
        char key[32];
        if (strcmp(files[i], "uevent") == 0 || strcmp(files[i], "scope") == 0 ||
            !supply_value(supply, files[i], value, sizeof(value))) {
            continue;
        }
        uint32_t at = 0u;
        for (; files[i][at] != '\0' && at + 1u < sizeof(key); ++at) {
            const char c = files[i][at];
            key[at] = c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c;
        }
        key[at] = '\0';
        if (used < 0 || (uint32_t)used + strlen(key) + strlen(value) + 16u >= cap) {
            return true;
        }
        used += snprintf(out + used, cap - (uint32_t)used, "POWER_SUPPLY_%s=%s\n", key, value);
    }
    return true;
}

static uint32_t trips_of(const driver_thermal_zone_t *zone, trip_t out[TRIPS_MAX])
{
    const trip_t all[TRIPS_MAX] = {
        { "critical", zone->has_critical, zone->critical },
        { "hot", zone->has_hot, zone->hot },
        { "passive", zone->has_passive, zone->passive },
    };
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < TRIPS_MAX; ++i) {
        if (all[i].known) {
            out[count++] = all[i];
        }
    }
    return count;
}

static bool zone_value(const driver_thermal_zone_t *zone, const char *file, char *out,
                       uint32_t cap)
{
    if (strcmp(file, "type") == 0) {
        (void)snprintf(out, cap, "acpitz\n");
        return true;
    }
    if (strcmp(file, "temp") == 0) {
        (void)snprintf(out, cap, "%d\n", zone->has_temperature ? (int)zone->temperature : 0);
        return true;
    }
    trip_t trips[TRIPS_MAX];
    const uint32_t count = trips_of(zone, trips);
    for (uint32_t i = 0u; i < count; ++i) {
        char name[32];
        (void)snprintf(name, sizeof(name), "trip_point_%u_type", i);
        if (strcmp(file, name) == 0) {
            (void)snprintf(out, cap, "%s\n", trips[i].kind);
            return true;
        }
        (void)snprintf(name, sizeof(name), "trip_point_%u_temp", i);
        if (strcmp(file, name) == 0) {
            (void)snprintf(out, cap, "%d\n", (int)trips[i].temperature);
            return true;
        }
    }
    return false;
}

static bool clock_value(const char *file, char *out, uint32_t cap)
{
    if (strcmp(file, "name") == 0) {
        (void)snprintf(out, cap, "power\n");
        return true;
    }
    if (strcmp(file, "since_epoch") == 0) {
        (void)snprintf(out, cap, "%lld\n", (long long)(clock_realtime_ns() / NS_PER_S));
        return true;
    }
    if (strcmp(file, "wakealarm") == 0) {
        const int64_t alarm = power_get_alarm();
        out[0] = '\0';
        if (alarm != 0) {
            (void)snprintf(out, cap, "%lld\n", (long long)(alarm / NS_PER_S));
        }
        return true;
    }
    return false;
}

bool sys_power_owns(const char *path)
{
    return below(path, POWER_ROOT) != NULL || below(path, SUPPLY_ROOT) != NULL ||
           below(path, ZONE_ROOT) != NULL || below(path, CLOCK_ROOT) != NULL;
}

bool sys_power_text(const char *path, char *out, uint32_t cap)
{
    const char *file = NULL;
    const char *rest = below(path, POWER_ROOT);
    if (rest != NULL) {
        const bool state = strcmp(rest, "state") == 0;
        (void)snprintf(out, cap, "%s\n", state ? "freeze mem" : "[s2idle]");
        return state || strcmp(rest, "mem_sleep") == 0;
    }
    rest = below(path, SUPPLY_ROOT);
    if (rest != NULL) {
        driver_power_supply_t supply;
        if (!find_supply(rest, &supply, &file)) {
            return false;
        }
        if (strcmp(file, "uevent") == 0) {
            return supply_event(&supply, out, cap);
        }
        uint32_t count = 0u;
        const char *const *files = files_of(&supply, &count);
        for (uint32_t i = 0u; i < count; ++i) {
            if (strcmp(files[i], file) == 0 && supply_value(&supply, file, out, cap - 1u)) {
                strcat(out, "\n");
                return true;
            }
        }
        return false;
    }
    rest = below(path, ZONE_ROOT);
    if (rest != NULL) {
        driver_thermal_zone_t zone;
        return find_zone(rest, &zone, &file) && zone_value(&zone, file, out, cap);
    }
    rest = below(path, CLOCK_ROOT "/" CLOCK_NAME);
    return rest != NULL && clock_value(rest, out, cap);
}

bool sys_power_is_directory(const char *path)
{
    const char *file = NULL;
    driver_power_supply_t supply;
    driver_thermal_zone_t zone;
    if (strcmp(path, POWER_ROOT) == 0 || strcmp(path, SUPPLY_ROOT) == 0 ||
        strcmp(path, ZONE_ROOT) == 0 || strcmp(path, CLOCK_ROOT) == 0 ||
        strcmp(path, CLOCK_ROOT "/" CLOCK_NAME) == 0) {
        return true;
    }
    const char *rest = below(path, SUPPLY_ROOT);
    if (rest != NULL) {
        return find_supply(rest, &supply, &file) && *file == '\0';
    }
    rest = below(path, ZONE_ROOT);
    return rest != NULL && find_zone(rest, &zone, &file) && *file == '\0';
}

static bool name_entry(vfs_dirent_t *out, const char *name, bool directory)
{
    memset(out, 0, sizeof(*out));
    strncpy(out->name, name, sizeof(out->name) - 1u);
    out->is_directory = directory;
    return true;
}

static bool zone_entry(const driver_thermal_zone_t *zone, uint32_t index, vfs_dirent_t *out)
{
    trip_t trips[TRIPS_MAX];
    if (index < 2u) {
        return name_entry(out, index == 0u ? "temp" : "type", false);
    }
    index -= 2u;
    if (index >= trips_of(zone, trips) * 2u) {
        return false;
    }
    char name[32];
    (void)snprintf(name, sizeof(name), "trip_point_%u_%s", index / 2u,
                   index % 2u == 0u ? "temp" : "type");
    return name_entry(out, name, false);
}

bool sys_power_entry(const char *path, uint32_t index, vfs_dirent_t *out)
{
    const char *file = NULL;
    driver_power_supply_t supply;
    driver_thermal_zone_t zone;
    if (strcmp(path, POWER_ROOT) == 0) {
        return index < COUNT(g_power_files) && name_entry(out, g_power_files[index], false);
    }
    if (strcmp(path, CLOCK_ROOT) == 0) {
        return index == 0u && name_entry(out, CLOCK_NAME, true);
    }
    if (below(path, CLOCK_ROOT) != NULL) {
        return index < COUNT(g_clock_files) && name_entry(out, g_clock_files[index], false);
    }
    if (strcmp(path, SUPPLY_ROOT) == 0) {
        return power_get_supply(index, &supply) && name_entry(out, supply.name, true);
    }
    const char *rest = below(path, SUPPLY_ROOT);
    if (rest != NULL) {
        uint32_t count = 0u;
        if (!find_supply(rest, &supply, &file)) {
            return false;
        }
        const char *const *files = files_of(&supply, &count);
        return index < count && name_entry(out, files[index], false);
    }
    if (strcmp(path, ZONE_ROOT) == 0) {
        char name[24];
        (void)snprintf(name, sizeof(name), ZONE_PREFIX "%u", index);
        return power_get_zone(index, &zone) && name_entry(out, name, true);
    }
    rest = below(path, ZONE_ROOT);
    return rest != NULL && find_zone(rest, &zone, &file) && zone_entry(&zone, index, out);
}

uint64_t sys_power_write_id(const char *path)
{
    return strcmp(path, POWER_ROOT "/state") == 0                          ? WRITE_STATE
           : strcmp(path, POWER_ROOT "/mem_sleep") == 0                    ? WRITE_KIND
           : strcmp(path, CLOCK_ROOT "/" CLOCK_NAME "/wakealarm") == 0     ? WRITE_ALARM : 0u;
}


static int64_t sleep_until_woken(void)
{
    const uint64_t request = power_request_sleep();
    while (!power_sleep_is_over(request)) {
        if (process_fatal_signal_waits()) {
            return ERROR_INTERRUPTED;
        }
        power_sleep_in_place(WAIT_MS);
    }
    return 0;
}

static int64_t set_alarm(const char *text)
{
    const bool relative = text[0] == '+';
    const char *at = relative ? text + 1 : text;
    int64_t number = 0;
    if (*at == '\0') {
        return ERROR_INVALID;
    }
    for (; *at != '\0'; ++at) {
        if (*at < '0' || *at > '9' || number > SECONDS_MAX / 10) {
            return ERROR_INVALID;
        }
        number = number * 10 + (*at - '0');
    }
    const int64_t now = clock_realtime_ns();
    const int64_t wanted = number * NS_PER_S + (relative ? now : 0);
    if (number == 0 || wanted <= now) {
        power_set_alarm(0);
        return 0;
    }
    if (power_get_alarm() != 0) {
        return ERROR_BUSY;
    }
    power_set_alarm(wanted);
    return 0;
}

int64_t sys_power_write(uint64_t id, const uint8_t *data, uint64_t size)
{
    char text[WRITE_MAX];
    if (process_access_uid(process_get_current_pid()) != 0u) {
        return ERROR_NOT_ALLOWED;
    }
    if (size == 0u || size >= sizeof(text)) {
        return ERROR_INVALID;
    }
    memcpy(text, data, size);
    text[size] = '\0';
    char *line = strchr(text, '\n');
    if (line != NULL) {
        *line = '\0';
    }
    int64_t result = ERROR_INVALID;
    if (id == WRITE_STATE) {
        result = strcmp(text, "mem") == 0 || strcmp(text, "freeze") == 0 ? sleep_until_woken()
                                                                         : ERROR_INVALID;
    } else if (id == WRITE_KIND) {
        result = strcmp(text, "s2idle") == 0 ? 0 : ERROR_INVALID;
    } else if (id == WRITE_ALARM) {
        result = set_alarm(text);
    } else {
        result = ERROR_INPUT;
    }
    return result == 0 ? (int64_t)size : result;
}
