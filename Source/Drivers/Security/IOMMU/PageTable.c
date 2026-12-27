#include "IOMMU_Port.h"

#define ENTRY_BITS 9u
#define PAGE_BITS  12u

static table_format_t g_format;
static uint64_t *g_root;
static uint64_t g_root_address;

typedef struct node {
    uint64_t    *entries;
    struct node *below[IOMMU_ENTRIES];
} node_t;

static node_t *g_top;

static node_t *new_node(uint64_t *address)
{
    node_t *node = (node_t *)g_api->mem.malloc(sizeof(*node));
    if (node == NULL) {
        return NULL;
    }
    g_api->mem.memset(node, 0, sizeof(*node));
    node->entries = (uint64_t *)iommu_pages(1u, address);
    if (node->entries == NULL) {
        g_api->mem.free(node);
        return NULL;
    }
    if (!g_format.coherent) {
        iommu_flush(node->entries, IOMMU_PAGE);
    }
    return node;
}

bool tables_start(const table_format_t *format)
{
    g_format = *format;
    g_top = new_node(&g_root_address);
    g_root = g_top != NULL ? g_top->entries : NULL;
    return g_root != NULL;
}

uint64_t tables_root(void)
{
    return g_root_address;
}

static void set(uint64_t *entry, uint64_t value)
{
    __atomic_store_n(entry, value, __ATOMIC_RELEASE);
    if (!g_format.coherent) {
        iommu_flush(entry, sizeof(*entry));
    }
}

static uint64_t *find(uint64_t address, bool create)
{
    node_t *node = g_top;
    for (uint32_t level = g_format.levels; level > 1u; --level) {
        const uint32_t index =
            (uint32_t)(address >> (PAGE_BITS + ENTRY_BITS * (level - 1u))) & (IOMMU_ENTRIES - 1u);
        if (node->below[index] == NULL) {
            uint64_t below = 0u;
            node_t *made = create ? new_node(&below) : NULL;
            if (made == NULL) {
                return NULL;
            }
            node->below[index] = made;
            set(&node->entries[index], g_format.table(below, level - 1u));
        }
        node = node->below[index];
    }
    return &node->entries[(address >> PAGE_BITS) & (IOMMU_ENTRIES - 1u)];
}

bool tables_add(uint64_t address, uint64_t bytes)
{
    const uint64_t limit = 1ull << (PAGE_BITS + ENTRY_BITS * g_format.levels);
    const uint64_t end = address + bytes;
    if (end > limit || end < address) {
        return false;
    }
    for (uint64_t at = address & ~(uint64_t)(IOMMU_PAGE - 1u); at < end; at += IOMMU_PAGE) {
        uint64_t *entry = find(at, true);
        if (entry == NULL) {
            return false;
        }
        set(entry, g_format.page(at));
    }
    return true;
}

void tables_remove(uint64_t address, uint64_t bytes)
{
    const uint64_t end = address + bytes;
    for (uint64_t at = address & ~(uint64_t)(IOMMU_PAGE - 1u); at < end; at += IOMMU_PAGE) {
        uint64_t *entry = find(at, false);
        if (entry != NULL) {
            set(entry, 0u);
        }
    }
}
