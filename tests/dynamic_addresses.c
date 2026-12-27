/* Print, for each loaded object, which dynamic entries hold absolute
 * addresses.  glibc relocates some of them in place and musl none. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <stdio.h>
#include <string.h>

static void show(const struct link_map *map)
{
    static const struct { long tag; const char *name; } tags[] = {
        { DT_HASH, "hash" }, { DT_PLTGOT, "pltgot" }, { DT_STRTAB, "strtab" },
        { DT_SYMTAB, "symtab" }, { DT_RELA, "rela" }, { DT_JMPREL, "jmprel" },
        { DT_VERSYM, "versym" }, { DT_GNU_HASH, "gnu_hash" },
        { DT_VERNEED, "verneed" }, { DT_INIT_ARRAY, "init_array" }
    };

    for (const ElfW(Dyn) *entry = map->l_ld; entry->d_tag != DT_NULL; entry++)
        for (size_t i = 0; i < sizeof(tags) / sizeof(tags[0]); i++)
            if (entry->d_tag == tags[i].tag)
                printf(" %s=%d", tags[i].name,
                       entry->d_un.d_ptr >= map->l_addr);
    putchar('\n');
}

int main(int argc, char **argv)
{
    struct link_map *map;

    for (int i = 0; i < argc; i++) {
        void *handle = dlopen(i == 0 ? NULL : argv[i], RTLD_NOW);

        if (!handle || dlinfo(handle, RTLD_DI_LINKMAP, &map) != 0)
            return 1;
        printf("%d", i);
        show(map);
    }
    return 0;
}
