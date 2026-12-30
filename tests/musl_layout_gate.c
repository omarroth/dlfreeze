#include "common.h"
#include "musl_layout.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int range_fits(size_t offset, size_t length, size_t size)
{
    return offset <= size && length <= size - offset;
}

/* Replace the first copy of TEXT.  Keeping the byte count keeps the copied
 * dynamic linker runnable. */
static int replace_text(uint8_t *elf, size_t elf_size, const char *text,
                        size_t length, char replacement)
{
    for (size_t i = 0; length <= elf_size && i <= elf_size - length; i++) {
        if (memcmp(elf + i, text, length) != 0)
            continue;
        elf[i] = (uint8_t)replacement;
        return 0;
    }
    return -1;
}

static int is_admitted_musl(const uint8_t *elf, size_t elf_size)
{
    return elf_size >= sizeof(Elf64_Ehdr) &&
           memcmp(elf, ELFMAG, SELFMAG) == 0 &&
           elf[EI_CLASS] == ELFCLASS64 && elf[EI_DATA] == ELFDATA2LSB &&
           dlfrz_musl_layout_lookup(((const Elf64_Ehdr *)elf)->e_machine,
                                    elf, elf_size) != NULL;
}

/* Take away part of what identifies a musl dynamic linker. */
static int patch_family_identity(uint8_t *elf, size_t elf_size)
{
    static const char marker[] = "Dynamic Program Loader";

    return is_admitted_musl(elf, elf_size)
        ? replace_text(elf, elf_size, marker, sizeof(marker) - 1, 'X') : -1;
}

/* Turn 1.2.N into 9.2.N, a release which nothing knows about. */
static int patch_release(uint8_t *elf, size_t elf_size)
{
    static const char release[] = "1.2.";

    if (!is_admitted_musl(elf, elf_size))
        return -1;
    for (size_t i = 0; i + sizeof(release) + 1 <= elf_size; i++) {
        size_t end = i + sizeof(release) - 1;

        if (memcmp(elf + i, release, sizeof(release) - 1) == 0 &&
            elf[end] >= '0' && elf[end] <= '9' && elf[end + 1] == '\0') {
            elf[i] = '9';
            return 0;
        }
    }
    return -1;
}

static int patch_frozen_interp(uint8_t *map, size_t size)
{
    struct dlfrz_footer *footer;
    struct dlfrz_entry *entries;
    size_t entries_size;

    if (size < sizeof(struct dlfrz_footer))
        return -1;
    footer = (struct dlfrz_footer *)(map + size - sizeof(*footer));
    if (memcmp(footer->magic, DLFRZ_MAGIC, sizeof(footer->magic)) != 0 ||
        footer->version != DLFRZ_VERSION)
        return -1;
    entries_size = (size_t)footer->num_entries * sizeof(struct dlfrz_entry);
    if (!range_fits((size_t)footer->manifest_offset, entries_size, size))
        return -1;
    entries = (struct dlfrz_entry *)(map + footer->manifest_offset);

    for (uint32_t i = 0; i < footer->num_entries; i++) {
        if (!(entries[i].flags & DLFRZ_FLAG_INTERP) ||
            !range_fits((size_t)entries[i].data_offset,
                        (size_t)entries[i].data_size, size))
            continue;
        return patch_family_identity(map + entries[i].data_offset,
                                     (size_t)entries[i].data_size);
    }
    return -1;
}

/* Understate the size of pthread_create.  Nothing at run time reads it, but
 * the loader's validators no longer find the code they need: a stand-in for
 * a compiler whose output they do not recognize. */
static int patch_unrecognized(uint8_t *elf, size_t elf_size)
{
    const ElfW(Ehdr) *ehdr = (const ElfW(Ehdr) *)elf;
    const ElfW(Shdr) *sections = (const ElfW(Shdr) *)(elf + ehdr->e_shoff);

    if (!is_admitted_musl(elf, elf_size) ||
        !range_fits((size_t)ehdr->e_shoff,
                    ehdr->e_shnum * sizeof(*sections), elf_size))
        return -1;
    for (size_t s = 0; s < ehdr->e_shnum; s++) {
        const ElfW(Shdr) *names;
        ElfW(Sym) *symbols;

        if (sections[s].sh_type != SHT_DYNSYM ||
            sections[s].sh_link >= ehdr->e_shnum)
            continue;
        names = &sections[sections[s].sh_link];
        if (!range_fits((size_t)sections[s].sh_offset,
                        (size_t)sections[s].sh_size, elf_size) ||
            !range_fits((size_t)names->sh_offset, (size_t)names->sh_size,
                        elf_size))
            return -1;
        symbols = (ElfW(Sym) *)(elf + sections[s].sh_offset);
        for (size_t i = 0; i < sections[s].sh_size / sizeof(*symbols); i++) {
            static const char name[] = "pthread_create";

            if (!range_fits(symbols[i].st_name, sizeof(name),
                            (size_t)names->sh_size) ||
                memcmp(elf + names->sh_offset + symbols[i].st_name, name,
                       sizeof(name)) != 0)
                continue;
            symbols[i].st_size = 16;
            return 0;
        }
    }
    return -1;
}

enum patch_kind {
    PATCH_ELF_FAMILY,
    PATCH_ELF_RELEASE,
    PATCH_ELF_UNRECOGNIZED,
    PATCH_FROZEN
};

static int patch_file(const char *path, enum patch_kind kind)
{
    struct stat st;
    uint8_t *map;
    int fd;
    int rc;

    fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        perror(path);
        return 1;
    }
    if (fstat(fd, &st) < 0 || st.st_size <= 0) {
        perror("fstat");
        close(fd);
        return 1;
    }
    map = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE,
               MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        perror("mmap");
        close(fd);
        return 1;
    }
    rc = kind == PATCH_FROZEN ? patch_frozen_interp(map, (size_t)st.st_size)
       : kind == PATCH_ELF_RELEASE ? patch_release(map, (size_t)st.st_size)
       : kind == PATCH_ELF_UNRECOGNIZED
           ? patch_unrecognized(map, (size_t)st.st_size)
       : patch_family_identity(map, (size_t)st.st_size);
    if (rc == 0 && msync(map, (size_t)st.st_size, MS_SYNC) < 0) {
        perror("msync");
        rc = -1;
    }
    munmap(map, (size_t)st.st_size);
    close(fd);
    if (rc != 0)
        fprintf(stderr, "%s: could not patch musl identity\n", path);
    return rc != 0;
}

static int profile_matches(uint16_t machine, const char *image,
                           size_t image_size, size_t tid_offset)
{
    const struct dlfrz_musl_layout *layout = dlfrz_musl_layout_lookup(
        machine, (const uint8_t *)image, image_size);

    return layout && layout->machine == machine &&
           layout->pthread_size == 200 && layout->thread_tid == tid_offset;
}

/* Only the family and architecture are identified here.  Whether a build has
 * the profile's layout is decided by its code, whatever release it reports. */
static int selftest(void)
{
    static const char x86_126[] =
        "musl libc (x86_64)\0Version %s\0Dynamic Program Loader\0"
        "1.2.6\0";
    static const char arm_125[] =
        "musl libc (aarch64)\0Version %s\0Dynamic Program Loader\0"
        "1.2.5\0";
    static const char unknown_release[] =
        "musl libc (x86_64)\0Version %s\0Dynamic Program Loader\0"
        "1.2.99-git-1-g0123456\0";
    static const char no_release[] =
        "musl libc (x86_64)\0Version %s\0Dynamic Program Loader";
    /* Every marker's first byte also occurs right before it. */
    static const char false_starts[] =
        "mmusl libc (x86_64)VVersion %sDDynamic Program Loader";
    static const char missing_banner[] =
        "musl libc (x86_64)\0Version %s\0not the loader banner\0"
        "1.2.6\0";
    static const char wrong_arch_marker[] =
        "musl libc (aarch64)\0Version %s\0Dynamic Program Loader\0"
        "1.2.6\0";
    static const char truncated_tail[] =
        "1.2.6\0musl libc (x86_64)\0Version %s\0Dynamic Program Loader";

    /* Byte counts leave out the terminator which the compiler adds, so the
     * last marker can end exactly at the end of the image. */
    return !(profile_matches(EM_X86_64, x86_126, sizeof(x86_126), 48) &&
             profile_matches(EM_AARCH64, arm_125, sizeof(arm_125), 32) &&
             profile_matches(EM_X86_64, unknown_release,
                             sizeof(unknown_release), 48) &&
             profile_matches(EM_X86_64, no_release,
                             sizeof(no_release) - 1, 48) &&
             profile_matches(EM_X86_64, false_starts,
                             sizeof(false_starts) - 1, 48) &&
             !dlfrz_musl_layout_lookup(EM_X86_64,
                                       (const uint8_t *)missing_banner,
                                       sizeof(missing_banner)) &&
             !dlfrz_musl_layout_lookup(EM_X86_64,
                                       (const uint8_t *)wrong_arch_marker,
                                       sizeof(wrong_arch_marker)) &&
             !dlfrz_musl_layout_lookup(EM_X86_64,
                                       (const uint8_t *)truncated_tail,
                                       sizeof(truncated_tail) - 2) &&
             !dlfrz_musl_layout_lookup(EM_386,
                                       (const uint8_t *)x86_126,
                                       sizeof(x86_126)) &&
             !dlfrz_musl_layout_lookup(EM_X86_64, NULL, 0));
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0)
        return selftest();
    if (argc == 3 && strcmp(argv[1], "--elf") == 0)
        return patch_file(argv[2], PATCH_ELF_FAMILY);
    if (argc == 3 && strcmp(argv[1], "--elf-release") == 0)
        return patch_file(argv[2], PATCH_ELF_RELEASE);
    if (argc == 3 && strcmp(argv[1], "--elf-unrecognized") == 0)
        return patch_file(argv[2], PATCH_ELF_UNRECOGNIZED);
    if (argc == 3 && strcmp(argv[1], "--frozen") == 0)
        return patch_file(argv[2], PATCH_FROZEN);
    fprintf(stderr, "usage: %s --selftest | --elf FILE | "
            "--elf-release FILE | --elf-unrecognized FILE | --frozen FILE\n", argv[0]);
    return 2;
}
