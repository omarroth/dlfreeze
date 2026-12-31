/*
 * usage: runtime_probe_gate SYMBOL INTERP [LIBC...]
 *
 * The probe must accept the pristine runtime and refuse every damaged form
 * of it.  SYMBOL names a function in the last image which only the loader's
 * code validators inspect; the packer's structural checks do not.
 * Exits 77 when the pristine runtime is not admitted.
 */
#include <elf.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "runtime_probe.h"

#define CHECK(condition, what)                                               \
    do {                                                                     \
        if (!(condition)) {                                                  \
            fprintf(stderr, "runtime probe gate: %s\n", what);               \
            return 1;                                                        \
        }                                                                    \
    } while (0)

/* This gate is about the validators, which must not have needed help. */
static int probe(const struct dlfrz_runtime_image *images, size_t count)
{
    struct dlfrz_observed_facts facts;

    return dlfrz_runtime_probe(images, count, &facts) &&
           facts.musl.version == 0 && facts.glibc.version == 0;
}

static int read_image(const char *path, struct dlfrz_runtime_image *image)
{
    struct stat st;
    uint8_t *bytes;
    size_t done = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0 || fstat(fd, &st) < 0 || st.st_size <= 0 ||
        !(bytes = malloc((size_t)st.st_size)))
        return -1;
    while (done < (size_t)st.st_size) {
        ssize_t got = read(fd, bytes + done, (size_t)st.st_size - done);

        if (got <= 0)
            return -1;
        done += (size_t)got;
    }
    close(fd);
    image->bytes = bytes;
    image->size = done;
    return 0;
}

/* Locate a defined dynamic function through the section table. */
static size_t function_offset(const struct dlfrz_runtime_image *image,
                              const char *name, size_t *length)
{
    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)image->bytes;
    const Elf64_Shdr *sections =
        (const Elf64_Shdr *)(image->bytes + ehdr->e_shoff);
    const Elf64_Phdr *phdr =
        (const Elf64_Phdr *)(image->bytes + ehdr->e_phoff);

    for (size_t s = 0; s < ehdr->e_shnum; s++) {
        const Elf64_Sym *symbols;
        const char *names;

        if (sections[s].sh_type != SHT_DYNSYM)
            continue;
        symbols = (const Elf64_Sym *)(image->bytes + sections[s].sh_offset);
        names = (const char *)image->bytes +
                sections[sections[s].sh_link].sh_offset;
        for (size_t i = 0; i < sections[s].sh_size / sizeof(*symbols); i++) {
            if (symbols[i].st_shndx == SHN_UNDEF ||
                strcmp(names + symbols[i].st_name, name) != 0)
                continue;
            for (size_t p = 0; p < ehdr->e_phnum; p++)
                if (phdr[p].p_type == PT_LOAD &&
                    symbols[i].st_value >= phdr[p].p_vaddr &&
                    symbols[i].st_value - phdr[p].p_vaddr <
                        phdr[p].p_filesz) {
                    *length = (size_t)symbols[i].st_size;
                    return (size_t)(symbols[i].st_value - phdr[p].p_vaddr +
                                    phdr[p].p_offset);
                }
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    struct dlfrz_runtime_image images[1 + DLFRZ_RUNTIME_PROBE_MAX_LIBS + 1];
    struct dlfrz_runtime_image original;
    size_t count = 0;
    size_t last;
    size_t offset;
    size_t length = 0;
    uint8_t *damaged;

    CHECK(argc >= 3 && argc - 2 <= 1 + DLFRZ_RUNTIME_PROBE_MAX_LIBS,
          "usage: SYMBOL INTERP [LIBC...]");
    for (int i = 2; i < argc; i++)
        CHECK(read_image(argv[i], &images[count++]) == 0, "unreadable image");
    if (!probe(images, count))
        return 77;
    CHECK(probe(images, count), "second probe differs");

    CHECK(!probe(NULL, 1), "NULL images accepted");
    CHECK(!probe(images, 0), "empty runtime accepted");
    CHECK(!probe(images,
                               2 + DLFRZ_RUNTIME_PROBE_MAX_LIBS),
          "oversized runtime accepted");
    if (count > 1)
        CHECK(!probe(images, 1),
              "glibc interpreter accepted without its libc");
    else {
        images[1] = images[0];
        CHECK(!probe(images, 2),
              "musl accepted with a second libc");
    }

    last = count - 1;
    original = images[last];
    for (size_t size = 1; size < original.size; size *= 7) {
        images[last].size = size;
        CHECK(!probe(images, count),
              "truncated libc accepted");
    }
    images[last] = original;

    offset = function_offset(&original, argv[1], &length);
    CHECK(offset != 0 && length != 0 &&
          offset <= original.size && length <= original.size - offset,
          "validated function not found");
    damaged = malloc(original.size);
    CHECK(damaged != NULL, "out of memory");
    memcpy(damaged, original.bytes, original.size);
    memset(damaged + offset, 0, length);
    images[last].bytes = damaged;
    CHECK(!probe(images, count),
          "undecodable libc accepted");
    images[last] = original;
    CHECK(probe(images, count),
          "a rejected probe changed later admission");
    return 0;
}
