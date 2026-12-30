#ifndef DLFREEZE_MUSL_LAYOUT_H
#define DLFREEZE_MUSL_LAYOUT_H

#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * Direct musl startup has to construct the initial struct pthread and the
 * small public prefix of struct __libc which the dynamic linker normally
 * owns.  Those structures are private musl ABI, and musl has kept one shape
 * of them per architecture since 1.2.2.
 *
 * A profile is only a candidate.  It is never authority for a private write:
 * the loader derives and cross-checks every field it uses from the mapped
 * target's exported implementations before installing the target thread
 * pointer.  The release string is therefore not consulted at all: a release
 * or development snapshot which was never seen before is admitted if its own
 * code proves this shape, and a downstream build which reports a familiar
 * release is refused if its code does not.
 */
struct dlfrz_musl_layout {
    uint16_t machine;

    uint16_t pthread_size;
    uint16_t tp_self_delta;
    uint16_t thread_dtv;
    uint16_t thread_prev;
    uint16_t thread_next;
    uint16_t thread_sysinfo;
    uint16_t thread_canary;
    uint16_t thread_tid;
    uint16_t thread_errno;
    uint16_t thread_detach;
    uint16_t thread_robust;
    uint16_t thread_locale;
    int8_t detach_initial;

    uint16_t libc_size;
    uint16_t libc_can_do_threads;
    uint16_t libc_threaded;
    uint16_t libc_tls_head;
    uint16_t libc_tls_size;
    uint16_t libc_tls_align;
    uint16_t libc_tls_cnt;
    uint16_t libc_global_locale;
    uint8_t libc_flag_width;
};

static const struct dlfrz_musl_layout dlfrz_musl_layouts[] = {
    { EM_X86_64, 200, 0, 8, 16, 24, 32, 40, 48, 52, 56, 136, 168, 2,
      104, 0, 1, 16, 24, 32, 40, 56, 1 },
    { EM_AARCH64, 200, 200, 192, 8, 16, 24, 184, 32, 36, 40, 120, 152, 2,
      104, 0, 1, 16, 24, 32, 40, 56, 1 },
};

static inline int dlfrz_musl_has_text(const uint8_t *data, size_t size,
                                      const char *text)
{
    size_t length = strlen(text);
    size_t offset = 0;

    while (offset < size && length <= size - offset) {
        const uint8_t *found = (const uint8_t *)memchr(
            data + offset, text[0], size - offset - length + 1);

        if (!found)
            return 0;
        if (memcmp(found, text, length) == 0)
            return 1;
        offset = (size_t)(found - data) + 1;
    }
    return 0;
}

/* The profile to prove against a musl dynamic linker of this architecture,
 * recognized by the usage text which every release prints. */
static inline const struct dlfrz_musl_layout *
dlfrz_musl_layout_lookup(uint16_t machine, const uint8_t *data, size_t size)
{
    const char *arch_marker;

    if (!data)
        return NULL;
    if (machine == EM_X86_64)
        arch_marker = "musl libc (x86_64)";
    else if (machine == EM_AARCH64)
        arch_marker = "musl libc (aarch64)";
    else
        return NULL;
    if (!dlfrz_musl_has_text(data, size, arch_marker) ||
        !dlfrz_musl_has_text(data, size, "Version %s") ||
        !dlfrz_musl_has_text(data, size, "Dynamic Program Loader"))
        return NULL;
    for (size_t i = 0;
         i < sizeof(dlfrz_musl_layouts) / sizeof(dlfrz_musl_layouts[0]); i++)
        if (dlfrz_musl_layouts[i].machine == machine)
            return &dlfrz_musl_layouts[i];
    return NULL;
}

#endif
