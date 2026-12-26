#include "dynamic_semantics.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

int main(void)
{
    static const uint64_t unsupported[] = {
        DLFRZ_DT_SYMTAB_SHNDX,
        DLFRZ_DT_ANDROID_REL,
        DLFRZ_DT_ANDROID_RELSZ,
        DLFRZ_DT_ANDROID_RELA,
        DLFRZ_DT_ANDROID_RELASZ,
        DLFRZ_DT_ANDROID_RELR,
        DLFRZ_DT_ANDROID_RELRSZ,
        DLFRZ_DT_ANDROID_RELRENT,
        DLFRZ_DT_GNU_PRELINKED,
        DLFRZ_DT_GNU_CONFLICTSZ,
        DLFRZ_DT_GNU_LIBLISTSZ,
        DLFRZ_DT_PLTPADSZ,
        DLFRZ_DT_MOVEENT,
        DLFRZ_DT_MOVESZ,
        DLFRZ_DT_FEATURE_1,
        DLFRZ_DT_POSFLAG_1,
        DLFRZ_DT_SYMINSZ,
        DLFRZ_DT_SYMINENT,
        DLFRZ_DT_CONFIG,
        DLFRZ_DT_GNU_CONFLICT,
        DLFRZ_DT_GNU_LIBLIST,
        DLFRZ_DT_PLTPAD,
        DLFRZ_DT_MOVETAB,
        DLFRZ_DT_SYMINFO,
        DLFRZ_DT_RELCOUNT,
    };
    /* Standard eager-loader hints, standard RELR, and metadata that carries
     * no unimplemented runtime behavior remain admissible.  Unknown tags are
     * tested implicitly by the helper's default branch. */
    static const uint64_t harmless[] = {
        UINT64_C(0),          /* DT_NULL */
        UINT64_C(21),         /* DT_DEBUG */
        UINT64_C(24),         /* DT_BIND_NOW */
        UINT64_C(35),         /* DT_RELRSZ */
        UINT64_C(36),         /* DT_RELR */
        UINT64_C(37),         /* DT_RELRENT */
        UINT64_C(0x6ffffdf8), /* DT_CHECKSUM */
        UINT64_C(0x6ffffef6), /* DT_TLSDESC_PLT */
        UINT64_C(0x6ffffef7), /* DT_TLSDESC_GOT */
        UINT64_C(0x6abc1234), /* Unassigned OS/vendor tag */
#if defined(__x86_64__)
        /* The first two AArch64 numeric assignments are valid x86-64 PLT
         * metadata.  Architecture scoping must win over the shared number. */
        DLFRZ_DT_AARCH64_BTI_PLT,
        DLFRZ_DT_AARCH64_PAC_PLT,
#elif defined(__aarch64__)
        /* These AArch64 tags describe compatible PLT shape/calling
         * convention and do not themselves request a missing transition. */
        DLFRZ_DT_AARCH64_BTI_PLT,
        DLFRZ_DT_AARCH64_VARIANT_PCS,
#endif
    };

    for (size_t i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); i++) {
        if (!dlfrz_dynamic_tag_requires_unsupported_semantics(
                (int64_t)unsupported[i], 1) ||
            dlfrz_dynamic_tag_requires_unsupported_semantics(
                (int64_t)unsupported[i], 0)) {
            fprintf(stderr, "bad unsupported-tag classification: 0x%llx\n",
                    (unsigned long long)unsupported[i]);
            return 1;
        }
    }
    for (size_t i = 0; i < sizeof(harmless) / sizeof(harmless[0]); i++) {
        if (dlfrz_dynamic_tag_requires_unsupported_semantics(
                (int64_t)harmless[i], UINT64_MAX)) {
            fprintf(stderr, "bad harmless-tag classification: 0x%llx\n",
                    (unsigned long long)harmless[i]);
            return 1;
        }
    }

#if defined(__aarch64__)
    {
        static const uint64_t presence_unsupported[] = {
            DLFRZ_DT_AARCH64_PAC_PLT,
            DLFRZ_DT_AARCH64_AUTH_SYM,
            DLFRZ_DT_AARCH64_MEMTAG_MODE,
            DLFRZ_DT_AARCH64_MEMTAG_HEAP,
            DLFRZ_DT_AARCH64_MEMTAG_STACK,
            DLFRZ_DT_AARCH64_MEMTAG_GLOBALS,
            DLFRZ_DT_AARCH64_MEMTAG_GLOBALSSZ,
            DLFRZ_DT_AARCH64_AUTH_RELRSZ,
            DLFRZ_DT_AARCH64_AUTH_RELR,
            DLFRZ_DT_AARCH64_AUTH_RELRENT,
        };

        for (size_t i = 0;
             i < sizeof(presence_unsupported) /
                     sizeof(presence_unsupported[0]);
             i++) {
            if (!dlfrz_dynamic_tag_requires_unsupported_semantics(
                    (int64_t)presence_unsupported[i], 0) ||
                !dlfrz_dynamic_tag_requires_unsupported_semantics(
                    (int64_t)presence_unsupported[i], UINT64_MAX)) {
                fprintf(stderr,
                        "bad presence-tag classification: 0x%llx\n",
                        (unsigned long long)presence_unsupported[i]);
                return 1;
            }
        }
    }
#endif

    {
        const uint64_t supported_flags =
            DLFRZ_DF_ORIGIN | DLFRZ_DF_SYMBOLIC | DLFRZ_DF_BIND_NOW |
            DLFRZ_DF_STATIC_TLS;
        const uint64_t supported_flags_1 =
            DLFRZ_DF_1_NOW | DLFRZ_DF_1_NODELETE | DLFRZ_DF_1_NOOPEN |
            DLFRZ_DF_1_ORIGIN | DLFRZ_DF_1_NODEFLIB |
            DLFRZ_DF_1_NODUMP | DLFRZ_DF_1_NODIRECT;

        if (!dlfrz_dynamic_flags_are_supported(
                supported_flags, supported_flags_1, 0) ||
            !dlfrz_dynamic_flags_are_supported(
                supported_flags, supported_flags_1 | DLFRZ_DF_1_PIE, 1) ||
            dlfrz_dynamic_flags_are_supported(
                supported_flags, supported_flags_1 | DLFRZ_DF_1_PIE, 0) ||
            dlfrz_dynamic_flags_are_supported(
                supported_flags | UINT64_C(0x4), supported_flags_1, 0) ||
            dlfrz_dynamic_flags_are_supported(
                supported_flags, supported_flags_1 | UINT64_C(0x2), 0)) {
            fputs("bad dynamic-flags admission classification\n", stderr);
            return 1;
        }
        if (dlfrz_dynamic_flags_allow_dlopen(DLFRZ_DF_1_NOOPEN) ||
            dlfrz_dynamic_flags_allow_dlopen(DLFRZ_DF_1_PIE) ||
            !dlfrz_dynamic_flags_allow_dlopen(DLFRZ_DF_1_NODELETE)) {
            fputs("bad dlopen flags classification\n", stderr);
            return 1;
        }
        if (!dlfrz_dynamic_flags_are_supported(
                supported_flags, DLFRZ_DF_1_INITFIRST, 0) ||
            !dlfrz_dynamic_initfirst_is_supported(DLFRZ_DF_1_NOW, NULL) ||
            !dlfrz_dynamic_initfirst_is_supported(
                DLFRZ_DF_1_INITFIRST, "libpthread.so.0") ||
            dlfrz_dynamic_initfirst_is_supported(
                DLFRZ_DF_1_INITFIRST, NULL) ||
            dlfrz_dynamic_initfirst_is_supported(
                DLFRZ_DF_1_INITFIRST, "libpthread.so") ||
            dlfrz_dynamic_initfirst_is_supported(
                DLFRZ_DF_1_INITFIRST, "libpthread.so.0.1") ||
            dlfrz_dynamic_initfirst_is_supported(
                DLFRZ_DF_1_INITFIRST, "libother.so.0")) {
            fputs("bad initialize-first classification\n", stderr);
            return 1;
        }
    }
    return 0;
}
