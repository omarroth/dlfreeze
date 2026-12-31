#ifndef DLFREEZE_COMMON_H
#define DLFREEZE_COMMON_H

#include <stdint.h>

#include "glibc_facts.h"
#include "musl_facts.h"

#define DLFRZ_MAGIC    "DLFREEZ"   /* 7 chars + NUL = 8 bytes */
#define DLFRZ_VERSION  7

/* The direct loader uses fixed-capacity startup object state.  The packer
 * must never emit direct metadata whose ELF closure exceeds this contract. */
#define DLFRZ_DIRECT_MAX_OBJECTS 512

#define DLFRZ_FLAG_MAIN_EXE    0x01
#define DLFRZ_FLAG_INTERP      0x02
#define DLFRZ_FLAG_SHLIB       0x04
#define DLFRZ_FLAG_DLOPEN      0x08  /* object is lazy until a traced load */
#define DLFRZ_FLAG_PRELINKED   0x10  /* segments contain pre-applied relocations */
#define DLFRZ_FLAG_NEEDS_RTLD  0x20  /* imports _rtld_global/_rtld_global_ro      */
#define DLFRZ_FLAG_DATA        0x40  /* embedded data file (not ELF)              */
#define DLFRZ_FLAG_RUNTIME_SCAN 0x80 /* needs runtime special/IRELATIVE scan      */
#define DLFRZ_FLAG_DATA_VIRTUAL 0x100 /* placeholder data entry, not openable      */
#define DLFRZ_FLAG_DATA_NEGATIVE 0x200 /* path was probed at trace and did not exist */
#define DLFRZ_FLAG_DLOPEN_EARLY 0x400 /* map dormant dlopen closure before TLS setup */
#define DLFRZ_FLAG_DLOPEN_ROOT  0x800 /* object was a direct traced dlopen request     */
#define DLFRZ_FLAG_DLOPEN_PATHFUL 0x1000 /* exact traced request contains '/'           */
#define DLFRZ_FLAG_NEEDED_PATHFUL 0x2000 /* manifest name is an exact pathful DT_NEEDED */
#define DLFRZ_FLAG_DATA_DIRECTORY 0x4000 /* captured directory identity, not a file      */
#define DLFRZ_FLAG_INTERP_KERNEL_ONLY 0x8000 /* PT_INTERP has no validated launcher ABI  */
#define DLFRZ_FLAG_DATA_DIRENT_TYPE_SHIFT 16
#define DLFRZ_FLAG_DATA_DIRENT_TYPE_MASK  0x000f0000U
#define DLFRZ_FLAG_DATA_DIRENT_TYPED      0x00100000U
#define DLFRZ_FLAG_DLOPEN_MISS            0x00200000U /* negative GNU loader-root witness */
#define DLFRZ_FLAG_LOADER_PROBE           0x00400000U /* caller-scoped loader metadata, not a VFS path */

/* Linux getdents64 d_type values are part of the kernel ABI and therefore do
 * not depend on the libc which consumes the frozen manifest.  A virtual DATA
 * entry records a directory member's observed type without embedding or
 * pretending to make that member openable. */
static inline int dlfrz_dirent_type_canonical(uint32_t type)
{
    return type == 0 || type == 1 || type == 2 || type == 4 ||
           type == 6 || type == 8 || type == 10 || type == 12 ||
           type == 14;
}

/* A traced request is an alias of an ELF object, not a statement about when
 * that object enters the process.  In particular, a startup DT_NEEDED object
 * may later be opened through an exact pathful request.  DLFRZ_FLAG_DLOPEN
 * remains clear for that object so it is startup-mapped, while the request
 * offset and DLFRZ_FLAG_DLOPEN_PATHFUL retain the alias for dlopen replay.
 * Keep this flag relation shared by the producer and bootstrap admission. */
static inline int dlfrz_manifest_entry_flags_canonical(
    uint32_t flags, int has_dlopen_request,
    int dlopen_request_is_pathful)
{
    const uint32_t known_flags = DLFRZ_FLAG_MAIN_EXE |
                                 DLFRZ_FLAG_INTERP |
                                 DLFRZ_FLAG_SHLIB |
                                 DLFRZ_FLAG_DLOPEN |
                                 DLFRZ_FLAG_DATA |
                                 DLFRZ_FLAG_DATA_VIRTUAL |
                                 DLFRZ_FLAG_DATA_NEGATIVE |
                                 DLFRZ_FLAG_DLOPEN_PATHFUL |
                                 DLFRZ_FLAG_NEEDED_PATHFUL |
                                 DLFRZ_FLAG_DATA_DIRECTORY |
                                 DLFRZ_FLAG_INTERP_KERNEL_ONLY |
                                 DLFRZ_FLAG_DATA_DIRENT_TYPE_MASK |
                                 DLFRZ_FLAG_DATA_DIRENT_TYPED |
                                 DLFRZ_FLAG_DLOPEN_MISS |
                                 DLFRZ_FLAG_LOADER_PROBE;
    const uint32_t kind = flags & (DLFRZ_FLAG_MAIN_EXE |
                                   DLFRZ_FLAG_INTERP |
                                   DLFRZ_FLAG_SHLIB |
                                   DLFRZ_FLAG_DATA);
    const uint32_t data_state = flags & (DLFRZ_FLAG_DATA_VIRTUAL |
                                         DLFRZ_FLAG_DATA_NEGATIVE |
                                         DLFRZ_FLAG_DATA_DIRECTORY);
    const int request = has_dlopen_request != 0;
    const int pathful_request = dlopen_request_is_pathful != 0;
    const uint32_t dirent_type =
        (flags & DLFRZ_FLAG_DATA_DIRENT_TYPE_MASK) >>
        DLFRZ_FLAG_DATA_DIRENT_TYPE_SHIFT;

    return (flags & ~known_flags) == 0 &&
           (kind == DLFRZ_FLAG_MAIN_EXE ||
            kind == DLFRZ_FLAG_INTERP ||
            kind == DLFRZ_FLAG_SHLIB ||
            kind == DLFRZ_FLAG_DATA) &&
           (!(flags & DLFRZ_FLAG_DLOPEN) ||
            (flags & DLFRZ_FLAG_SHLIB)) &&
           (!(flags & DLFRZ_FLAG_DLOPEN_PATHFUL) ||
            (flags & DLFRZ_FLAG_SHLIB)) &&
           (!(flags & DLFRZ_FLAG_NEEDED_PATHFUL) ||
            (flags & DLFRZ_FLAG_SHLIB)) &&
           (!(flags & DLFRZ_FLAG_INTERP_KERNEL_ONLY) ||
            kind == DLFRZ_FLAG_INTERP) &&
           (!data_state || (flags & DLFRZ_FLAG_DATA)) &&
           (!data_state || !(data_state & (data_state - 1))) &&
           (!(flags & DLFRZ_FLAG_DLOPEN_MISS) ||
            (kind == DLFRZ_FLAG_DATA && data_state == DLFRZ_FLAG_DATA_NEGATIVE)) &&
           (!(flags & DLFRZ_FLAG_LOADER_PROBE) ||
            flags == (DLFRZ_FLAG_DATA | DLFRZ_FLAG_DATA_NEGATIVE |
                      DLFRZ_FLAG_LOADER_PROBE)) &&
           ((flags & DLFRZ_FLAG_DATA_DIRENT_TYPED)
                ? (flags & DLFRZ_FLAG_DATA_VIRTUAL) &&
                  dlfrz_dirent_type_canonical(dirent_type)
                : dirent_type == 0) &&
           (!request || (flags & DLFRZ_FLAG_SHLIB)) &&
           (!pathful_request || request) &&
           ((flags & DLFRZ_FLAG_DLOPEN_PATHFUL) != 0) ==
               (request && pathful_request);
}

struct dlfrz_entry {
    uint64_t data_offset;
    uint64_t data_size;
    uint32_t flags;
    uint32_t name_offset;   /* dependency/extraction identity in strtab */
    uint32_t dlopen_request_offset; /* exact traced request, or zero */
    /* Exact first loader-visible l_name.  Zero means name_offset; this keeps
     * main/data entries canonical while separating DSO lookup identity from
     * introspection and $ORIGIN ownership. */
    uint32_t logical_name_offset;
    /* A regular captured DATA entry retains the exact revision timestamps
     * which were already admitted by the trace/pack transaction.  The VFS
     * publishes these through both pathname and descriptor metadata.  Other
     * entry kinds use the canonical all-zero representation. */
    int64_t  captured_mtime_sec;
    int64_t  captured_ctime_sec;
    uint32_t captured_mtime_nsec;
    uint32_t captured_ctime_nsec;
};

#define DLFRZ_MANIFEST_ENTRY_SIZE 56U
_Static_assert(sizeof(struct dlfrz_entry) == DLFRZ_MANIFEST_ENTRY_SIZE,
               "frozen manifest entry ABI changed");

static inline int dlfrz_manifest_entry_timestamps_canonical(
    const struct dlfrz_entry *entry)
{
    uint32_t data_state;

    if (!entry)
        return 0;
    data_state = entry->flags & (DLFRZ_FLAG_DATA_VIRTUAL |
                                 DLFRZ_FLAG_DATA_NEGATIVE |
                                 DLFRZ_FLAG_DATA_DIRECTORY);
    if ((entry->flags & DLFRZ_FLAG_DATA) != 0 && data_state == 0)
        return entry->captured_mtime_nsec <= 999999999U &&
               entry->captured_ctime_nsec <= 999999999U;
    return entry->captured_mtime_sec == 0 &&
           entry->captured_ctime_sec == 0 &&
           entry->captured_mtime_nsec == 0 &&
           entry->captured_ctime_nsec == 0;
}

struct dlfrz_footer {
    char     magic[8];
    uint32_t version;
    uint32_t num_entries;
    uint64_t manifest_offset;
    uint64_t strtab_offset;
    uint64_t strtab_size;
    uint8_t  pad[24]; /* [0..7]=meta_off, [8..15]=fixup_off, [16..23]=fixup_count */
};

/*
 * Loader-info sentinel — lives in the bootstrap's .data section.
 * The packer patches payload_vaddr / payload_filesz after writing the frozen
 * binary.  At runtime the bootstrap checks these fields; when a compressor or
 * other post-link tool has changed the bytes at EOF, this structure remains
 * discoverable because it is inside a mapped PT_LOAD segment.
 */
#define DLFRZ_LOADER_MAGIC "DLFRZLDR"

struct dlfrz_loader_info {
    char     magic[8];         /* "DLFRZLDR"                          */
    uint64_t payload_vaddr;    /* VA where the payload is mapped      */
    uint64_t payload_filesz;   /* bytes from payload start to EOF     */
    uint64_t payload_foff;     /* file-offset where payload starts    */
    /* The frozen command line, argv[0] included: this many consecutive
     * strings of the string table.  Zero to start with the caller's own. */
    uint32_t invocation_offset;
    uint32_t invocation_count;
    /* Set only when the packer had to observe this artifact's libc. */
    struct dlfrz_musl_facts musl_facts;
    struct dlfrz_glibc_facts glibc_facts;
    /* Startup image, or the offset at which to write one when capturing. */
    uint64_t image_offset;
    uint32_t image_capture;
    uint32_t image_reserved;
    uint8_t  image_seed[16];
};

/*
 * Startup image: the loader's state, saved at pack time just before the
 * first step which depends on the running process.
 *
 * The packer runs the finished artifact in capture mode.  The loader prepares
 * the program as usual, then writes this block to standard output instead of
 * starting it.  The packer appends the block to the artifact, and later runs
 * map the saved state rather than compute it again.  An artifact without the
 * block, or a process which does not fit it, prepares the program in full.
 *
 * Offsets are file offsets in the artifact.
 */
#define DLFRZ_IMAGE_MAGIC   "DLFRZIMG"
#define DLFRZ_IMAGE_VERSION 1

/* Allocations which the prepared state refers to live here, between the
 * payload and the first pre-assigned library address. */
#define DLFRZ_IMAGE_ARENA_START UINT64_C(0x1e0000000)
#define DLFRZ_IMAGE_ARENA_END   UINT64_C(0x200000000)

#define DLFRZ_IMAGE_REGION_BTI  (1U << 0) /* guard branch targets if able */

#define DLFRZ_IMAGE_REGION_CPU  (1U << 1) /* only to examine another CPU  */

/* Memory to map.  A zero file_offset means anonymous. */
struct dlfrz_image_region {
    uint64_t start;
    uint64_t size;
    uint64_t file_offset;
    uint32_t protection;
    uint32_t flags;
};

/* Call FUNCTION and store its result plus ADDEND at SLOT. */
struct dlfrz_image_resolver {
    uint64_t slot;
    uint64_t function;
    uint64_t addend;
};

struct dlfrz_image_header {
    char     magic[8];
    uint32_t version;
    uint32_t object_count;
    uint64_t file_offset;      /* of this header                        */
    uint64_t file_size;        /* of the complete image                 */
    uint64_t table_size;       /* header, tables and strings            */
    uint64_t checksum;         /* of those bytes, this word being zero  */
    uint8_t  seed[16];         /* identifies the artifact               */
    uint64_t payload_vaddr;
    uint64_t payload_foff;
    uint64_t page_size;
    uint32_t required_isa;     /* x86 ISA level bits                    */
    uint32_t legacy_cet;       /* cannot start where CET is active      */
    /* Tables, in this order after the header. */
    uint32_t region_count;
    uint32_t state_count;
    uint32_t resolver_count;
    uint32_t cache_path_size;  /* C strings, terminators included       */
    uint32_t preload_path_size;
    uint32_t reserved;
};

/*
 * Per-library metadata for the in-process loader (-d mode).
 * One entry per dlfrz_entry, same index.
 * Written by the packer right before the footer.
 * The footer's pad[0..7] holds the file offset of this array (0 if absent).
 */
struct dlfrz_lib_meta {
    uint64_t base_addr;     /* pre-assigned load address              */
    uint64_t vaddr_lo;      /* lowest PT_LOAD p_vaddr                 */
    uint64_t vaddr_hi;      /* highest (p_vaddr + p_memsz)            */
    uint64_t entry;         /* e_entry (raw value from ELF header)    */
    uint64_t phdr_file_off; /* external table's exact e_phoff, or zero */
    uint32_t phdr_off;      /* table vaddr, or DLFRZ_PHDR_EXTERNAL     */
    uint16_t phdr_num;      /* e_phnum                                */
    uint16_t phdr_entsz;    /* e_phentsize                            */
    uint32_t flags;         /* DLFRZ_FLAG_*                           */
    uint32_t runtime_fixup_off;   /* index into footer fixup table      */
    uint32_t runtime_fixup_count; /* number of runtime fixups           */
    /* Exact span admitted by the pack-time dynamic parser.  Zero retains
     * the runtime-derived compatibility path.  This is an optimization hint,
     * not authority: the direct loader rechecks the mapped symbol/hash ranges
     * and every relocation index before consuming a nonzero value. */
    uint32_t dynsym_count_hint;
};

/* A valid ELF program-header table need not be covered by PT_LOAD.  Direct
 * mode retains an aligned, read-only copy for that case.  Keeping the exact
 * 64-bit file offset in phdr_file_off avoids narrowing valid large/sparse
 * ELF files while preserving the metadata structure's format and size. */
#define DLFRZ_PHDR_EXTERNAL UINT32_MAX

#define ALIGN_UP(x, align) (((x) + (align) - 1) & ~((uint64_t)(align) - 1))

#endif /* DLFREEZE_COMMON_H */
