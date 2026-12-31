/*
 * dlfreeze in-process loader — maps embedded ELF objects directly from the
 * frozen binary's memory and resolves relocations without ld.so.
 */
#ifndef DLFREEZE_LOADER_H
#define DLFREEZE_LOADER_H

#include <stdint.h>
#include <stddef.h>

/* Forward declarations — full definitions in common.h */
struct dlfrz_lib_meta;
struct dlfrz_entry;
struct dlfrz_glibc_facts;
struct dlfrz_musl_facts;

/* Use these facts about the artifact's libc instead of decoding its code.
 * Call before loader_run(); a zero version selects decoding. */
void loader_set_observed_facts(const struct dlfrz_musl_facts *musl,
                               const struct dlfrz_glibc_facts *glibc);

#define DLFRZ_HANDOFF_APPLICATION_STARTED '1'
#define DLFRZ_HANDOFF_TERMINAL_REFUSAL     'R'

/* loader_run() uses a distinct return only when it also requested a terminal
 * handoff refusal.  The supervised bootstrap child converts that internal
 * result to a reserved process status, providing a fail-closed backup when a
 * sandbox denies the primary marker write. */
#define DLFRZ_LOADER_RUN_TERMINAL_REFUSAL   (-2)
#define DLFRZ_LOADER_CHILD_TERMINAL_REFUSAL 126

/* The bootstrap sets this only when the retained read-only memory authority
 * and srcfd are exact, clean MAP_PRIVATE views of the same regular file.
 * It does not claim that the backing file is globally immutable.  This is a
 * proof token, not a request: without it the loader must continue treating
 * mem as the sole byte authority. */
#define DLFRZ_SOURCE_EXACT_CLEAN_FILE (1U << 0)

/* The bootstrap sets this only after a disposable, signal-zero clone has
 * successfully exercised the complete eligible startup PT_LOAD transfer
 * batch with MREMAP_DONTUNMAP, then positively authenticated exactly the
 * resulting target VMAs as clean mappings of the expected file ranges.  The
 * loader may consume this token only before application handoff; it is
 * cleared before target code can replace the inherited seccomp policy.
 * Unlike DLFRZ_SOURCE_EXACT_CLEAN_FILE, this proof intentionally requires no
 * retained source descriptor and makes no claim about unselected payload
 * pages. */
#define DLFRZ_SOURCE_MREMAP_DONTUNMAP (1U << 1)

/* A bootstrap-owned anonymous page whose MADV_WIPEONFORK state was positively
 * verified before any target callback.  The loader consumes the armed word;
 * a zero inherited word then proves a later fork without a getpid syscall. */
#define DLFRZ_RUNTIME_FORK_COOKIE UINT32_C(0x444c4652)

/*
 * Load all libraries from the frozen binary's in-memory payload,
 * resolve relocations, set up TLS, and jump to the executable's _start.
 *
 *   mem:          pointer to start of frozen file / payload in memory
 *   mem_foff:     file offset corresponding to mem[0]
 *                 (mapped canonical payload: payload file offset;
 *                  compatibility whole-file mapping: 0)
 *   source_flags: bootstrap-proven properties of mem/srcfd
 *   runtime_fork_cookie: optional verified, armed WIPEONFORK page; ownership
 *                       transfers to the loader, NULL keeps syscall identity
 *   metas:        per-library metadata array (num_entries elements)
 *   entries:      manifest entry array (num_entries elements)
 *   strtab:       string table
 *   num_entries:  number of entries
 *   handoff_fd:    optional pipe written immediately before target code, or
 *                  with a terminal-refusal marker for an incompatible direct
 *                  artifact; -1 disables the parent notification
 *   argc, argv, envp: passed to the loaded program's entry point
 *
 * On success this function does NOT return — it transfers control to the
 * loaded executable.  On failure it returns -1.
 */
int loader_run(const uint8_t *mem, uint64_t mem_foff, int srcfd,
               uint32_t source_flags,
               volatile uint32_t *runtime_fork_cookie,
               const struct dlfrz_lib_meta *metas,
               const struct dlfrz_entry *entries,
               const char *strtab,
               uint32_t num_entries,
               const uint32_t *runtime_fixups,
               uint32_t runtime_fixup_count,
               int handoff_fd,
               int argc, char **argv, char **envp);

struct dlfrz_image_header;

/* Make the next loader_run() write a startup image to FD instead of starting
 * the program.  The image will be stored at FILE_OFFSET of the artifact. */
void loader_capture_image(int fd, uint64_t file_offset,
                          const uint8_t seed[16], size_t strtab_size);

/* Start the program from the image which the packer saved.  FD is the
 * artifact, open for reading; it is closed on success.  AVAILABLE bounds the
 * mapped bytes at HEADER.  Returns -1, having changed nothing, if this
 * process needs loader_run(). */
int loader_start_image(const struct dlfrz_image_header *header,
                       uint64_t available, const uint8_t seed[16],
                       const uint8_t *mem, uint64_t mem_foff, int fd,
                       int argc, char **argv, char **envp);

#endif /* DLFREEZE_LOADER_H */
