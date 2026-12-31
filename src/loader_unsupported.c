/*
 * Stand-in for the in-process loader on architectures it does not support.
 * The packer never admits a runtime there, so artifacts use extraction and
 * nothing reaches loader_run.
 */
#include "loader.h"
#include "runtime_probe.h"

void loader_set_observed_facts(const struct dlfrz_musl_facts *musl,
                               const struct dlfrz_glibc_facts *glibc)
{
    (void)musl;
    (void)glibc;
}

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
               int argc, char **argv, char **envp)
{
    (void)mem; (void)mem_foff; (void)srcfd; (void)source_flags;
    (void)runtime_fork_cookie; (void)metas; (void)entries; (void)strtab;
    (void)num_entries; (void)runtime_fixups; (void)runtime_fixup_count;
    (void)handoff_fd; (void)argc; (void)argv; (void)envp;
    return -1;
}

int dlfrz_runtime_probe(const struct dlfrz_runtime_image *images,
                        size_t count, struct dlfrz_observed_facts *facts)
{
    (void)images; (void)count; (void)facts;
    return 0;
}
