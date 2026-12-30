/*
 * Decoder shapes from Alpine 3.16 and 3.18: a stack guard cleared after both
 * entropy paths join, a guard address kept across the entropy copy, and a
 * detach loop which leaves through a shared epilogue.
 */
#include "../src/loader.c"

#define CHECK(condition, what)                                               \
    do {                                                                     \
        if (!(condition)) {                                                  \
            fprintf(stderr, "musl startup gate: %s\n", what);                \
            return 1;                                                        \
        }                                                                    \
    } while (0)

#if defined(__x86_64__)
int main(void)
{
    static const uint8_t rbx[] = { 0xc6, 0x43, 0x01, 0x00 };
    static const uint8_t r13[] = { 0x41, 0xc6, 0x45, 0x01, 0x00 };
    static const uint8_t second[] = { 0xc6, 0x43, 0x02, 0x00 };
    static const uint8_t nonzero[] = { 0xc6, 0x43, 0x01, 0x01 };

    CHECK(x86_64_musl_guard_byte_clear(rbx, sizeof(rbx), 0, 3) == 4,
          "rejected the RBX clear");
    CHECK(x86_64_musl_guard_byte_clear(r13, sizeof(r13), 0, 13) == 5,
          "rejected the R13 clear");
    CHECK(x86_64_musl_guard_byte_clear(rbx, sizeof(rbx), 0, 5) == 0,
          "accepted another base register");
    CHECK(x86_64_musl_guard_byte_clear(second, sizeof(second), 0, 3) == 0,
          "accepted another guard byte");
    CHECK(x86_64_musl_guard_byte_clear(nonzero, sizeof(nonzero), 0, 3) == 0,
          "accepted a nonzero store");
    CHECK(x86_64_musl_guard_byte_clear(rbx, sizeof(rbx) - 1, 0, 3) == 0,
          "read past the code");
    return 0;
}
#elif defined(__aarch64__)
static _Alignas(4096) uint32_t image[1024];

int main(void)
{
    static const uint32_t copy[] = {
        0xb4000180, /* cbz x0, fallback */
        0xaa0003e1, /* mov x1,x0 */
        0xd2800102, /* mov x2,#8 */
        0xaa1303e0, /* mov x0,x19 */
        0x94000040, /* bl memcpy */
        0x3900067f, /* strb wzr,[x19,#1] */
    };
    static const uint32_t detach[] = {
        0xa9bd7bfd, /* stp x29,x30,[sp,#-48]! */
        0x9100a001, /* add x1,x0,#0x28 */
        0x910003fd, /* mov x29,sp */
        0xf9000bf3, /* str x19,[sp,#16] */
        0xaa0003f3, /* mov x19,x0 */
        0x52800060, /* mov w0,#3 */
        0x885ffc22, /* ldaxr w2,[x1] */
        0x7100085f, /* cmp w2,#2 */
        0x540000e0, /* b.eq to the store */
        0xd5033bbf, /* dmb ish */
        0xf9400bf3, /* shared epilogue: ldr x19,[sp,#16] */
        0x52800000, /* mov w0,#0 */
        0xa8c37bfd, /* ldp x29,x30,[sp],#48 */
        0xd65f03c0, /* ret */
        0xd503201f, /* replaced below */
        0x8802fc20, /* stlxr w2,w0,[x1] */
        0x35fffec2, /* cbnz w2, ldaxr */
        0x17fffff9, /* b epilogue */
    };
    uint32_t code[sizeof(detach) / sizeof(detach[0])];
    Elf64_Phdr phdr = {
        .p_type = PT_LOAD, .p_flags = PF_R | PF_X,
        .p_filesz = sizeof(image), .p_memsz = sizeof(image),
    };
    struct loaded_obj obj;
    size_t offset = 0;
    int initial = 0;

    memset(&obj, 0, sizeof(obj));
    obj.base = (uintptr_t)image;
    obj.phdr = &phdr;
    obj.phdr_num = 1;
    obj.map_start = (uintptr_t)image;
    obj.map_end = (uintptr_t)image + sizeof(image);

#define SURVIVES(reg)                                                        \
    aarch64_musl_guard_survives_copy(&obj, (const uint8_t *)image,           \
                                     160, 0, 20, (reg))
    memcpy(image, copy, sizeof(copy));
    CHECK(SURVIVES(19), "rejected the guard kept across the copy");
    CHECK(!SURVIVES(9), "trusted a caller-saved guard");
    image[2] = 0xaa0203f3; /* mov x19,x2 */
    CHECK(!SURVIVES(19), "accepted a clobbered guard");
    image[2] = 0x94000040;
    CHECK(!SURVIVES(19), "accepted two calls");
    image[2] = copy[2];
    image[0] = 0xb4000040; /* cbz x0,+8 */
    CHECK(!SURVIVES(19), "accepted a branch before the clear");

    /* B.EQ is at index 8 and lands on the store at 15; RET precedes it. */
    memcpy(code, detach, sizeof(code));
    code[14] = 0xd65f03c0;
    CHECK(decode_aarch64_musl_detach_offset(
              (const uint8_t *)code, sizeof(code), &offset, &initial) &&
              offset == 0x28 && initial == 2,
          "rejected the shared-epilogue detach loop");
    code[14] = 0xd503201f; /* a fallthrough edge into the store */
    CHECK(!decode_aarch64_musl_detach_offset(
              (const uint8_t *)code, sizeof(code), &offset, &initial),
          "accepted a store reachable without the compare");
    code[14] = 0xd65f03c0;
    code[17] = 0x17fffff5; /* back into the retry loop */
    CHECK(!decode_aarch64_musl_detach_offset(
              (const uint8_t *)code, sizeof(code), &offset, &initial),
          "accepted an exit which does not return");

    /* Alpine edge 1.2.6-r8: the address is computed for each access. */
    static const uint32_t twice[] = {
        0x52800062, /* mov w2,#3 */
        0x9100a001, /* add x1,x0,#0x28 */
        0x885ffc21, /* ldaxr w1,[x1] */
        0x7100083f, /* cmp w1,#2 */
        0x540000e1, /* b.ne joining path */
        0x9100a003, /* add x3,x0,#0x28 */
        0x8801fc62, /* stlxr w1,w2,[x3] */
        0x35ffff41, /* cbnz w1, first add */
        0x52800000, /* mov w0,#0 */
        0xd65f03c0, /* ret */
        0xd503201f, /* nop */
        0xd65f03c0, /* joining path (reduced) */
    };
    uint32_t loop[sizeof(twice) / sizeof(twice[0])];

    memcpy(loop, twice, sizeof(loop));
    CHECK(decode_aarch64_musl_detach_offset(
              (const uint8_t *)loop, sizeof(loop), &offset, &initial) &&
              offset == 0x28 && initial == 2,
          "rejected the detach loop with two address calculations");
    /* Each instruction up to RET carries part of the proof. */
    static const uint32_t broken[] = {
        0x52800082, /* another value: #4 */
        0x9100b001, /* the two addresses differ */
        0x885ffc61, /* load through another register */
        0x7100043f, /* compare with 1 */
        0x540000e0, /* b.eq */
        0x9100a023, /* address from a clobbered register */
        0x8801fc22, /* store through the loaded value */
        0x35ffff61, /* retry which skips the address */
        0x94000001, /* a call instead of the return path */
        0x17fffff8, /* back into the loop */
    };
    for (size_t i = 0; i < sizeof(broken) / sizeof(broken[0]); i++) {
        memcpy(loop, twice, sizeof(loop));
        loop[i] = broken[i];
        CHECK(!decode_aarch64_musl_detach_offset(
                  (const uint8_t *)loop, sizeof(loop), &offset, &initial),
              "accepted a mutated two-address detach loop");
    }
    for (size_t count = 0; count < 12; count++)
        CHECK(!decode_aarch64_musl_detach_offset(
                  (const uint8_t *)twice, count * sizeof(twice[0]),
                  &offset, &initial),
              "accepted a truncated two-address detach loop");
    return 0;
}
#endif
