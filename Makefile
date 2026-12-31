CC       ?= gcc
# GNU and LLVM readers both expose the final ELF property note syntax used by
# the bootstrap hardening gate.  Prefer the conventional name, but keep a
# Clang/LLD-only toolchain usable without a manual override.
READELF  ?= $(shell command -v readelf 2>/dev/null || command -v llvm-readelf 2>/dev/null || true)
CFLAGS   = -Wall -Wextra -O2 -g -D_GNU_SOURCE -Iinclude
LDFLAGS  =
WERROR   ?= 0
ERROR_CFLAGS := $(if $(filter 1,$(WERROR)),-Werror,)
BOOTSTRAP_CPPFLAGS ?=

BUILD    = build
SRC      = src
PREFIX   ?= /usr
DESTDIR  ?=
DIST     ?= dist
# Optional notice for the musl runtime linked into release executables.
MUSL_LICENSE ?=
STRIP    ?= strip
BUILD_TRIPLE := $(shell LC_ALL=C $(CC) -dumpmachine 2>/dev/null || uname -m)
# Compare compiler targets by admitted ELF architecture, not by vendor/libc
# components of the triple (x86_64-linux-musl and x86_64-linux-gnu are
# intentionally compatible here).
# Multilib compilers report their default triple even with -m32, so ask the
# preprocessor about 32-bit x86 first.
cc_is_i386 = $(shell printf '\043ifdef __i386__\nyes\n\043endif\n' | $(1) -E -P -x c - 2>/dev/null | grep -x yes)
cc_arch = $(if $(call cc_is_i386,$(1)),i386,$(call triple_arch,$(2)))
triple_arch = $(strip $(if $(filter x86_64 amd64,$(firstword $(subst -, ,$(1)))),x86_64,$(if $(filter aarch64 arm64,$(firstword $(subst -, ,$(1)))),aarch64,$(firstword $(subst -, ,$(1))))))
supported_cc_option = $(shell printf '' | $(1) -Werror $(2) -x c -c -o /dev/null - >/dev/null 2>&1 && printf '%s' '$(2)')
# Commas delimit make function arguments, including text inside a compiler
# option.  Spell them through one literal variable for link-option probes.
comma := ,
# Reset the driver language after the stdin translation unit.  Compiler
# wrappers may append startup/property objects to every link; leaving `-x c`
# active would make the driver parse those ELF objects as C source and turn a
# supported-linker probe into a false negative.
supported_static_link_option = $(shell printf 'int main(void){return 0;}' | $(1) -static $(LDFLAGS) $(2) -x c - -x none -o /dev/null >/dev/null 2>&1 && printf '%s' '$(2)')
BUILD_ARCH := $(call cc_arch,$(CC),$(BUILD_TRIPLE))
BUILD_OS := $(shell if [ -r /etc/os-release ]; then . /etc/os-release; fi; printf '%s:%s' "$${ID:-unknown}" "$${VERSION_ID:-unknown}")
BUILD_LIBC := $(shell LC_ALL=C ldd --version 2>&1 | head -n 1 || true)
BUILD_CC_VERSION := $(shell LC_ALL=C $(CC) --version 2>/dev/null | head -n 1 || true)
# A fingerprint describes bytes, not the invoking shell's collation policy.
# Keep the ordering locale-independent and filenames intact through xargs.
BUILD_SOURCE_HASH := $(shell LC_ALL=C; export LC_ALL; find src include -type f \( -name '*.c' -o -name '*.h' -o -name '*.S' -o -name '*.ld' \) -print0 2>/dev/null | sort -z | xargs -0 sha256sum 2>/dev/null | sha256sum 2>/dev/null | awk '{print $$1}')
BUILD_RECIPE_HASH := $(shell sha256sum Makefile 2>/dev/null | awk '{print $$1}')
MUSL_CC := $(shell command -v musl-gcc 2>/dev/null || true)
MUSL_CC_TRIPLE := $(shell if [ -n '$(MUSL_CC)' ]; then LC_ALL=C '$(MUSL_CC)' -dumpmachine 2>/dev/null; fi)
MUSL_CC_ARCH := $(if $(MUSL_CC),$(call cc_arch,$(MUSL_CC),$(MUSL_CC_TRIPLE)))
can_link_static = $(shell printf 'int main(void){return 0;}' | $(1) -static $(LDFLAGS) -x c - -x none -o /dev/null >/dev/null 2>&1 && printf yes)
AUTO_STATIC_CC := $(if $(and $(MUSL_CC),$(filter $(BUILD_ARCH),$(MUSL_CC_ARCH)),$(call can_link_static,$(MUSL_CC))),$(MUSL_CC),$(CC))
# An explicit STATIC_CC always wins.  Automatic musl selection is permitted
# only when it targets the same ELF architecture as CC; silently mixing a host
# musl-gcc into a cross build would produce an unusable tool/bootstrap pair.
STATIC_CC ?= $(AUTO_STATIC_CC)
STATIC_CC_TRIPLE := $(shell LC_ALL=C $(STATIC_CC) -dumpmachine 2>/dev/null || true)
STATIC_CC_ARCH := $(call cc_arch,$(STATIC_CC),$(STATIC_CC_TRIPLE))
STATIC_CC_STAMP := $(shell printf '%s:%s:%s' '$(STATIC_CC)' "$$(LC_ALL=C $(STATIC_CC) -dumpmachine 2>/dev/null || true)" "$$(LC_ALL=C $(STATIC_CC) --version 2>/dev/null | head -n 1 || true)")
# GNU BFD, LLD, and mold accept --image-base; GNU gold instead accepts
# -Ttext-segment for the same fixed ET_EXEC placement required by prelinking.
STATIC_IMAGE_BASE_PRIMARY := $(call supported_static_link_option,$(STATIC_CC),-Wl$(comma)--image-base=0x40000000)
STATIC_IMAGE_BASE_LDFLAG := $(if $(STATIC_IMAGE_BASE_PRIMARY),$(STATIC_IMAGE_BASE_PRIMARY),$(call supported_static_link_option,$(STATIC_CC),-Wl$(comma)-Ttext-segment=0x40000000))
BUILD_STAMP := $(BUILD_ARCH)|$(BUILD_TRIPLE)|$(BUILD_OS)|$(BUILD_LIBC)|cc:$(CC):$(BUILD_CC_VERSION)|static-cc:$(STATIC_CC_STAMP)|cflags:$(CFLAGS)|bootstrap-cppflags:$(BOOTSTRAP_CPPFLAGS)|werror:$(WERROR)|ldflags:$(LDFLAGS)|recipe:$(BUILD_RECIPE_HASH)|src:$(BUILD_SOURCE_HASH)
# Quote arbitrary flag text as one shell word.  In particular, CFLAGS may
# legitimately contain quotes, dollar signs, or command-looking text; none of
# it should be reinterpreted while deriving or recording the build identity.
sh_quote = '$(subst ','"'"',$(1))'
BUILD_STAMP_KEY := $(shell printf '%s' $(call sh_quote,$(BUILD_STAMP)) | sha256sum | awk '{print $$1}')
BUILD_STAMP_FILE := $(BUILD)/.build-stamp-$(BUILD_STAMP_KEY)

# ── sources for the main dlfreeze tool ──────────────────────────────
# The in-process loader supports x86-64 and AArch64.  Elsewhere a stand-in
# declines every runtime and artifacts use extraction.
HAVE_LOADER := $(filter x86_64 aarch64,$(STATIC_CC_ARCH))
LOADER_SRCS := $(if $(HAVE_LOADER),$(SRC)/loader.c $(SRC)/lazy_trampoline.S,$(SRC)/loader_unsupported.c)
TOOL_SRCS = $(SRC)/main.c $(SRC)/elf_parser.c $(SRC)/dep_resolver.c $(SRC)/packer.c $(if $(HAVE_LOADER),$(SRC)/runtime_probe.c,$(SRC)/loader_unsupported.c)
TOOL_OBJS = $(patsubst $(SRC)/%.c,$(BUILD)/%.o,$(TOOL_SRCS)) $(if $(HAVE_LOADER),$(BUILD)/lazy_trampoline.o $(BUILD)/observer_blobs.o)
# Files and archives exceed 2 GiB; 32-bit C libraries need to be told.
LARGEFILE_CPPFLAGS := $(if $(filter i386,$(STATIC_CC_ARCH)),-D_FILE_OFFSET_BITS=64)

# ── final artefacts ─────────────────────────────────────────────────
DLFREEZE  = $(BUILD)/dlfreeze
BOOTSTRAP = $(BUILD)/dlfreeze-bootstrap
PRELOAD   = $(BUILD)/dlfreeze-preload.so
PRELOAD_STATIC = $(BUILD)/dlfreeze-preload-static.so
PRELOAD_VARIANTS := $(PRELOAD) $(PRELOAD_STATIC)

# Prefer musl-gcc for the small static tool and bootstrap when available.
# Direct handoff is bootstrap-libc-neutral; a static system compiler is also
# supported and covered by the bootstrap-independence regression. Automatic
# musl selection also requires a working static runtime: matching triples do
# not guarantee that the compiler's implicit libraries are installed.
TOOL_CC := $(STATIC_CC)

.DEFAULT_GOAL := all

.PHONY: all clean test bench local-verify local-cross prepare-build install package

prepare-build: $(BUILD_STAMP_FILE)

$(BUILD_STAMP_FILE):
	@if [ -d "$(BUILD)" ]; then \
		new_stamp=$(call sh_quote,$(BUILD_STAMP)); \
		old_stamp=; \
		if [ -f "$(BUILD)/.build-stamp" ]; then old_stamp=`cat "$(BUILD)/.build-stamp"`; \
		elif [ -f "$(BUILD)/.arch" ]; then old_stamp=`cat "$(BUILD)/.arch"`; fi; \
		if [ -n "$$old_stamp" ] && [ "$$old_stamp" != "$$new_stamp" ]; then \
			echo "build environment changed ($$old_stamp -> $$new_stamp); cleaning $(BUILD)"; \
			rm -rf "$(BUILD)"; \
		fi; \
	fi
	@mkdir -p "$(BUILD)"
	@printf '%s\n' $(call sh_quote,$(BUILD_STAMP)) > "$(BUILD)/.build-stamp"
	@rm -f "$(BUILD)/.arch"
	@touch "$@"

all: $(DLFREEZE) $(BOOTSTRAP) $(PRELOAD_VARIANTS)

$(BUILD):
	mkdir -p $(BUILD)

# ── main tool ───────────────────────────────────────────────────────
$(BUILD)/%.o: $(SRC)/%.c $(BUILD_STAMP_FILE)
	$(TOOL_CC) $(CFLAGS) $(LARGEFILE_CPPFLAGS) $(ERROR_CFLAGS) -c -o $@ $<

# Link at 0x40000000 so the default 0x400000 range is free for non-PIE
# executables in the prelinker child process.
$(DLFREEZE): $(TOOL_OBJS)
	@if [ -z "$(STATIC_IMAGE_BASE_LDFLAG)" ]; then \
		echo "dlfreeze: static linker cannot place the ET_EXEC image at 0x40000000" >&2; \
		exit 1; \
	fi
	$(TOOL_CC) $(CFLAGS) $(ERROR_CFLAGS) -static -Wl,--gc-sections $(STATIC_IMAGE_BASE_LDFLAG) -o $@ $(TOOL_OBJS) $(LDFLAGS)

# ── bootstrap (statically linked, includes in-process loader) ──────
# After replacing the thread pointer the loader calls only its raw syscall
# layer, target-libc entry points, and loader-owned memory/string helpers.
# -fno-stack-protector keeps loader frames independent of either libc's TCB
# while the handoff changes the thread pointer.  Target callbacks can unwind,
# longjmp, or cancel through loader frames, so retain CFI for every such frame
# and publish the corresponding ELF search header.
BOOTSTRAP_CC := $(STATIC_CC)
# A static startup observes executable GNU properties before bootstrap main.
# Keep x86 code at the architectural baseline, and do not let compiler
# defaults (or prefixing hardening wrappers) impose a control-flow state on
# this temporary runtime before the target takes over.  Guarded XSAVE code
# truthfully contributes a v3 USED note; the post-link gate rejects only an
# ISA level which the ELF declares NEEDED.  Some distributions build their C
# library above the baseline and say so in its startup file; a static link
# there cannot do better, so that level is their baseline.
BOOTSTRAP_X86_CFLAGS := $(if $(filter x86_64,$(STATIC_CC_ARCH)),$(strip \
	-march=x86-64 \
	$(call supported_cc_option,$(BOOTSTRAP_CC),-mtune=generic) \
	$(call supported_cc_option,$(BOOTSTRAP_CC),-fcf-protection=none)),)
BOOTSTRAP_AARCH64_CFLAGS := $(if $(filter aarch64,$(STATIC_CC_ARCH)),$(call supported_cc_option,$(BOOTSTRAP_CC),-mbranch-protection=none),)
BOOTSTRAP_ARCH_CFLAGS := $(strip $(BOOTSTRAP_X86_CFLAGS) $(BOOTSTRAP_AARCH64_CFLAGS))
INC      = include

# The packer admits a C runtime with the loader's own validators.  Compile
# that copy with the loader's code-generation rules; the link discards every
# section the probe does not reach.
$(BUILD)/runtime_probe.o: $(SRC)/runtime_probe.c $(BUILD_STAMP_FILE)
	$(TOOL_CC) $(CFLAGS) $(ERROR_CFLAGS) $(BOOTSTRAP_ARCH_CFLAGS) \
	    -fno-stack-protector -ffunction-sections -fdata-sections -c -o $@ $<

$(BUILD)/lazy_trampoline.o: $(SRC)/lazy_trampoline.S $(BUILD_STAMP_FILE)
	$(TOOL_CC) -c -o $@ $<

BOOTSTRAP_COMPILE = $(BOOTSTRAP_CC) -Wall -Wextra $(ERROR_CFLAGS) $(BOOTSTRAP_ARCH_CFLAGS) $(LARGEFILE_CPPFLAGS) $(BOOTSTRAP_CPPFLAGS) -O3 -D_GNU_SOURCE -Iinclude -fno-stack-protector -fasynchronous-unwind-tables \
	    -ffunction-sections -fdata-sections
# The linker script names the loader's variables by this object file's name.
BOOTSTRAP_LOADER_OBJS := $(patsubst $(SRC)/%.c,$(BUILD)/bootstrap-%.o,$(filter %.c,$(LOADER_SRCS)))
LOADER_STATE_LDFLAGS := $(if $(HAVE_LOADER),-Wl$(comma)-T$(comma)$(SRC)/loader_state.ld)

$(BUILD)/bootstrap-%.o: $(SRC)/%.c $(INC)/common.h $(INC)/musl_facts.h $(INC)/glibc_facts.h $(INC)/dynamic_semantics.h $(INC)/elf_arch.h $(INC)/elf_class.h $(INC)/gnu_properties.h $(INC)/glibc_layout.h $(INC)/libc_semantics.h $(INC)/load_segments.h $(INC)/musl_layout.h $(INC)/loader.h $(BUILD_STAMP_FILE)
	$(BOOTSTRAP_COMPILE) -c -o $@ $<

$(BOOTSTRAP): $(SRC)/bootstrap.c $(BOOTSTRAP_LOADER_OBJS) $(filter %.S,$(LOADER_SRCS)) $(if $(HAVE_LOADER),$(SRC)/loader_state.ld) $(INC)/common.h $(INC)/musl_facts.h $(INC)/glibc_facts.h $(INC)/dynamic_semantics.h $(INC)/elf_arch.h $(INC)/elf_class.h $(INC)/gnu_properties.h $(INC)/glibc_layout.h $(INC)/libc_semantics.h $(INC)/load_segments.h $(INC)/musl_layout.h $(INC)/loader.h $(BUILD_STAMP_FILE)
	@if [ -z "$(STATIC_IMAGE_BASE_LDFLAG)" ]; then \
		echo "dlfreeze-bootstrap: static linker cannot place the ET_EXEC image at 0x40000000" >&2; \
		exit 1; \
	fi
	$(BOOTSTRAP_COMPILE) \
	    -static -Wl,--gc-sections $(STATIC_IMAGE_BASE_LDFLAG) $(LOADER_STATE_LDFLAGS) \
	    -o $@ $(SRC)/bootstrap.c $(BOOTSTRAP_LOADER_OBJS) $(filter %.S,$(LOADER_SRCS)) $(LDFLAGS) -Wl,--eh-frame-hdr
	@if [ "$(STATIC_CC_ARCH)" = x86_64 ] || \
	   [ "$(STATIC_CC_ARCH)" = aarch64 ]; then \
		if [ -z "$(READELF)" ]; then \
			echo "dlfreeze-bootstrap: readelf or llvm-readelf is required to inspect final GNU properties" >&2; \
			$(RM) "$@"; \
			exit 1; \
		fi; \
		notes=$$(LC_ALL=C $(READELF) -nW "$@" 2>&1) || { \
			echo "dlfreeze-bootstrap: cannot inspect final GNU properties with $(READELF)" >&2; \
			printf '%s\n' "$$notes" >&2; \
			$(RM) "$@"; \
			exit 1; \
		}; \
		segments=$$(LC_ALL=C $(READELF) -lW "$@" 2>&1) || { \
			echo "dlfreeze-bootstrap: cannot inspect final program headers with $(READELF)" >&2; \
			printf '%s\n' "$$segments" >&2; \
			$(RM) "$@"; \
			exit 1; \
		}; \
		if [ "$$(printf '%s\n' "$$segments" | grep -Ec '(^|[[:space:]])GNU_EH_FRAME([[:space:]]|$$)')" -ne 1 ]; then \
			echo "dlfreeze-bootstrap: final ELF must contain exactly one PT_GNU_EH_FRAME" >&2; \
			$(RM) "$@"; \
			exit 1; \
		fi; \
		if [ "$(STATIC_CC_ARCH)" = x86_64 ] && \
		   printf '%s\n' "$$notes" | grep -Eq 'x86 feature:.*SHSTK'; then \
			echo "dlfreeze-bootstrap: final ELF must not advertise GNU_PROPERTY_X86_FEATURE_1_SHSTK" >&2; \
			$(RM) "$@"; \
			exit 1; \
		fi; \
		startup=$$($(BOOTSTRAP_CC) -print-file-name=crt1.o); \
		libc_notes=$$(LC_ALL=C $(READELF) -nW "$$startup" 2>/dev/null || :); \
		isa_excess=; \
		for level in x86-64-v2 x86-64-v3 x86-64-v4; do \
			needed="x86 ISA needed:([[:space:]]*x86-64-[a-z0-9]+,)*[[:space:]]*$$level"; \
			if printf '%s\n' "$$notes" | grep -Eqi "$$needed" && \
			   ! printf '%s\n' "$$libc_notes" | grep -Eqi "$$needed"; then \
				isa_excess=$$level; \
			fi; \
		done; \
		if [ "$(STATIC_CC_ARCH)" = x86_64 ] && [ -n "$$isa_excess" ]; then \
			echo "dlfreeze-bootstrap: final ELF must not require an x86-64 ISA level above baseline" >&2; \
			$(RM) "$@"; \
			exit 1; \
		fi; \
		if [ "$(STATIC_CC_ARCH)" = aarch64 ] && \
		   printf '%s\n' "$$notes" | grep -Eqi 'aarch64 feature:.*(BTI|GCS)'; then \
			echo "dlfreeze-bootstrap: final ELF must not advertise GNU_PROPERTY_AARCH64_FEATURE_1_BTI or GNU_PROPERTY_AARCH64_FEATURE_1_GCS" >&2; \
			$(RM) "$@"; \
			exit 1; \
		fi; \
	fi

# ── LD_PRELOAD library for tracing dlopen ──────────────────────────
# -U_FORTIFY_SOURCE: glibc fortification (__fprintf_chk etc.) is not
# available on musl, so disable it for cross-platform portability.
# AArch64 GCC otherwise lowers compare-exchange through an outlined libgcc
# helper.  Some musl-gcc installations reuse a glibc-target libgcc whose LSE
# initializer imports glibc-private __getauxval, making the resulting helper
# unloadable by musl.  Inline LL/SC atomics have no runtime-libc dependency;
# -z defs also keeps the helper free of libdl, which before glibc 2.34 the
# traced program need not load, and makes any future required runtime import fail at build time.
PRELOAD_ARCH_CFLAGS := $(if $(filter aarch64,$(BUILD_ARCH)),$(call supported_cc_option,$(CC),-mno-outline-atomics),)
PRELOAD_STATIC_ARCH_CFLAGS := $(if $(filter aarch64,$(STATIC_CC_ARCH)),$(call supported_cc_option,$(STATIC_CC),-mno-outline-atomics),)

$(PRELOAD): $(SRC)/dlopen_preload.c $(INC)/dynamic_semantics.h $(INC)/elf_arch.h $(INC)/elf_class.h $(INC)/linux_syscalls.h $(BUILD_STAMP_FILE)
	$(CC) $(CFLAGS) $(ERROR_CFLAGS) $(PRELOAD_ARCH_CFLAGS) -U_FORTIFY_SOURCE -shared -fPIC -Wl,-z,defs -o $@ $< $(LDFLAGS)

$(PRELOAD_STATIC): $(SRC)/dlopen_preload.c $(INC)/dynamic_semantics.h $(INC)/elf_arch.h $(INC)/elf_class.h $(INC)/linux_syscalls.h $(BUILD_STAMP_FILE)
	$(STATIC_CC) $(CFLAGS) $(ERROR_CFLAGS) $(PRELOAD_STATIC_ARCH_CFLAGS) -U_FORTIFY_SOURCE -shared -fPIC -Wl,-z,defs -o $@ $< $(LDFLAGS)

# ── observers ──────────────────────────────────────────────────────
# Programs without startup files, for whichever libc is being packed.  Each
# stub only records the dependency: "libc.so" is musl's name for itself, and
# the packer passes glibc's libc.so.6 as an open file.
MUSL_OBSERVER = $(BUILD)/musl_observer.so
GLIBC_OBSERVER = $(BUILD)/glibc_observer.so
$(MUSL_OBSERVER): OBSERVED_LIBC = libc.so
$(MUSL_OBSERVER): $(SRC)/musl_observer.c $(INC)/musl_facts.h $(BUILD_STAMP_FILE)
$(GLIBC_OBSERVER): OBSERVED_LIBC = /proc/self/fd/5
$(GLIBC_OBSERVER): $(SRC)/glibc_observer.c $(INC)/glibc_facts.h $(BUILD_STAMP_FILE)
$(MUSL_OBSERVER) $(GLIBC_OBSERVER):
	$(OBSERVER_CC) -shared -nostdlib -Wl,-soname,$(OBSERVED_LIBC) -o $@.stub -x c /dev/null
	$(OBSERVER_CC) -Wall -Wextra $(ERROR_CFLAGS) $(OBSERVER_ARCH_CFLAGS) -O2 -D_GNU_SOURCE -Iinclude \
	    -U_FORTIFY_SOURCE -fPIC -fno-stack-protector -shared -nostdlib \
	    -Wl,-e,_start -Wl,-z,noexecstack -Wl,--no-as-needed -o $@ $< $@.stub
$(MUSL_OBSERVER): OBSERVER_CC = $(STATIC_CC)
$(MUSL_OBSERVER): OBSERVER_ARCH_CFLAGS = $(PRELOAD_STATIC_ARCH_CFLAGS)
$(GLIBC_OBSERVER): OBSERVER_CC = $(CC)
$(GLIBC_OBSERVER): OBSERVER_ARCH_CFLAGS = $(PRELOAD_ARCH_CFLAGS)

$(BUILD)/observer_blobs.o: $(SRC)/observer_blobs.S $(MUSL_OBSERVER) $(GLIBC_OBSERVER)
	$(TOOL_CC) '-DDLFRZ_MUSL_OBSERVER_PATH=$(MUSL_OBSERVER)' '-DDLFRZ_GLIBC_OBSERVER_PATH=$(GLIBC_OBSERVER)' -c -o $@ $<

# Keep the private helpers relative to the installed executable (see
# find_sibling in main.c), so the same tree also works under DESTDIR.
install: all
	install -d -m 755 "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/lib/dlfreeze" "$(DESTDIR)$(PREFIX)/share/doc/dlfreeze"
	install -m 755 "$(DLFREEZE)" "$(DESTDIR)$(PREFIX)/bin/dlfreeze"
	install -m 755 "$(BOOTSTRAP)" "$(DESTDIR)$(PREFIX)/lib/dlfreeze/dlfreeze-bootstrap"
	install -m 644 $(foreach helper,$(PRELOAD_VARIANTS),$(call sh_quote,$(helper))) "$(DESTDIR)$(PREFIX)/lib/dlfreeze/"
	install -m 644 README.md LICENSE "$(DESTDIR)$(PREFIX)/share/doc/dlfreeze/"
	@if [ -n "$(MUSL_LICENSE)" ]; then \
		install -m 644 "$(MUSL_LICENSE)" "$(DESTDIR)$(PREFIX)/share/doc/dlfreeze/LICENSE.musl"; \
	fi

# GNU tar and gzip are used to normalize archive metadata. Strip only
# debug info, keeping the bootstrap's loader metadata and unwind sections.
package: all
	@case "$(BUILD_ARCH)" in x86_64|aarch64) ;; *) \
		echo "dlfreeze: unsupported package architecture: $(BUILD_ARCH)" >&2; exit 1;; esac
	@set -eu; umask 022; \
	mkdir -p "$(DIST)"; \
	tmp=$$(mktemp -d "$(DIST)/.dlfreeze-package.XXXXXX"); \
	trap 'rm -rf "$$tmp"' EXIT; trap 'exit 1' HUP INT TERM; \
	name="dlfreeze-linux-$(BUILD_ARCH).tar.gz"; \
	$(MAKE) --no-print-directory install DESTDIR="$$tmp/root" PREFIX=/usr; \
	$(STRIP) --strip-debug "$$tmp/root/usr/bin/dlfreeze" \
		"$$tmp/root/usr/lib/dlfreeze/"*; \
	LC_ALL=C tar --sort=name --format=ustar --mtime="@$${SOURCE_DATE_EPOCH:-0}" \
		--owner=0 --group=0 --numeric-owner -cf "$$tmp/package.tar" -C "$$tmp/root" usr; \
	gzip -n -c "$$tmp/package.tar" > "$$tmp/$$name"; \
	(cd "$$tmp" && sha256sum "$$name" > "$$name.sha256"); \
	mv "$$tmp/$$name" "$$tmp/$$name.sha256" "$(DIST)/"

# ── test suite ─────────────────────────────────────────────────────
test: all
	@bash tests/run_tests.sh "$(BUILD)"

bench: all
	@bash tests/run_benchmarks.sh "$(BUILD)"

local-verify: all
	@bash tests/local-verify.sh --build-dir "$(BUILD)"

local-cross:
	@bash tests/local-cross-matrix.sh

clean:
	rm -rf $(BUILD)

# ── header deps (manual, good enough) ─────────────────────────────
$(BUILD)/main.o:         $(SRC)/main.c $(INC)/elf_parser.h $(INC)/dep_resolver.h $(INC)/packer.h
$(BUILD)/elf_parser.o:   $(SRC)/elf_parser.c $(INC)/elf_arch.h $(INC)/elf_class.h $(INC)/elf_parser.h $(INC)/load_segments.h
$(BUILD)/dep_resolver.o: $(SRC)/dep_resolver.c $(INC)/dep_resolver.h $(INC)/elf_arch.h $(INC)/elf_class.h $(INC)/elf_parser.h $(INC)/glibc_layout.h $(INC)/libc_semantics.h
$(BUILD)/packer.o:       $(SRC)/packer.c $(INC)/packer.h $(INC)/common.h $(INC)/musl_facts.h $(INC)/glibc_facts.h $(INC)/dynamic_semantics.h $(INC)/elf_sections.h $(INC)/elf_arch.h $(INC)/elf_class.h $(INC)/gnu_properties.h $(INC)/glibc_layout.h $(INC)/load_segments.h $(INC)/musl_layout.h $(INC)/dep_resolver.h $(INC)/runtime_probe.h
$(BUILD)/runtime_probe.o: $(SRC)/loader.c $(INC)/runtime_probe.h $(INC)/common.h $(INC)/musl_facts.h $(INC)/glibc_facts.h $(INC)/dynamic_semantics.h $(INC)/elf_arch.h $(INC)/elf_class.h $(INC)/gnu_properties.h $(INC)/glibc_layout.h $(INC)/libc_semantics.h $(INC)/load_segments.h $(INC)/musl_layout.h $(INC)/loader.h
