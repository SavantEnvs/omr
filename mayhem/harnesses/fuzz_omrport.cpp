/*
 * libFuzzer harness for the OMR port library's memory and string APIs:
 *  - omrmem_allocate_memory / omrmem_reallocate_memory / omrmem_free_memory (port/common/omrmemtag.c
 *    header/padding arithmetic and tag checks) and the omrheap sub-allocator (port/common/omrheap.c),
 *    driven by an op stream decoded from the input;
 *  - omrstr_subst_tokens and omrstr_ftime_ex (template expansion into a bounded buffer) and
 *    omrstr_convert (MUTF8 / UTF8 / wide / Latin-1 / platform conversions).
 *
 * Sizes are either small (< 64 KiB) or within 32 bytes of UINTPTR_MAX: the latter always wraps the
 * port library's header/footer arithmetic (ROUNDED_BYTE_AMOUNT adds 71 bytes, omrmemtag_checks.h), so
 * the library must refuse it (upstream fix 302b3e2c4e); sizes in between only make the host allocator
 * refuse, which ASan reports as allocation-size-too-big rather than a memory error. Every allocation the library returns is written end to end, so a short block
 * shows up under ASan. All state (blocks, heap region, token table) is created and freed per input;
 * the port library is initialised once and never reconfigured by the input. Times are fixed and UTC,
 * so the result depends only on the input.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "omrport.h"
#include "omrthread.h"

static OMRPortLibrary portLibrary;
#define PORT (&portLibrary)

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	omrthread_t self = NULL;
	if (0 != omrthread_init_library()) abort();
	if (0 != omrthread_attach_ex(&self, J9THREAD_ATTR_DEFAULT)) abort();
	if (0 != omrport_init_library(&portLibrary, sizeof(OMRPortLibrary))) abort();
	return 0;
}

struct Reader {
	const uint8_t *p; size_t n;
	uint8_t u8() { if (!n) return 0; n--; return *p++; }
	uint16_t u16() { return (uint16_t)(u8() | (u8() << 8)); }
	uintptr_t size() {
		uint8_t kind = u8();
		uint16_t v = u16();
		if (kind & 0x80) return UINTPTR_MAX - (v & 0x1f);
		return v;
	}
	/* a NUL-terminated string of up to len bytes, in a fresh malloc'd buffer */
	char *str(size_t len) {
		if (len > n) len = n;
		char *s = (char *)malloc(len + 1);
		memcpy(s, p, len); s[len] = '\0';
		p += len; n -= len;
		return s;
	}
};

#define NBLOCKS 16
#define HEAP_REGION (64 * 1024)

static void memOps(Reader &r)
{
	void *blocks[NBLOCKS] = {0};
	uintptr_t sizes[NBLOCKS] = {0};
	void *region = malloc(HEAP_REGION);
	J9Heap *heap = PORT->heap_create(PORT, region, HEAP_REGION - (r.u8() & 0x3f), 0);
	void *hblocks[NBLOCKS] = {0};
	uintptr_t hsizes[NBLOCKS] = {0};

	for (int ops = 0; ops < 256 && r.n > 0; ops++) {
		uint8_t op = r.u8();
		unsigned i = (op >> 3) % NBLOCKS;
		switch (op & 7) {
		case 0: {
			if (blocks[i]) { PORT->mem_free_memory(PORT, blocks[i]); blocks[i] = NULL; }
			uintptr_t s = r.size();
			blocks[i] = PORT->mem_allocate_memory(PORT, s, OMR_GET_CALLSITE(), OMRMEM_CATEGORY_PORT_LIBRARY);
			sizes[i] = blocks[i] ? s : 0;
			if (blocks[i]) memset(blocks[i], 0xA5, s);
			break;
		}
		case 1: {
			uintptr_t s = r.size();
			void *nb = PORT->mem_reallocate_memory(PORT, blocks[i], s, OMR_GET_CALLSITE(), OMRMEM_CATEGORY_PORT_LIBRARY);
			if (nb || 0 == s) { blocks[i] = nb; sizes[i] = nb ? s : 0; }
			if (blocks[i]) memset(blocks[i], 0x5A, sizes[i]);
			break;
		}
		case 2:
			if (blocks[i]) { PORT->mem_free_memory(PORT, blocks[i]); blocks[i] = NULL; sizes[i] = 0; }
			break;
		case 3: case 4: {
			if (!heap) break;
			if (hblocks[i]) { PORT->heap_free(PORT, heap, hblocks[i]); hblocks[i] = NULL; }
			uintptr_t s = r.size();
			hblocks[i] = PORT->heap_allocate(PORT, heap, s);
			hsizes[i] = hblocks[i] ? s : 0;
			if (hblocks[i]) memset(hblocks[i], 0xC3, s);
			break;
		}
		case 5: {
			if (!heap || !hblocks[i]) break;
			uintptr_t s = r.size();
			void *nb = PORT->heap_reallocate(PORT, heap, hblocks[i], s);
			if (nb) { hblocks[i] = nb; hsizes[i] = s; memset(nb, 0x3C, s); }
			break;
		}
		case 6:
			if (heap && hblocks[i]) { PORT->heap_free(PORT, heap, hblocks[i]); hblocks[i] = NULL; }
			break;
		case 7:
			if (heap && hblocks[i]) PORT->heap_query_size(PORT, heap, hblocks[i]);
			break;
		}
	}
	for (int i = 0; i < NBLOCKS; i++) if (blocks[i]) PORT->mem_free_memory(PORT, blocks[i]);
	free(region);
}

static void strOps(Reader &r, uint8_t which)
{
	uintptr_t outLen = r.u8();
	char *out = (char *)malloc(outLen ? outLen : 1);
	switch (which % 3) {
	case 0: {
		/* token expansion: two caller-defined tokens plus the built-in time/pid tokens */
		char *key = r.str(r.u8() & 7);
		char *val = r.str(r.u8() & 63);
		char *fmt = r.str(r.n);
		J9StringTokens *tokens = PORT->str_create_tokens(PORT, 0);
		if (tokens) {
			if (key[0]) PORT->str_set_token(PORT, tokens, key, "%s", val);
			PORT->str_subst_tokens(PORT, out, outLen, fmt, tokens);
			PORT->str_free_tokens(PORT, tokens);
		}
		free(key); free(val); free(fmt);
		break;
	}
	case 1: {
		char *fmt = r.str(r.n);
		PORT->str_ftime_ex(PORT, out, outLen, fmt, 1234567890123LL, OMRSTR_FTIME_FLAG_UTC);
		free(fmt);
		break;
	}
	case 2: {
		static const int32_t codes[] = {J9STR_CODE_PLATFORM_RAW, J9STR_CODE_MUTF8, J9STR_CODE_WIDE,
			J9STR_CODE_UTF8, J9STR_CODE_LATIN1, J9STR_CODE_PLATFORM_OMR_INTERNAL};
		uint8_t c = r.u8();
		int32_t from = codes[(c & 0xf) % 6], to = codes[(c >> 4) % 6];
		size_t inLen = r.n;
		/* Contract: wide (UTF-16) input is a whole number of 2-byte units
		 * (Assert_PRT_true(0 == (wideRemaining % 2)), port/common/omrstr.c:2518). */
		if (J9STR_CODE_WIDE == from) inLen &= ~(size_t)1;
		char *in = (char *)malloc(inLen ? inLen : 1);
		memcpy(in, r.p, inLen); r.n = 0;
		PORT->str_convert(PORT, from, to, in, inLen, out, outLen);
		/* outBufferSize 0 = size query */
		PORT->str_convert(PORT, from, to, in, inLen, NULL, 0);
		free(in);
		break;
	}
	}
	free(out);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1) return -1;
	Reader r = {data + 1, size - 1};
	if (data[0] & 1) memOps(r);
	else strOps(r, data[0] >> 1);
	return 0;
}
