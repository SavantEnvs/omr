/*
 * libFuzzer harness for OMR's util/omrutil string scanners — the option-value parsers every OMR
 * consumer uses on its command line (-Xfoo=<value>), the wildcard matcher used for method/trace
 * filters, the modified-UTF-8 decoder and the XML escaper.
 *
 * Input: byte 0 picks the API, the rest is the string. Every call gets a fresh NUL-terminated
 * copy of the input (the scanners' contract is a C string). The port library is created once and
 * never reconfigured by the input, so no state carries over between inputs.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "omrport.h"
#include "omrutil.h"
#include "omrthread.h"

static OMRPortLibrary portLibrary;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	omrthread_t self = NULL;
	if (0 != omrthread_init_library()) abort();
	if (0 != omrthread_attach_ex(&self, J9THREAD_ATTR_DEFAULT)) abort();
	if (0 != omrport_init_library(&portLibrary, sizeof(OMRPortLibrary))) abort();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1) return -1;
	uint8_t selector = data[0];
	data++; size--;
	char *buf = (char *)malloc(size + 1);
	memcpy(buf, data, size);
	buf[size] = '\0';
	char *scan = buf;

	switch (selector % 12) {
	case 0: { uintptr_t r; omr_scan_udata(&scan, &r); break; }
	case 1: { uint64_t r; omr_scan_u64(&scan, &r); break; }
	case 2: { uint32_t r; omr_scan_u32(&scan, &r); break; }
	case 3: { intptr_t r; omr_scan_idata(&scan, &r); break; }
	case 4: { uintptr_t r; omr_scan_hex(&scan, &r); uint64_t r64; scan = buf; omr_scan_hex_u64(&scan, &r64); break; }
	case 5: { double r; omr_scan_double(&scan, &r); break; }
	case 6: {
		/* split on ',' repeatedly, as option parsers do */
		while (*scan) {
			char *s = omr_scan_to_delim(&portLibrary, &scan, ',');
			if (NULL == s) break;
			portLibrary.mem_free_memory(&portLibrary, s);
		}
		break;
	}
	case 7: {
		/* pattern '\n' haystack (strings may contain NULs: lengths are explicit) */
		const char *nl = (const char *)memchr(buf, '\n', size);
		size_t plen = nl ? (size_t)(nl - buf) : size;
		const char *hay = nl ? nl + 1 : buf;
		size_t hlen = nl ? size - plen - 1 : size;
		const char *needle = NULL; UDATA needleLength = 0; U_32 flag = 0;
		if (0 == omrParseWildcard(buf, plen, &needle, &needleLength, &flag)) {
			omrWildcardMatch(flag, needle, needleLength, hay, hlen);
		}
		break;
	}
	case 8: {
		const uint8_t *p = (const uint8_t *)buf;
		uintptr_t remaining = size;
		while (remaining > 0) {
			uint16_t ch;
			uint32_t n = decodeUTF8CharN(p, &ch, remaining);
			if (0 == n) break;
			p += n; remaining -= n;
		}
		break;
	}
	case 9: case 10: {
		/* small output buffer size taken from the selector, to exercise truncation */
		uintptr_t outLen = (selector >> 4) + 1;
		char *out = (char *)malloc(outLen);
		escapeXMLString(&portLibrary, out, outLen, buf, size);
		free(out);
		break;
	}
	case 11: { try_scan(&scan, "mx"); break; }
	}
	free(buf);
	return 0;
}
