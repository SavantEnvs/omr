/*
 * libFuzzer harness: TDF trace definition files -> tracegen (tools/tracegen).
 *
 * Same flow as `tracegen -force -generatecfiles -file <input>` (tools/tracegen/TraceGen.cpp
 * startTraceGen), in process: the input is written to input.tdf in a private scratch directory under
 * /tmp and TraceGen::generate() reads it (FileReader), parses it (TDFParser) and writes the
 * ut_<module>.h / .pdat / .c files beside it (TraceHeaderWriter, DATFileWriter, CFileWriter).
 *
 * One known shallow bug is filtered so the fuzzer can get past it: a TDF without an `Executable=`
 * header line makes FileUtils::getTargetFileName (tools/tracegen/FileUtils.cpp:91) call strlen(NULL)
 * in every writer. Nearly every mutated input lacks that line, so the harness parses the input once
 * first and skips generate() when the header has no executable name. Everything else (parser,
 * template rewriting, writers) runs unchanged.
 */
#include "FileReader.hpp"
#include "Port.hpp"
#include "TDFParser.hpp"
#include "TDFTypes.hpp"
#include "TraceGen.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <dirent.h>
#include <unistd.h>

static std::string g_input;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
	{
	char tmpl[] = "/tmp/fuzz_tracegen.XXXXXX";
	if (NULL == mkdtemp(tmpl)) {
		perror("mkdtemp");
		abort();
	}
	g_input = std::string(tmpl) + "/input.tdf";
	return 0;
	}

static void freeTdf(J9TDFFile *tdf)
	{
	if (NULL == tdf) {
		return;
	}
	Port::omrmem_free((void **)&tdf->fileName);
	Port::omrmem_free((void **)&tdf->header.datfilename);
	Port::omrmem_free((void **)&tdf->header.executable);
	Port::omrmem_free((void **)&tdf->header.submodules);
	J9TDFTracepoint *tp = tdf->tracepoints;
	while (NULL != tp) {
		J9TDFTracepoint *next = tp->nexttp;
		Port::omrmem_free((void **)&tp->name);
		if (NULL != tp->groups) {
			for (unsigned int i = 0; NULL != tp->groups[i]; i++) {
				Port::omrmem_free((void **)&tp->groups[i]);
			}
		}
		Port::omrmem_free((void **)&tp->format);
		Port::omrmem_free((void **)&tp->parameters);
		tp = next;
	}
	}

/* FileReader closes its FILE only once it reaches end of file, so a parse that stops early leaves the
 * input open (in the CLI the process exits right after). Close any descriptor still open on the input
 * so a long fuzzing session does not run out of descriptors. */
static void closeInputFds()
	{
	DIR *d = opendir("/proc/self/fd");
	if (NULL == d) {
		return;
	}
	int self = dirfd(d);
	struct dirent *e = NULL;
	while (NULL != (e = readdir(d))) {
		int fd = atoi(e->d_name);
		if (e->d_name[0] < '0' || e->d_name[0] > '9' || fd == self) {
			continue;
		}
		char link[64];
		char target[4096];
		snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
		ssize_t n = readlink(link, target, sizeof(target) - 1);
		if (n > 0) {
			target[n] = '\0';
			if (0 == strcmp(target, g_input.c_str())) {
				close(fd);
			}
		}
	}
	closedir(d);
	}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
	{
	FILE *f = fopen(g_input.c_str(), "wb");
	if (NULL == f) {
		return 0;
	}
	fwrite(data, 1, size, f);
	fclose(f);

	/* Pre-parse: skip inputs without `Executable=` (known NULL strlen in FileUtils.cpp:91). */
	bool hasExecutable = false;
	{
		FileReader reader;
		if (RC_OK != reader.init(g_input.c_str())) {
			closeInputFds();
			return 0;
		}
		TDFParser parser;
		parser.init(&reader, false);
		J9TDFFile *tdf = parser.parse();
		hasExecutable = (NULL != tdf) && (NULL != tdf->header.executable);
		freeTdf(tdf);
	}
	closeInputFds();
	if (!hasExecutable) {
		return 0;
	}

	J9TDFOptions options;
	options.force = true;
	options.generateCFiles = true;
	TraceGen tracegen;
	tracegen.generate(&options, g_input.c_str());
	tracegen.tearDown();
	closeInputFds();
	return 0;
	}
