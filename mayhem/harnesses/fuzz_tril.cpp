/*
 * libFuzzer harness: Tril text IL -> parser -> IL generator -> optimizer -> x86 code generator.
 *
 * Same flow as upstream's tril_compiler CLI (fvtest/tril/tril/compiler.cpp), in process: the input is
 * parsed with parseString() (the in-memory twin of parseFile()) and every method is compiled with
 * Tril::DefaultCompiler. The generated code is never run.
 *
 * Built twice by mayhem/build.sh:
 *   tril_compiler  — the default (warm) optimization strategy, as tril_compiler uses.
 *   tril_vp        — TRIL_VP defined: a fixed strategy with local and global value propagation
 *                    (compiler/optimizer/VPHandlers.cpp), installed through upstream's mock-strategy hook
 *                    (TR::Optimizer::setMockStrategy, as fvtest/compilertriltest/JitTest.hpp does), and
 *                    compilation tracing on (TR_Options traceFull, log to /dev/null) so the IL dumper in
 *                    compiler/ras/Debug.cpp runs (ResolvedMethod::localName). The default strategy has no
 *                    value propagation, and optLevel=hot aborts on every input (OMRSmallOptimizer.cpp:594).
 */
#include "default_compiler.hpp"
#include "control/SimpleJit.hpp"
#include "optimizer/Optimizer.hpp"
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <string>

#ifdef TRIL_VP
static const OptimizationStrategy vpStrategy[] = {
   { OMR::treeSimplification, OMR::MustBeDone },
   { OMR::localValuePropagation, OMR::MustBeDone },
   { OMR::localCSE, OMR::MustBeDone },
   { OMR::globalValuePropagation, OMR::MustBeDone },
   { OMR::treeSimplification, OMR::MustBeDone },
   { OMR::localDeadStoreElimination, OMR::MustBeDone },
   { OMR::deadTreesElimination, OMR::MustBeDone },
   { OMR::endOpts, 0 }
};
#endif

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
   {
#ifdef TRIL_VP
   setenv("TR_Options", "traceFull,log=/dev/null", 1);
#endif
   initializeSimpleJit();
#ifdef TRIL_VP
   TR::Optimizer::setMockStrategy(vpStrategy);
#endif
   return 0;
   }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
   {
   std::string text(reinterpret_cast<const char *>(data), size);
   // The Tril IL generator reports malformed programs (e.g. "Unknown type name") by throwing
   // std::exception subclasses; those are rejected input, not defects.
   try
      {
      ASTNode *trees = parseString(text.c_str());
      if (NULL == trees)
         return 0;
      Tril::DefaultCompiler compiler(trees);
      compiler.compile();
      }
   catch (const std::exception &)
      {
      }
   return 0;
   }
