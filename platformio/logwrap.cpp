// The PlatformIO build links with --wrap=log_printf, but the component that normally provides the wrapper is not part of this
// project. Forward to the Arduino function.
#include <stdarg.h>
extern "C" int log_printfv(const char* format, va_list arg);
extern "C" int __wrap_log_printf(const char* format, ...) {
  va_list ap;
  va_start(ap, format);
  int r = log_printfv(format, ap);
  va_end(ap);
  return r;
}
