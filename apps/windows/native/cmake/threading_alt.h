// Win32 platform mutex & condition variable types for MbedTLS 4.3.0 (MBEDTLS_THREADING_ALT).
#ifndef COVAL_MBEDTLS_THREADING_ALT_H
#define COVAL_MBEDTLS_THREADING_ALT_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

typedef CRITICAL_SECTION mbedtls_platform_mutex_t;
typedef CONDITION_VARIABLE mbedtls_platform_condition_variable_t;

#endif /* COVAL_MBEDTLS_THREADING_ALT_H */
