// Win32 CRITICAL_SECTION + CONDITION_VARIABLE threading backend for MbedTLS 4.3.0.
// Compiled into datachannel.dll so MbedTLS mutexes and condition variables are registered
// during DLL CRT library initialization before any libdatachannel/TLS/PSA calls execute.

#include "mbedtls/threading.h"

namespace {

int win32_mutex_init(mbedtls_platform_mutex_t* mutex) {
    if (!mutex) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    InitializeCriticalSection(mutex);
    return 0;
}

void win32_mutex_destroy(mbedtls_platform_mutex_t* mutex) {
    if (!mutex) {
        return;
    }
    DeleteCriticalSection(mutex);
}

int win32_mutex_lock(mbedtls_platform_mutex_t* mutex) {
    if (!mutex) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    EnterCriticalSection(mutex);
    return 0;
}

int win32_mutex_unlock(mbedtls_platform_mutex_t* mutex) {
    if (!mutex) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    LeaveCriticalSection(mutex);
    return 0;
}

int win32_cond_init(mbedtls_platform_condition_variable_t* cond) {
    if (!cond) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    InitializeConditionVariable(cond);
    return 0;
}

void win32_cond_destroy(mbedtls_platform_condition_variable_t* cond) {
    (void)cond;
}

int win32_cond_signal(mbedtls_platform_condition_variable_t* cond) {
    if (!cond) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    WakeConditionVariable(cond);
    return 0;
}

int win32_cond_broadcast(mbedtls_platform_condition_variable_t* cond) {
    if (!cond) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    WakeAllConditionVariable(cond);
    return 0;
}

int win32_cond_wait(
    mbedtls_platform_condition_variable_t* cond,
    mbedtls_platform_mutex_t* mutex) {
    if (!cond || !mutex) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    return SleepConditionVariableCS(cond, mutex, INFINITE)
        ? 0
        : MBEDTLS_ERR_THREADING_USAGE_ERROR;
}

struct MbedTlsWin32ThreadingBootstrap {
    MbedTlsWin32ThreadingBootstrap() {
        mbedtls_threading_set_alt(
            win32_mutex_init,
            win32_mutex_destroy,
            win32_mutex_lock,
            win32_mutex_unlock,
            win32_cond_init,
            win32_cond_destroy,
            win32_cond_signal,
            win32_cond_broadcast,
            win32_cond_wait);
    }

    ~MbedTlsWin32ThreadingBootstrap() {
        mbedtls_threading_free_alt();
    }
};

#ifdef _MSC_VER
#pragma warning(suppress: 4073)
#pragma init_seg(lib)
#endif
MbedTlsWin32ThreadingBootstrap g_coval_mbedtls_win32_threading;

} // namespace
