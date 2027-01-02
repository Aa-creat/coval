#include <mbedtls/threading.h>

namespace {

void CovalWin32MutexInit(mbedtls_threading_mutex_t* mutex) {
    if (mutex == nullptr) {
        return;
    }
    InitializeCriticalSection(&mutex->cs);
    mutex->is_valid = 1;
}

void CovalWin32MutexFree(mbedtls_threading_mutex_t* mutex) {
    if (mutex == nullptr || !mutex->is_valid) {
        return;
    }
    DeleteCriticalSection(&mutex->cs);
    mutex->is_valid = 0;
}

int CovalWin32MutexLock(mbedtls_threading_mutex_t* mutex) {
    if (mutex == nullptr || !mutex->is_valid) {
        return MBEDTLS_ERR_THREADING_BAD_INPUT_DATA;
    }
    EnterCriticalSection(&mutex->cs);
    return 0;
}

int CovalWin32MutexUnlock(mbedtls_threading_mutex_t* mutex) {
    if (mutex == nullptr || !mutex->is_valid) {
        return MBEDTLS_ERR_THREADING_BAD_INPUT_DATA;
    }
    LeaveCriticalSection(&mutex->cs);
    return 0;
}

struct CovalMbedTlsWin32ThreadingBootstrap {
    CovalMbedTlsWin32ThreadingBootstrap() {
        mbedtls_threading_set_alt(
            CovalWin32MutexInit,
            CovalWin32MutexFree,
            CovalWin32MutexLock,
            CovalWin32MutexUnlock);
    }
};

// Runs automatically when datachannel.dll attaches, before any rtc* call initializes MbedTLS/PSA.
CovalMbedTlsWin32ThreadingBootstrap g_coval_mbedtls_win32_threading_bootstrap;

} // namespace
