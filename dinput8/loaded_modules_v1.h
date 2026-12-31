#pragma once
#include <windows.h>

// Optional API. Resolve NiohNativeModLoader_GetLoadedModulesV1 from the
// loader's dinput8.dll with GetProcAddress; older loaders lack this export.
// Call outside DllMain. No callbacks are made on the loader's scan thread.
//
// With modules == NULL and capacity == 0, returns the required count.
// After the scan, returns S_OK and copies the unique successful handles in
// load order. On insufficient capacity, returns ERROR_INSUFFICIENT_BUFFER
// (as an HRESULT), sets count to the required size, and writes no handles.
// Before completion returns HRESULT_FROM_WIN32(ERROR_IO_PENDING); a failed
// scan/snapshot returns E_FAIL. On errors other than insufficient capacity,
// count is zero. A null count returns E_POINTER; a null modules with
// nonzero capacity returns E_INVALIDARG.
//
// Handles are borrowed. Do not FreeLibrary them. The loader retains its
// original LoadLibrary references for the lifetime of the process.
#ifdef __cplusplus
extern "C" {
#define N2ML_NOEXCEPT noexcept
#else
#define N2ML_NOEXCEPT
#endif
HRESULT __cdecl NiohNativeModLoader_GetLoadedModulesV1(
    HMODULE* modules, DWORD capacity, DWORD* count) N2ML_NOEXCEPT;
#ifdef __cplusplus
}
#endif
#undef N2ML_NOEXCEPT
