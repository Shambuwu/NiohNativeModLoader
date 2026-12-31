#include "../dinput8/loaded_modules_v1.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <cstdlib>

void LoadMods();
#define CHECK(expr) do { if (!(expr)) { \
    std::cerr << "Failed at line " << __LINE__ << ": " #expr << "\n"; \
    std::abort(); } } while (false)

int main() {
    namespace fs = std::filesystem;
    wchar_t exe[MAX_PATH]{};
    CHECK(GetModuleFileNameW(nullptr, exe, MAX_PATH) != 0);
    const auto root = fs::path(exe).parent_path();
    const auto mods = root / L"mods";
    CHECK(!fs::exists(mods));
    fs::create_directories(mods / L"good");
    fs::create_directories(mods / L"bad");
    fs::copy_file(root / L"fixture.dll", mods / L"good" / L"fixture.dll");
    { std::ofstream bad(mods / L"bad" / L"invalid.dll"); bad << "not a DLL"; }

    DWORD count = 99;
    CHECK(NiohNativeModLoader_GetLoadedModulesV1(nullptr, 0, nullptr) == E_POINTER);
    CHECK(NiohNativeModLoader_GetLoadedModulesV1(nullptr, 1, &count) == E_INVALIDARG && count == 0);
    CHECK(NiohNativeModLoader_GetLoadedModulesV1(nullptr, 0, &count) ==
          HRESULT_FROM_WIN32(ERROR_IO_PENDING) && count == 0);
    LoadMods(); // Only synthetic files alongside this test executable.
    CHECK(NiohNativeModLoader_GetLoadedModulesV1(nullptr, 0, &count) == S_OK && count == 1);
    HMODULE sentinel = GetModuleHandleW(nullptr);
    CHECK(NiohNativeModLoader_GetLoadedModulesV1(&sentinel, 0, &count) ==
          HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && count == 1 &&
          sentinel == GetModuleHandleW(nullptr));
    HMODULE loaded = nullptr;
    CHECK(NiohNativeModLoader_GetLoadedModulesV1(&loaded, 1, &count) == S_OK && count == 1 && loaded);
    const auto fixture = reinterpret_cast<int(*)()>(GetProcAddress(loaded, "TestFixture"));
    CHECK(fixture && fixture() == 42);
    // The test must not release the loader's borrowed reference.
    std::cout << "Windows loader integration test passed\n";
}
