#include <windows.h>

#include <string>

namespace {

std::wstring ExtractArguments(const wchar_t* cmdLine) {
    if (!cmdLine || !*cmdLine) return L"";
    const wchar_t* p = cmdLine;
    while (*p == L' ' || *p == L'\t') ++p;
    if (*p == L'"') {
        ++p;
        while (*p && *p != L'"') ++p;
        if (*p == L'"') ++p;
    } else {
        while (*p && *p != L' ' && *p != L'\t') ++p;
    }
    while (*p == L' ' || *p == L'\t') ++p;
    return std::wstring(p);
}

bool ShouldWaitForExit(const std::wstring& args) {
    return args.find(L"--ci-smoke-test") != std::wstring::npos ||
           args.find(L"--wait") != std::wstring::npos;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    wchar_t selfPath[32768];
    const DWORD len = GetModuleFileNameW(nullptr, selfPath, static_cast<DWORD>(std::size(selfPath)));
    if (len == 0 || len >= std::size(selfPath)) {
        return 1;
    }

    std::wstring baseDir(selfPath, len);
    const size_t slash = baseDir.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return 1;
    }
    baseDir.resize(slash);

    const std::wstring targetExe = baseDir + L"\\app\\Coval.App.exe";
    if (GetFileAttributesW(targetExe.c_str()) == INVALID_FILE_ATTRIBUTES) {
        MessageBoxW(
            nullptr,
            L"未找到核心程序 app\\Coval.App.exe，请确认安装包已完整解压。",
            L"Coval",
            MB_OK | MB_ICONERROR);
        return 1;
    }

    const std::wstring args = ExtractArguments(GetCommandLineW());
    std::wstring childCmd = L"\"" + targetExe + L"\"";
    if (!args.empty()) {
        childCmd.push_back(L' ');
        childCmd += args;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(
            targetExe.c_str(),
            childCmd.data(),
            nullptr,
            nullptr,
            FALSE,
            0,
            nullptr,
            nullptr,
            &si,
            &pi)) {
        MessageBoxW(
            nullptr,
            L"无法启动 Coval 核心进程 (app\\Coval.App.exe)。",
            L"Coval",
            MB_OK | MB_ICONERROR);
        return 1;
    }

    DWORD exitCode = 0;
    if (ShouldWaitForExit(args)) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &exitCode);
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(exitCode);
}
