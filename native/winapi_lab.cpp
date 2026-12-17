// A lab-only WinAPI demonstration. No external PID, admin privileges or file changes.
// The only suspendable handle comes from CreateProcessW on this executable.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <iostream>
#include <string>
#include <vector>

class Handle {
    HANDLE value_;
public:
    explicit Handle(HANDLE value) : value_(value) {}
    ~Handle() { if (value_) CloseHandle(value_); }
    HANDLE get() const { return value_; }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && std::wstring(argv[1]) == L"--inert-child") {
        // This owned child holds no shared resources and modifies no files.
        Sleep(1800);
        return 0;
    }
    if (argc != 1) {
        std::cerr << "No external process can be selected.\n";
        return 2;
    }
    wchar_t executable[32768]{};
    const DWORD length = GetModuleFileNameW(nullptr, executable, 32768);
    if (!length || length >= 32768) return 1;
    std::wstring command = L"\"" + std::wstring(executable, length) + L"\" --inert-child";
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(executable, mutable_command.data(), nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED, nullptr, nullptr, &startup, &info)) {
        std::cerr << "CreateProcessW error " << GetLastError() << '\n';
        return 1;
    }
    Handle child(info.hProcess), primary(info.hThread);
    auto fail = [&](const char* stage) {
        std::cerr << stage << " error " << GetLastError() << '\n';
        // Only clean up the child spawned by this invocation.
        TerminateProcess(child.get(), 1);
        WaitForSingleObject(child.get(), 2000);
        return 1;
    };
    if (ResumeThread(primary.get()) != 1) return fail("initial resume");
    Sleep(150);
    if (WaitForSingleObject(child.get(), 0) != WAIT_TIMEOUT) return fail("child not active");
    if (SuspendThread(primary.get()) != 0) return fail("suspend");
    std::cout << "Owned inert primary thread suspended.\n";
    Sleep(350);
    if (WaitForSingleObject(child.get(), 0) != WAIT_TIMEOUT) return fail("child not active while suspended");
    IO_COUNTERS io{};
    if (GetProcessIoCounters(child.get(), &io)) {
        std::cout << "Child IO write operations: " << io.WriteOperationCount << '\n';
    } else {
        std::cerr << "IO counters unavailable: " << GetLastError() << '\n';
    }
    if (ResumeThread(primary.get()) != 1) return fail("resume");
    if (WaitForSingleObject(child.get(), 5000) != WAIT_OBJECT_0) return fail("child exit timeout");
    DWORD exit_code = 1;
    if (!GetExitCodeProcess(child.get(), &exit_code) || exit_code != 0) return fail("child exit");
    std::cout << "Resumed; child exited normally. No external process touched.\n";
    return 0;
}
