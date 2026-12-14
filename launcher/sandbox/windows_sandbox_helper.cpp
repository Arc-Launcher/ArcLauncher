// SPDX-License-Identifier: GPL-3.0-only
/*
 *  Arc Launcher - Windows Restricted Token sandbox helper
 *
 *  Runs entirely as the invoking user; no UAC elevation is ever requested.
 *  Launches the target under a Restricted Token (Everyone + BUILTIN\Users +
 *  RESTRICTED + Logon SID, DISABLE_MAX_PRIVILEGE) inside a kill-on-close Job
 *  Object. Outbound network blocking is handled in-process by the native JVM
 *  agent (arclauncher_netblock.dll) loaded via -agentpath:.
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <aclapi.h>
#include <objbase.h>
#include <sddl.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {


struct LaunchSpec {
    DWORD parentPid = 0;
    std::wstring cwd;
    std::wstring executable;
    std::vector<std::wstring> args;
    std::vector<wchar_t> envBlock;  // double-NUL terminated UTF-16LE block, or empty
};

void writeHandleText(HANDLE h, const std::string& msg)
{
    if (!h || h == INVALID_HANDLE_VALUE || msg.empty()) {
        return;
    }
    DWORD written = 0;
    WriteFile(h, msg.data(), static_cast<DWORD>(msg.size()), &written, nullptr);
}

void logErr(HANDLE errHandle, const char* fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) {
        return;
    }
    std::string msg(buf, static_cast<size_t>(n < static_cast<int>(sizeof(buf)) ? n : static_cast<int>(sizeof(buf) - 1)));
    if (errHandle && errHandle != INVALID_HANDLE_VALUE) {
        writeHandleText(errHandle, msg);
    } else {
        std::fwrite(msg.data(), 1, msg.size(), stderr);
        std::fflush(stderr);
    }
}

std::wstring quoteWindowsArg(const std::wstring& arg)
{
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
        return arg;
    }

    std::wstring result;
    result.push_back(L'"');
    for (auto it = arg.begin();; ++it) {
        size_t backslashes = 0;
        while (it != arg.end() && *it == L'\\') {
            ++it;
            ++backslashes;
        }
        if (it == arg.end()) {
            result.append(backslashes * 2, L'\\');
            break;
        }
        if (*it == L'"') {
            result.append(backslashes * 2 + 1, L'\\');
            result.push_back(L'"');
        } else {
            result.append(backslashes, L'\\');
            result.push_back(*it);
        }
    }
    result.push_back(L'"');
    return result;
}

bool isProcessElevated()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elevation{};
    DWORD retLen = 0;
    bool elevated = false;
    if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &retLen)) {
        elevated = (elevation.TokenIsElevated != 0);
    }
    CloseHandle(token);
    return elevated;
}

bool getTokenUserSid(HANDLE token, std::vector<BYTE>& outSid)
{
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0) {
        return false;
    }
    std::vector<BYTE> buf(needed);
    if (!GetTokenInformation(token, TokenUser, buf.data(), needed, &needed)) {
        return false;
    }
    auto* tu = reinterpret_cast<PTOKEN_USER>(buf.data());
    if (!tu->User.Sid) {
        return false;
    }
    DWORD sidLen = GetLengthSid(tu->User.Sid);
    outSid.resize(sidLen);
    return CopySid(sidLen, outSid.data(), tu->User.Sid) != FALSE;
}

bool getLogonSid(HANDLE token, std::vector<BYTE>& outSid)
{
    DWORD needed = 0;
    GetTokenInformation(token, TokenLogonSid, nullptr, 0, &needed);
    if (needed == 0) {
        return false;
    }
    std::vector<BYTE> buf(needed);
    if (!GetTokenInformation(token, TokenLogonSid, buf.data(), needed, &needed)) {
        return false;
    }
    auto* groups = reinterpret_cast<PTOKEN_GROUPS>(buf.data());
    if (groups->GroupCount == 0 || !groups->Groups[0].Sid) {
        return false;
    }
    DWORD sidLen = GetLengthSid(groups->Groups[0].Sid);
    outSid.resize(sidLen);
    return CopySid(sidLen, outSid.data(), groups->Groups[0].Sid) != FALSE;
}

// --- Direct sandbox execution ---

int runSandboxedChild(const LaunchSpec& spec)
{
    HANDLE hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE hStdErr = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE hStdIn = GetStdHandle(STD_INPUT_HANDLE);

    HANDLE currentToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                          &currentToken)) {
        logErr(hStdErr, "[Sandbox] OpenProcessToken failed (%lu)\n", GetLastError());
        return 1;
    }

    std::vector<BYTE> userSid;
    if (!getTokenUserSid(currentToken, userSid)) {
        CloseHandle(currentToken);
        logErr(hStdErr, "[Sandbox] Failed to query TokenUser (%lu)\n", GetLastError());
        return 1;
    }

    // Derive the child's restricted token directly from currentToken (same logon session,
    // so CreateProcessAsUserW succeeds without SeAssignPrimaryTokenPrivilege), while
    // disabling BUILTIN\Administrators, stripping all privileges, and dropping to Medium IL.
    const bool elevated = isProcessElevated();
    HANDLE baseToken = currentToken;

    std::vector<BYTE> worldSid(SECURITY_MAX_SID_SIZE);
    DWORD worldSidLen = static_cast<DWORD>(worldSid.size());
    if (!CreateWellKnownSid(WinWorldSid, nullptr, worldSid.data(), &worldSidLen)) {
        CloseHandle(currentToken);
        logErr(hStdErr, "[Sandbox] CreateWellKnownSid(World) failed (%lu)\n", GetLastError());
        return 1;
    }
    worldSid.resize(worldSidLen);

    std::vector<BYTE> usersSid(SECURITY_MAX_SID_SIZE);
    DWORD usersSidLen = static_cast<DWORD>(usersSid.size());
    if (!CreateWellKnownSid(WinBuiltinUsersSid, nullptr, usersSid.data(), &usersSidLen)) {
        CloseHandle(currentToken);
        logErr(hStdErr, "[Sandbox] CreateWellKnownSid(Users) failed (%lu)\n", GetLastError());
        return 1;
    }
    usersSid.resize(usersSidLen);

    std::vector<BYTE> restrictedSid(SECURITY_MAX_SID_SIZE);
    DWORD restrictedSidLen = static_cast<DWORD>(restrictedSid.size());
    if (!CreateWellKnownSid(WinRestrictedCodeSid, nullptr, restrictedSid.data(), &restrictedSidLen)) {
        CloseHandle(currentToken);
        logErr(hStdErr, "[Sandbox] CreateWellKnownSid(Restricted) failed (%lu)\n", GetLastError());
        return 1;
    }
    restrictedSid.resize(restrictedSidLen);


    std::vector<BYTE> adminsSid(SECURITY_MAX_SID_SIZE);
    DWORD adminsSidLen = static_cast<DWORD>(adminsSid.size());
    std::vector<SID_AND_ATTRIBUTES> sidsToDisable;
    if (elevated) {
        if (CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adminsSid.data(), &adminsSidLen)) {
            adminsSid.resize(adminsSidLen);
            sidsToDisable.push_back({ adminsSid.data(), 0 });
        }
    }

    std::vector<BYTE> logonSid;
    const bool hasLogonSid = getLogonSid(baseToken, logonSid);

    std::vector<SID_AND_ATTRIBUTES> sidsToRestrict;
    sidsToRestrict.push_back({ worldSid.data(), 0 });
    sidsToRestrict.push_back({ usersSid.data(), 0 });
    sidsToRestrict.push_back({ restrictedSid.data(), 0 });
    if (hasLogonSid) {
        sidsToRestrict.push_back({ logonSid.data(), 0 });
    }

    HANDLE restrictedToken = nullptr;
    if (!CreateRestrictedToken(baseToken,
                               DISABLE_MAX_PRIVILEGE,
                               static_cast<DWORD>(sidsToDisable.size()),
                               sidsToDisable.empty() ? nullptr : sidsToDisable.data(),
                               0,
                               nullptr,
                               static_cast<DWORD>(sidsToRestrict.size()),
                               sidsToRestrict.data(),
                               &restrictedToken)) {
        DWORD err = GetLastError();
        CloseHandle(currentToken);
        logErr(hStdErr, "[Sandbox] CreateRestrictedToken failed (%lu)\n", err);
        return 1;
    }
    CloseHandle(currentToken);

    // Drop integrity level from High to Medium so the game never runs elevated
    if (elevated) {
        std::vector<BYTE> mediumSid(SECURITY_MAX_SID_SIZE);
        DWORD mediumLen = static_cast<DWORD>(mediumSid.size());
        if (CreateWellKnownSid(WinMediumLabelSid, nullptr, mediumSid.data(), &mediumLen)) {
            TOKEN_MANDATORY_LABEL tml{};
            tml.Label.Attributes = SE_GROUP_INTEGRITY;
            tml.Label.Sid = mediumSid.data();
            SetTokenInformation(restrictedToken,
                                TokenIntegrityLevel,
                                &tml,
                                sizeof(TOKEN_MANDATORY_LABEL) + GetLengthSid(mediumSid.data()));
        }
    }

    // Add RESTRICTED SID to the token's Default DACL so kernel objects created by the
    // child process during DLL initialization and runtime are accessible to itself.
    {
        DWORD daclNeeded = 0;
        GetTokenInformation(restrictedToken, TokenDefaultDacl, nullptr, 0, &daclNeeded);
        if (daclNeeded > 0) {
            std::vector<BYTE> daclBuf(daclNeeded);
            if (GetTokenInformation(restrictedToken, TokenDefaultDacl, daclBuf.data(), daclNeeded, &daclNeeded)) {
                auto* origDefaultDacl = reinterpret_cast<PTOKEN_DEFAULT_DACL>(daclBuf.data());
                EXPLICIT_ACCESS_W ea{};
                ea.grfAccessMode = GRANT_ACCESS;
                ea.grfAccessPermissions = GENERIC_ALL;
                ea.grfInheritance = NO_INHERITANCE;
                ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
                ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
                ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(restrictedSid.data());

                PACL newDacl = nullptr;
                if (SetEntriesInAclW(1, &ea, origDefaultDacl->DefaultDacl, &newDacl) == ERROR_SUCCESS && newDacl) {
                    TOKEN_DEFAULT_DACL updated{};
                    updated.DefaultDacl = newDacl;
                    SetTokenInformation(restrictedToken, TokenDefaultDacl, &updated, sizeof(updated));
                    LocalFree(newDacl);
                }
            }
        }
    }

    std::wstring cmdLine = quoteWindowsArg(spec.executable);
    for (const auto& a : spec.args) {
        cmdLine.push_back(L' ');
        cmdLine += quoteWindowsArg(a);
    }
    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = hStdIn;
    si.hStdOutput = hStdOut;
    si.hStdError = hStdErr;

    DWORD creationFlags = CREATE_SUSPENDED | CREATE_NO_WINDOW;
    LPVOID envPtr = nullptr;
    if (!spec.envBlock.empty()) {
        creationFlags |= CREATE_UNICODE_ENVIRONMENT;
        envPtr = const_cast<wchar_t*>(spec.envBlock.data());
    }
    LPCWSTR cwdPtr = spec.cwd.empty() ? nullptr : spec.cwd.c_str();

    PROCESS_INFORMATION pi{};
    const BOOL launched = CreateProcessAsUserW(restrictedToken,
                                               spec.executable.c_str(),
                                               cmdBuf.data(),
                                               nullptr,
                                               nullptr,
                                               TRUE,
                                               creationFlags,
                                               envPtr,
                                               cwdPtr,
                                               &si,
                                               &pi);
    const DWORD launchError = launched ? ERROR_SUCCESS : GetLastError();
    CloseHandle(restrictedToken);

    if (!launched) {
        logErr(hStdErr, "[Sandbox] CreateProcessAsUserW failed (%lu)\n", launchError);
        return 1;
    }

    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info, sizeof(info));
        AssignProcessToJobObject(job, pi.hProcess);
    }

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    HANDLE parentHandle = nullptr;
    if (spec.parentPid != 0) {
        parentHandle = OpenProcess(SYNCHRONIZE, FALSE, spec.parentPid);
    }

    if (parentHandle) {
        HANDLE waits[2] = { pi.hProcess, parentHandle };
        DWORD waitRes = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (waitRes == WAIT_OBJECT_0 + 1) {
            // Launcher exited or was killed -> terminate the sandboxed game immediately
            if (job) {
                TerminateJobObject(job, 1);
            } else {
                TerminateProcess(pi.hProcess, 1);
            }
            WaitForSingleObject(pi.hProcess, 3000);
        }
        CloseHandle(parentHandle);
    } else {
        WaitForSingleObject(pi.hProcess, INFINITE);
    }

    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    if (job) {
        CloseHandle(job);
    }

    return static_cast<int>(exitCode);
}

}  // namespace

int wmain(int argc, wchar_t* argv[])
{
    LaunchSpec spec;
    int idx = 1;
    while (idx < argc) {
        std::wstring arg = argv[idx];
        if (arg == L"--") {
            ++idx;
            break;
        } else if (arg == L"--block-network") {
            // Accepted for backwards compatibility; network blocking is handled by the JVM agent.
            ++idx;
        } else if (arg == L"--appcontainer" && idx + 1 < argc) {
            // Accepted for backwards compatibility.
            idx += 2;
        } else if (arg == L"--no-elevate") {
            // Accepted for backwards compatibility; the helper never elevates.
            ++idx;
        } else {
            break;
        }
    }

    if (idx >= argc) {
        logErr(nullptr, "[Sandbox] Usage: arclauncher_sandbox.exe -- <executable> [args...]\n");
        return 1;
    }

    spec.executable = argv[idx];
    for (int i = idx + 1; i < argc; ++i) {
        spec.args.emplace_back(argv[i]);
    }

    // Sandboxing always runs at the caller's privilege level. Nothing here asks
    // for administrator rights, so no UAC prompt can appear.
    return runSandboxedChild(spec);
}



