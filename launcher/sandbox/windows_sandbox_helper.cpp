// SPDX-License-Identifier: GPL-3.0-only
/*
 *  Arc Launcher - Windows Restricted Token + WFP Network Isolation sandbox helper
 *
 *  Prompts for UAC elevation when not already elevated, forwards stdout/stderr
 *  back to the launcher via named pipes, installs kernel-level Windows Filtering
 *  Platform (WFP) dynamic rules when --block-network is requested, and launches
 *  the target process under a non-admin Restricted Token (Everyone +
 *  BUILTIN\Users + RESTRICTED + current Logon SID, DISABLE_MAX_PRIVILEGE).
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <aclapi.h>
#include <fwpmu.h>
#include <objbase.h>
#include <sddl.h>
#include <shellapi.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr uint32_t kLaunchSpecVersion = 1;

struct LaunchSpec {
    bool blockNetwork = false;
    DWORD parentPid = 0;
    std::wstring stdinPipe;
    std::wstring stdoutPipe;
    std::wstring stderrPipe;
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

// --- LaunchSpec binary serialization (avoids ShellExecuteExW command-line limits) ---

bool writeAll(HANDLE h, const void* data, size_t bytes)
{
    const auto* p = static_cast<const BYTE*>(data);
    while (bytes > 0) {
        DWORD chunk = static_cast<DWORD>(bytes > 0x40000000u ? 0x40000000u : bytes);
        DWORD written = 0;
        if (!WriteFile(h, p, chunk, &written, nullptr) || written == 0) {
            return false;
        }
        p += written;
        bytes -= written;
    }
    return true;
}

bool readAll(HANDLE h, void* data, size_t bytes)
{
    auto* p = static_cast<BYTE*>(data);
    while (bytes > 0) {
        DWORD chunk = static_cast<DWORD>(bytes > 0x40000000u ? 0x40000000u : bytes);
        DWORD got = 0;
        if (!ReadFile(h, p, chunk, &got, nullptr) || got == 0) {
            return false;
        }
        p += got;
        bytes -= got;
    }
    return true;
}

bool writeWString(HANDLE h, const std::wstring& s)
{
    uint32_t len = static_cast<uint32_t>(s.size());
    if (!writeAll(h, &len, sizeof(len))) {
        return false;
    }
    if (len > 0 && !writeAll(h, s.data(), static_cast<size_t>(len) * sizeof(wchar_t))) {
        return false;
    }
    return true;
}

bool readWString(HANDLE h, std::wstring& s)
{
    uint32_t len = 0;
    if (!readAll(h, &len, sizeof(len))) {
        return false;
    }
    if (len > 16u * 1024u * 1024u) {
        return false;
    }
    s.resize(len);
    if (len > 0 && !readAll(h, s.data(), static_cast<size_t>(len) * sizeof(wchar_t))) {
        return false;
    }
    return true;
}

bool saveLaunchSpec(const std::wstring& path, const LaunchSpec& spec)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    uint32_t ver = kLaunchSpecVersion;
    uint32_t blockNet = spec.blockNetwork ? 1u : 0u;
    uint32_t parentPid = static_cast<uint32_t>(spec.parentPid);
    uint32_t argCount = static_cast<uint32_t>(spec.args.size());
    uint32_t envCount = static_cast<uint32_t>(spec.envBlock.size());

    bool ok = writeAll(h, &ver, sizeof(ver)) && writeAll(h, &blockNet, sizeof(blockNet)) && writeAll(h, &parentPid, sizeof(parentPid))
              && writeWString(h, spec.stdinPipe) && writeWString(h, spec.stdoutPipe) && writeWString(h, spec.stderrPipe)
              && writeWString(h, spec.cwd) && writeWString(h, spec.executable) && writeAll(h, &argCount, sizeof(argCount));
    for (uint32_t i = 0; ok && i < argCount; ++i) {
        ok = writeWString(h, spec.args[i]);
    }
    if (ok) {
        ok = writeAll(h, &envCount, sizeof(envCount));
    }
    if (ok && envCount > 0) {
        ok = writeAll(h, spec.envBlock.data(), static_cast<size_t>(envCount) * sizeof(wchar_t));
    }
    CloseHandle(h);
    return ok;
}

bool loadLaunchSpec(const std::wstring& path, LaunchSpec& spec)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    uint32_t ver = 0;
    uint32_t blockNet = 0;
    uint32_t parentPid = 0;
    uint32_t argCount = 0;
    uint32_t envCount = 0;

    bool ok = readAll(h, &ver, sizeof(ver)) && ver == kLaunchSpecVersion && readAll(h, &blockNet, sizeof(blockNet))
              && readAll(h, &parentPid, sizeof(parentPid)) && readWString(h, spec.stdinPipe) && readWString(h, spec.stdoutPipe)
              && readWString(h, spec.stderrPipe) && readWString(h, spec.cwd) && readWString(h, spec.executable)
              && readAll(h, &argCount, sizeof(argCount)) && argCount <= 65536u;
    if (ok) {
        spec.blockNetwork = (blockNet != 0);
        spec.parentPid = parentPid;
        spec.args.resize(argCount);
        for (uint32_t i = 0; ok && i < argCount; ++i) {
            ok = readWString(h, spec.args[i]);
        }
    }
    if (ok) {
        ok = readAll(h, &envCount, sizeof(envCount)) && envCount <= 16u * 1024u * 1024u;
    }
    if (ok && envCount > 0) {
        spec.envBlock.resize(envCount);
        ok = readAll(h, spec.envBlock.data(), static_cast<size_t>(envCount) * sizeof(wchar_t));
    }
    CloseHandle(h);
    return ok;
}

std::vector<wchar_t> captureCurrentEnvironment()
{
    std::vector<wchar_t> out;
    LPWCH raw = GetEnvironmentStringsW();
    if (!raw) {
        return out;
    }
    const wchar_t* p = raw;
    while (*p != L'\0') {
        size_t len = std::wcslen(p);
        out.insert(out.end(), p, p + len + 1);
        p += len + 1;
    }
    out.push_back(L'\0');
    FreeEnvironmentStringsW(raw);
    return out;
}

// --- Named pipe helpers for streaming stdout/stderr across UAC ---

HANDLE createForwardPipe(const std::wstring& pipeName, DWORD openMode)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    // Allow Administrators, SYSTEM, and Owner full access so the elevated helper can connect
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr)) {
        return INVALID_HANDLE_VALUE;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    HANDLE pipe = CreateNamedPipeW(pipeName.c_str(),
                                   openMode,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                   1,
                                   65536,
                                   65536,
                                   0,
                                   &sa);
    LocalFree(sd);
    return pipe;
}

void pipeWriterLoop(HANDLE pipe, HANDLE sourceStdHandle)
{
    if (!pipe || pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    BOOL connected = ConnectNamedPipe(pipe, nullptr);
    if (!connected && GetLastError() != ERROR_PIPE_CONNECTED) {
        return;
    }
    if (sourceStdHandle && sourceStdHandle != INVALID_HANDLE_VALUE) {
        char buf[8192];
        DWORD got = 0;
        while (ReadFile(sourceStdHandle, buf, sizeof(buf), &got, nullptr) && got > 0) {
            DWORD written = 0;
            if (!WriteFile(pipe, buf, got, &written, nullptr)) {
                break;
            }
        }
    }
    FlushFileBuffers(pipe);
    DisconnectNamedPipe(pipe);
}

void pipeReaderLoop(HANDLE pipe, HANDLE targetStdHandle)
{
    if (!pipe || pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    BOOL connected = ConnectNamedPipe(pipe, nullptr);
    if (!connected && GetLastError() != ERROR_PIPE_CONNECTED) {
        return;
    }
    char buf[8192];
    DWORD got = 0;
    while (ReadFile(pipe, buf, sizeof(buf), &got, nullptr) && got > 0) {
        if (targetStdHandle && targetStdHandle != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(targetStdHandle, buf, got, &written, nullptr);
        }
    }
    DisconnectNamedPipe(pipe);
}

void unblockPipeIfWaiting(const std::wstring& pipeName, DWORD desiredAccess)
{
    HANDLE h = CreateFileW(pipeName.c_str(), desiredAccess, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
    }
}

// --- Windows Filtering Platform (WFP) dynamic network blocker ---

struct WfpNetworkBlocker {
    HANDLE engine = nullptr;

    ~WfpNetworkBlocker() { close(); }

    void close()
    {
        if (engine) {
            FwpmEngineClose0(engine);
            engine = nullptr;
        }
    }

    bool install(PSID userSid, HANDLE errHandle)
    {
        LPWSTR userSidStrRaw = nullptr;
        if (!ConvertSidToStringSidW(userSid, &userSidStrRaw) || !userSidStrRaw) {
            logErr(errHandle, "[Sandbox] ConvertSidToStringSidW failed (%lu)\n", GetLastError());
            return false;
        }
        std::wstring userSidStr(userSidStrRaw);
        LocalFree(userSidStrRaw);

        // SD1: matches normal (non-restricted) processes of userSid.
        //      Does NOT match our restricted token because userSid is not in TokenRestrictedSids.
        std::wstring sddlPermitNormal = L"O:SYG:SYD:(A;;0x1;;;" + userSidStr + L")";
        // SD2: matches processes with userSid in TokenUser AND S-1-5-33 (WriteRestrictedCodeSid) in TokenRestrictedSids.
        std::wstring sddlBlockSandbox = L"O:SYG:SYD:(A;;0x1;;;" + userSidStr + L")(A;;0x1;;;S-1-5-33)";

        PSECURITY_DESCRIPTOR sdPermit = nullptr;
        ULONG sdPermitLen = 0;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddlPermitNormal.c_str(), SDDL_REVISION_1, &sdPermit, &sdPermitLen)) {
            logErr(errHandle, "[Sandbox] SDDL(permit) failed (%lu)\n", GetLastError());
            return false;
        }

        PSECURITY_DESCRIPTOR sdBlock = nullptr;
        ULONG sdBlockLen = 0;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddlBlockSandbox.c_str(), SDDL_REVISION_1, &sdBlock, &sdBlockLen)) {
            LocalFree(sdPermit);
            logErr(errHandle, "[Sandbox] SDDL(block) failed (%lu)\n", GetLastError());
            return false;
        }

        FWPM_SESSION0 session{};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        wchar_t sessionName[] = L"ArcLauncher Sandbox Network Isolation";
        session.displayData.name = sessionName;

        DWORD err = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
        if (err != ERROR_SUCCESS || !engine) {
            LocalFree(sdPermit);
            LocalFree(sdBlock);
            logErr(errHandle, "[Sandbox] FwpmEngineOpen0 failed (0x%08lX)\n", err);
            return false;
        }

        GUID sublayerKey{};
        CoCreateGuid(&sublayerKey);

        FWPM_SUBLAYER0 sublayer{};
        sublayer.subLayerKey = sublayerKey;
        wchar_t sublayerName[] = L"ArcLauncher Sandbox Sublayer";
        sublayer.displayData.name = sublayerName;
        sublayer.weight = 0xFFFF;

        err = FwpmTransactionBegin0(engine, 0);
        if (err != ERROR_SUCCESS) {
            LocalFree(sdPermit);
            LocalFree(sdBlock);
            close();
            logErr(errHandle, "[Sandbox] FwpmTransactionBegin0 failed (0x%08lX)\n", err);
            return false;
        }

        err = FwpmSubLayerAdd0(engine, &sublayer, nullptr);
        if (err != ERROR_SUCCESS) {
            FwpmTransactionAbort0(engine);
            LocalFree(sdPermit);
            LocalFree(sdBlock);
            close();
            logErr(errHandle, "[Sandbox] FwpmSubLayerAdd0 failed (0x%08lX)\n", err);
            return false;
        }

        const GUID layers[] = {
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        };

        FWP_BYTE_BLOB sdPermitBlob{};
        sdPermitBlob.size = sdPermitLen;
        sdPermitBlob.data = reinterpret_cast<UINT8*>(sdPermit);

        FWP_BYTE_BLOB sdBlockBlob{};
        sdBlockBlob.size = sdBlockLen;
        sdBlockBlob.data = reinterpret_cast<UINT8*>(sdBlock);

        UINT64 wLoopback = 15;
        UINT64 wPermitNormal = 10;
        UINT64 wBlockSandbox = 5;

        for (const GUID& layerKey : layers) {
            // 1. Permit loopback (127.0.0.1 / ::1) so local Java NIO / IPC keeps working
            {
                FWPM_FILTER_CONDITION0 cond{};
                cond.fieldKey = FWPM_CONDITION_FLAGS;
                cond.matchType = FWP_MATCH_FLAGS_ALL_SET;
                cond.conditionValue.type = FWP_UINT32;
                cond.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

                FWPM_FILTER0 filter{};
                wchar_t fname[] = L"ArcLauncher Sandbox Permit Loopback";
                filter.displayData.name = fname;
                filter.layerKey = layerKey;
                filter.subLayerKey = sublayerKey;
                filter.weight.type = FWP_UINT64;
                filter.weight.uint64 = &wLoopback;
                filter.action.type = FWP_ACTION_PERMIT;
                filter.numFilterConditions = 1;
                filter.filterCondition = &cond;

                err = FwpmFilterAdd0(engine, &filter, nullptr, nullptr);
                if (err != ERROR_SUCCESS) {
                    break;
                }
            }

            // 2. Permit normal (non-restricted) processes of this user
            {
                FWPM_FILTER_CONDITION0 cond{};
                cond.fieldKey = FWPM_CONDITION_ALE_USER_ID;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
                cond.conditionValue.sd = &sdPermitBlob;

                FWPM_FILTER0 filter{};
                wchar_t fname[] = L"ArcLauncher Sandbox Permit Normal User";
                filter.displayData.name = fname;
                filter.layerKey = layerKey;
                filter.subLayerKey = sublayerKey;
                filter.weight.type = FWP_UINT64;
                filter.weight.uint64 = &wPermitNormal;
                filter.action.type = FWP_ACTION_PERMIT;
                filter.numFilterConditions = 1;
                filter.filterCondition = &cond;

                err = FwpmFilterAdd0(engine, &filter, nullptr, nullptr);
                if (err != ERROR_SUCCESS) {
                    break;
                }
            }

            // 3. Block sandboxed restricted token processes (tagged with S-1-5-33)
            {
                FWPM_FILTER_CONDITION0 cond{};
                cond.fieldKey = FWPM_CONDITION_ALE_USER_ID;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
                cond.conditionValue.sd = &sdBlockBlob;

                FWPM_FILTER0 filter{};
                wchar_t fname[] = L"ArcLauncher Sandbox Block Network";
                filter.displayData.name = fname;
                filter.layerKey = layerKey;
                filter.subLayerKey = sublayerKey;
                filter.weight.type = FWP_UINT64;
                filter.weight.uint64 = &wBlockSandbox;
                filter.action.type = FWP_ACTION_BLOCK;
                filter.numFilterConditions = 1;
                filter.filterCondition = &cond;

                err = FwpmFilterAdd0(engine, &filter, nullptr, nullptr);
                if (err != ERROR_SUCCESS) {
                    break;
                }
            }
        }

        if (err == ERROR_SUCCESS) {
            err = FwpmTransactionCommit0(engine);
        } else {
            FwpmTransactionAbort0(engine);
        }

        LocalFree(sdPermit);
        LocalFree(sdBlock);

        if (err != ERROR_SUCCESS) {
            close();
            logErr(errHandle, "[Sandbox] WFP filter installation failed (0x%08lX)\n", err);
            return false;
        }

        return true;
    }
};

// --- Non-elevated UAC proxy ---

int runElevatedProxy(const LaunchSpec& initialSpec)
{
    LaunchSpec spec = initialSpec;
    const DWORD pid = GetCurrentProcessId();
    const ULONGLONG tick = GetTickCount64();
    std::wstring suffix = std::to_wstring(pid) + L"_" + std::to_wstring(tick);

    spec.parentPid = pid;
    spec.stdinPipe = L"\\\\.\\pipe\\arclauncher_sb_in_" + suffix;
    spec.stdoutPipe = L"\\\\.\\pipe\\arclauncher_sb_out_" + suffix;
    spec.stderrPipe = L"\\\\.\\pipe\\arclauncher_sb_err_" + suffix;
    spec.envBlock = captureCurrentEnvironment();

    wchar_t cwdBuf[32768];
    DWORD cwdLen = GetCurrentDirectoryW(static_cast<DWORD>(std::size(cwdBuf)), cwdBuf);
    if (cwdLen > 0 && cwdLen < std::size(cwdBuf)) {
        spec.cwd.assign(cwdBuf, cwdLen);
    }

    wchar_t tempDir[MAX_PATH];
    DWORD tempLen = GetTempPathW(MAX_PATH, tempDir);
    if (tempLen == 0 || tempLen >= MAX_PATH) {
        logErr(nullptr, "[Sandbox] GetTempPathW failed (%lu)\n", GetLastError());
        return 1;
    }
    std::wstring launchFile = std::wstring(tempDir) + L"arclauncher_sb_" + suffix + L".bin";

    if (!saveLaunchSpec(launchFile, spec)) {
        logErr(nullptr, "[Sandbox] Failed to write sandbox launch spec file (%lu)\n", GetLastError());
        return 1;
    }

    HANDLE inPipe = createForwardPipe(spec.stdinPipe, PIPE_ACCESS_OUTBOUND);
    HANDLE outPipe = createForwardPipe(spec.stdoutPipe, PIPE_ACCESS_INBOUND);
    HANDLE errPipe = createForwardPipe(spec.stderrPipe, PIPE_ACCESS_INBOUND);
    if (inPipe == INVALID_HANDLE_VALUE || outPipe == INVALID_HANDLE_VALUE || errPipe == INVALID_HANDLE_VALUE) {
        if (inPipe != INVALID_HANDLE_VALUE)
            CloseHandle(inPipe);
        if (outPipe != INVALID_HANDLE_VALUE)
            CloseHandle(outPipe);
        if (errPipe != INVALID_HANDLE_VALUE)
            CloseHandle(errPipe);
        DeleteFileW(launchFile.c_str());
        logErr(nullptr, "[Sandbox] Failed to create stdio forwarding pipes (%lu)\n", GetLastError());
        return 1;
    }

    HANDLE stdIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE stdOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE stdErr = GetStdHandle(STD_ERROR_HANDLE);
    std::thread inThread(pipeWriterLoop, inPipe, stdIn);
    std::thread outThread(pipeReaderLoop, outPipe, stdOut);
    std::thread errThread(pipeReaderLoop, errPipe, stdErr);

    auto stopThreads = [&]() {
        unblockPipeIfWaiting(spec.stdinPipe, GENERIC_READ);
        unblockPipeIfWaiting(spec.stdoutPipe, GENERIC_WRITE);
        unblockPipeIfWaiting(spec.stderrPipe, GENERIC_WRITE);
        // If inThread is blocked in ReadFile(stdIn), detach it because the process is about to exit
        if (inThread.joinable()) {
            inThread.detach();
        }
        if (outThread.joinable()) {
            outThread.join();
        }
        if (errThread.joinable()) {
            errThread.join();
        }
        CloseHandle(inPipe);
        CloseHandle(outPipe);
        CloseHandle(errPipe);
    };

    wchar_t selfPath[32768];
    DWORD selfLen = GetModuleFileNameW(nullptr, selfPath, static_cast<DWORD>(std::size(selfPath)));
    if (selfLen == 0 || selfLen >= std::size(selfPath)) {
        stopThreads();
        DeleteFileW(launchFile.c_str());
        logErr(nullptr, "[Sandbox] GetModuleFileNameW failed (%lu)\n", GetLastError());
        return 1;
    }

    std::wstring params = L"--launch-file " + quoteWindowsArg(launchFile);

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"runas";
    sei.lpFile = selfPath;
    sei.lpParameters = params.c_str();
    sei.lpDirectory = spec.cwd.empty() ? nullptr : spec.cwd.c_str();
    sei.nShow = SW_HIDE;

    if (!ShellExecuteExW(&sei) || !sei.hProcess) {
        DWORD err = GetLastError();
        DeleteFileW(launchFile.c_str());
        stopThreads();
        if (err == ERROR_CANCELLED) {
            logErr(nullptr, "[Sandbox] Administrator elevation (UAC) was cancelled by the user.\n");
        } else {
            logErr(nullptr, "[Sandbox] Failed to elevate sandbox helper (%lu)\n", err);
        }
        return 1;
    }

    WaitForSingleObject(sei.hProcess, INFINITE);

    DWORD exitCode = 1;
    GetExitCodeProcess(sei.hProcess, &exitCode);
    CloseHandle(sei.hProcess);

    stopThreads();
    DeleteFileW(launchFile.c_str());

    return static_cast<int>(exitCode);
}

// --- Direct / elevated sandbox execution ---

int runSandboxedChild(const LaunchSpec& spec)
{
    HANDLE hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE hStdErr = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE hStdIn = GetStdHandle(STD_INPUT_HANDLE);
    bool ownInPipe = false;
    bool ownOutPipe = false;
    bool ownErrPipe = false;

    SECURITY_ATTRIBUTES inheritSa{};
    inheritSa.nLength = sizeof(inheritSa);
    inheritSa.bInheritHandle = TRUE;

    if (!spec.stdinPipe.empty()) {
        HANDLE h = CreateFileW(spec.stdinPipe.c_str(), GENERIC_READ, 0, &inheritSa, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            hStdIn = h;
            ownInPipe = true;
        }
    }
    if (!spec.stdoutPipe.empty()) {
        HANDLE h = CreateFileW(spec.stdoutPipe.c_str(), GENERIC_WRITE, 0, &inheritSa, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            hStdOut = h;
            ownOutPipe = true;
        }
    }
    if (!spec.stderrPipe.empty()) {
        HANDLE h = CreateFileW(spec.stderrPipe.c_str(), GENERIC_WRITE, 0, &inheritSa, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            hStdErr = h;
            ownErrPipe = true;
        }
    }

    auto cleanupPipes = [&]() {
        if (ownInPipe && hStdIn && hStdIn != INVALID_HANDLE_VALUE) {
            CloseHandle(hStdIn);
            hStdIn = INVALID_HANDLE_VALUE;
        }
        if (ownOutPipe && hStdOut && hStdOut != INVALID_HANDLE_VALUE) {
            CloseHandle(hStdOut);
            hStdOut = INVALID_HANDLE_VALUE;
        }
        if (ownErrPipe && hStdErr && hStdErr != INVALID_HANDLE_VALUE) {
            CloseHandle(hStdErr);
            hStdErr = INVALID_HANDLE_VALUE;
        }
    };

    HANDLE currentToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                          &currentToken)) {
        logErr(hStdErr, "[Sandbox] OpenProcessToken failed (%lu)\n", GetLastError());
        cleanupPipes();
        return 1;
    }

    std::vector<BYTE> userSid;
    if (!getTokenUserSid(currentToken, userSid)) {
        CloseHandle(currentToken);
        logErr(hStdErr, "[Sandbox] Failed to query TokenUser (%lu)\n", GetLastError());
        cleanupPipes();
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
        cleanupPipes();
        return 1;
    }
    worldSid.resize(worldSidLen);

    std::vector<BYTE> usersSid(SECURITY_MAX_SID_SIZE);
    DWORD usersSidLen = static_cast<DWORD>(usersSid.size());
    if (!CreateWellKnownSid(WinBuiltinUsersSid, nullptr, usersSid.data(), &usersSidLen)) {
        CloseHandle(currentToken);
        logErr(hStdErr, "[Sandbox] CreateWellKnownSid(Users) failed (%lu)\n", GetLastError());
        cleanupPipes();
        return 1;
    }
    usersSid.resize(usersSidLen);

    std::vector<BYTE> restrictedSid(SECURITY_MAX_SID_SIZE);
    DWORD restrictedSidLen = static_cast<DWORD>(restrictedSid.size());
    if (!CreateWellKnownSid(WinRestrictedCodeSid, nullptr, restrictedSid.data(), &restrictedSidLen)) {
        CloseHandle(currentToken);
        logErr(hStdErr, "[Sandbox] CreateWellKnownSid(Restricted) failed (%lu)\n", GetLastError());
        cleanupPipes();
        return 1;
    }
    restrictedSid.resize(restrictedSidLen);

    std::vector<BYTE> writeRestrictedSid(SECURITY_MAX_SID_SIZE);
    DWORD writeRestrictedSidLen = static_cast<DWORD>(writeRestrictedSid.size());
    if (spec.blockNetwork) {
        if (!CreateWellKnownSid(WinWriteRestrictedCodeSid, nullptr, writeRestrictedSid.data(), &writeRestrictedSidLen)) {
            CloseHandle(currentToken);
            logErr(hStdErr, "[Sandbox] CreateWellKnownSid(WriteRestricted) failed (%lu)\n", GetLastError());
            cleanupPipes();
            return 1;
        }
        writeRestrictedSid.resize(writeRestrictedSidLen);
    }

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
    if (spec.blockNetwork) {
        // Tag this token (and all its child processes) with S-1-5-33 for WFP network blocking
        sidsToRestrict.push_back({ writeRestrictedSid.data(), 0 });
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
        cleanupPipes();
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

    // Install kernel-level WFP network blocking before starting the child process
    WfpNetworkBlocker wfp;
    if (spec.blockNetwork) {
        if (!wfp.install(userSid.data(), hStdErr)) {
            CloseHandle(restrictedToken);
            logErr(hStdErr, "[Sandbox] Refusing to launch without network blocking.\n");
            cleanupPipes();
            return 1;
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
    if (!CreateProcessAsUserW(restrictedToken,
                              spec.executable.c_str(),
                              cmdBuf.data(),
                              nullptr,
                              nullptr,
                              TRUE,
                              creationFlags,
                              envPtr,
                              cwdPtr,
                              &si,
                              &pi)) {
        DWORD err = GetLastError();
        CloseHandle(restrictedToken);
        logErr(hStdErr, "[Sandbox] CreateProcessAsUserW failed (%lu)\n", err);
        cleanupPipes();
        return 1;
    }
    CloseHandle(restrictedToken);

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
            // Non-elevated proxy (or Arc Launcher) exited/was killed -> terminate sandboxed game immediately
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
    wfp.close();
    cleanupPipes();

    return static_cast<int>(exitCode);
}

}  // namespace

int wmain(int argc, wchar_t* argv[])
{
    // Elevated worker mode: load launch spec from file and delete it immediately
    if (argc >= 3 && std::wstring(argv[1]) == L"--launch-file") {
        std::wstring launchFile = argv[2];
        LaunchSpec spec;
        bool loaded = loadLaunchSpec(launchFile, spec);
        DeleteFileW(launchFile.c_str());
        if (!loaded) {
            logErr(nullptr, "[Sandbox] Failed to read launch spec file.\n");
            return 1;
        }
        return runSandboxedChild(spec);
    }

    LaunchSpec spec;
    bool noElevate = false;
    int idx = 1;
    while (idx < argc) {
        std::wstring arg = argv[idx];
        if (arg == L"--") {
            ++idx;
            break;
        } else if (arg == L"--block-network") {
            spec.blockNetwork = true;
            ++idx;
        } else if (arg == L"--no-elevate") {
            noElevate = true;
            ++idx;
        } else {
            break;
        }
    }

    if (idx >= argc) {
        logErr(nullptr, "[Sandbox] Usage: arclauncher_sandbox.exe [--block-network] [--no-elevate] -- <executable> [args...]\n");
        return 1;
    }

    spec.executable = argv[idx];
    for (int i = idx + 1; i < argc; ++i) {
        spec.args.emplace_back(argv[i]);
    }

    if (!isProcessElevated() && !noElevate) {
        return runElevatedProxy(spec);
    }

    return runSandboxedChild(spec);
}
