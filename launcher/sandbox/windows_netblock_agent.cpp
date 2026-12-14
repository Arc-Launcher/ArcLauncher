// SPDX-License-Identifier: GPL-3.0-only
/*
 *  Arc Launcher - Windows non-admin JVM network blocker agent
 *
 *  Loaded by the JVM via -agentpath:arclauncher_netblock.dll when an instance
 *  has sandboxing enabled with network access disabled. Patches Winsock IAT
 *  entries in all loaded and subsequently loaded modules (via
 *  LdrRegisterDllNotification) so external network connections and DNS lookups
 *  fail with WSAEACCES while loopback (127.0.0.1 / ::1) remains allowed for
 *  Java NIO internal selectors. Requires no administrator privileges or UAC.
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <psapi.h>

#include <cctype>
#include <cstring>
#include <cwctype>
#include <mutex>
#include <vector>

namespace {

// Minimal undocumented-header structs for the documented LdrRegisterDllNotification API
struct UNICODE_STRING_MIN {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct LDR_DLL_LOADED_NOTIFICATION_DATA_MIN {
    ULONG Flags;
    const UNICODE_STRING_MIN* FullDllName;
    const UNICODE_STRING_MIN* BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
};

union LDR_DLL_NOTIFICATION_DATA_MIN {
    LDR_DLL_LOADED_NOTIFICATION_DATA_MIN Loaded;
    LDR_DLL_LOADED_NOTIFICATION_DATA_MIN Unloaded;
};

using PLDR_DLL_NOTIFICATION_FUNCTION_MIN =
    VOID(CALLBACK*)(ULONG NotificationReason, const LDR_DLL_NOTIFICATION_DATA_MIN* NotificationData, PVOID Context);

using LdrRegisterDllNotificationFn = LONG(NTAPI*)(ULONG Flags,
                                                  PLDR_DLL_NOTIFICATION_FUNCTION_MIN NotificationFunction,
                                                  PVOID Context,
                                                  PVOID* Cookie);

constexpr ULONG kLdrDllNotificationReasonLoaded = 1;

HMODULE g_selfModule = nullptr;
HMODULE g_ws2Module = nullptr;
std::mutex g_patchMutex;
PVOID g_ldrCookie = nullptr;

// Original function pointers
using ConnectFn = int(WSAAPI*)(SOCKET, const sockaddr*, int);
using WSAConnectFn = int(WSAAPI*)(SOCKET, const sockaddr*, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
using WSAConnectByNameAFn = BOOL(PASCAL*)(SOCKET, LPCSTR, LPCSTR, LPDWORD, LPSOCKADDR, LPDWORD, LPSOCKADDR, const timeval*, LPWSAOVERLAPPED);
using WSAConnectByNameWFn = BOOL(PASCAL*)(SOCKET, LPWSTR, LPWSTR, LPDWORD, LPSOCKADDR, LPDWORD, LPSOCKADDR, const timeval*, LPWSAOVERLAPPED);
using WSAConnectByListFn = BOOL(PASCAL*)(SOCKET, PSOCKET_ADDRESS_LIST, LPDWORD, LPSOCKADDR, LPDWORD, LPSOCKADDR, const timeval*, LPWSAOVERLAPPED);
using SendToFn = int(WSAAPI*)(SOCKET, const char*, int, int, const sockaddr*, int);
using WSASendToFn = int(WSAAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const sockaddr*, int, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
using GetAddrInfoAFn = INT(WSAAPI*)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
using GetAddrInfoWFn = INT(WSAAPI*)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*);
using GetAddrInfoExWFn = INT(WSAAPI*)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW*, PADDRINFOEXW*, timeval*, LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE);
using GetHostByNameFn = hostent*(WSAAPI*)(const char*);
using WSAIoctlFn = int(WSAAPI*)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
using GetProcAddressFn = FARPROC(WINAPI*)(HMODULE, LPCSTR);

ConnectFn g_origConnect = nullptr;
WSAConnectFn g_origWSAConnect = nullptr;
WSAConnectByNameAFn g_origWSAConnectByNameA = nullptr;
WSAConnectByNameWFn g_origWSAConnectByNameW = nullptr;
WSAConnectByListFn g_origWSAConnectByList = nullptr;
SendToFn g_origSendTo = nullptr;
WSASendToFn g_origWSASendTo = nullptr;
GetAddrInfoAFn g_origGetAddrInfoA = nullptr;
GetAddrInfoWFn g_origGetAddrInfoW = nullptr;
GetAddrInfoExWFn g_origGetAddrInfoExW = nullptr;
GetHostByNameFn g_origGetHostByName = nullptr;
WSAIoctlFn g_origWSAIoctl = nullptr;
LPFN_CONNECTEX g_origConnectEx = nullptr;
GetProcAddressFn g_origGetProcAddress = nullptr;

bool isLoopbackSockaddr(const sockaddr* addr, int addrLen)
{
    if (!addr || addrLen < static_cast<int>(sizeof(ADDRESS_FAMILY))) {
        return false;
    }
    if (addr->sa_family == AF_INET) {
        if (addrLen < static_cast<int>(sizeof(sockaddr_in))) {
            return false;
        }
        const auto* sin = reinterpret_cast<const sockaddr_in*>(addr);
        const unsigned long hostOrder = ntohl(sin->sin_addr.s_addr);
        return (hostOrder >> 24) == 127u;
    }
    if (addr->sa_family == AF_INET6) {
        if (addrLen < static_cast<int>(sizeof(sockaddr_in6))) {
            return false;
        }
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(addr);
        if (IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr)) {
            return true;
        }
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            // Last 4 bytes are the IPv4 address; byte 12 is the first octet
            return sin6->sin6_addr.u.Byte[12] == 127;
        }
        return false;
    }
#ifdef AF_UNIX
    if (addr->sa_family == AF_UNIX) {
        return true;
    }
#endif
    return false;
}

bool equalsIgnoreCaseA(const char* a, const char* b)
{
    while (*a && *b) {
        if (std::tolower(static_cast<unsigned char>(*a)) != std::tolower(static_cast<unsigned char>(*b))) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

bool equalsIgnoreCaseW(const wchar_t* a, const wchar_t* b)
{
    while (*a && *b) {
        if (std::towlower(*a) != std::towlower(*b)) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == L'\0' && *b == L'\0';
}

bool isLoopbackHostA(const char* host)
{
    if (!host || *host == '\0') {
        return true;  // NULL / empty is used for local bind/loopback resolution
    }
    if (equalsIgnoreCaseA(host, "localhost") || std::strcmp(host, "::1") == 0 || std::strcmp(host, "[::1]") == 0) {
        return true;
    }
    return std::strncmp(host, "127.", 4) == 0;
}

bool isLoopbackHostW(const wchar_t* host)
{
    if (!host || *host == L'\0') {
        return true;
    }
    if (equalsIgnoreCaseW(host, L"localhost") || std::wcscmp(host, L"::1") == 0 || std::wcscmp(host, L"[::1]") == 0) {
        return true;
    }
    return std::wcsncmp(host, L"127.", 4) == 0;
}

// --- Hook implementations ---

int WSAAPI hookedConnect(SOCKET s, const sockaddr* name, int namelen)
{
    if (!isLoopbackSockaddr(name, namelen)) {
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return g_origConnect(s, name, namelen);
}

int WSAAPI hookedWSAConnect(SOCKET s, const sockaddr* name, int namelen, LPWSABUF lpCallerData, LPWSABUF lpCalleeData, LPQOS lpSQOS, LPQOS lpGQOS)
{
    if (!isLoopbackSockaddr(name, namelen)) {
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return g_origWSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
}

BOOL PASCAL hookedWSAConnectByNameA(SOCKET s,
                                    LPCSTR nodename,
                                    LPCSTR servicename,
                                    LPDWORD LocalAddressLength,
                                    LPSOCKADDR LocalAddress,
                                    LPDWORD RemoteAddressLength,
                                    LPSOCKADDR RemoteAddress,
                                    const timeval* timeout,
                                    LPWSAOVERLAPPED Reserved)
{
    if (!isLoopbackHostA(nodename)) {
        WSASetLastError(WSAEACCES);
        return FALSE;
    }
    return g_origWSAConnectByNameA(s, nodename, servicename, LocalAddressLength, LocalAddress, RemoteAddressLength, RemoteAddress, timeout, Reserved);
}

BOOL PASCAL hookedWSAConnectByNameW(SOCKET s,
                                    LPWSTR nodename,
                                    LPWSTR servicename,
                                    LPDWORD LocalAddressLength,
                                    LPSOCKADDR LocalAddress,
                                    LPDWORD RemoteAddressLength,
                                    LPSOCKADDR RemoteAddress,
                                    const timeval* timeout,
                                    LPWSAOVERLAPPED Reserved)
{
    if (!isLoopbackHostW(nodename)) {
        WSASetLastError(WSAEACCES);
        return FALSE;
    }
    return g_origWSAConnectByNameW(s, nodename, servicename, LocalAddressLength, LocalAddress, RemoteAddressLength, RemoteAddress, timeout, Reserved);
}

BOOL PASCAL hookedWSAConnectByList(SOCKET,
                                   PSOCKET_ADDRESS_LIST,
                                   LPDWORD,
                                   LPSOCKADDR,
                                   LPDWORD,
                                   LPSOCKADDR,
                                   const timeval*,
                                   LPWSAOVERLAPPED)
{
    WSASetLastError(WSAEACCES);
    return FALSE;
}

int WSAAPI hookedSendTo(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int tolen)
{
    if (to && !isLoopbackSockaddr(to, tolen)) {
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return g_origSendTo(s, buf, len, flags, to, tolen);
}

int WSAAPI hookedWSASendTo(SOCKET s,
                           LPWSABUF lpBuffers,
                           DWORD dwBufferCount,
                           LPDWORD lpNumberOfBytesSent,
                           DWORD dwFlags,
                           const sockaddr* lpTo,
                           int iToLen,
                           LPWSAOVERLAPPED lpOverlapped,
                           LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    if (lpTo && !isLoopbackSockaddr(lpTo, iToLen)) {
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return g_origWSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpTo, iToLen, lpOverlapped, lpCompletionRoutine);
}

INT WSAAPI hookedGetAddrInfoA(PCSTR pNodeName, PCSTR pServiceName, const ADDRINFOA* pHints, PADDRINFOA* ppResult)
{
    if (!isLoopbackHostA(pNodeName)) {
        WSASetLastError(WSAEACCES);
        return WSAEACCES;
    }
    return g_origGetAddrInfoA(pNodeName, pServiceName, pHints, ppResult);
}

INT WSAAPI hookedGetAddrInfoW(PCWSTR pNodeName, PCWSTR pServiceName, const ADDRINFOW* pHints, PADDRINFOW* ppResult)
{
    if (!isLoopbackHostW(pNodeName)) {
        WSASetLastError(WSAEACCES);
        return WSAEACCES;
    }
    return g_origGetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
}

INT WSAAPI hookedGetAddrInfoExW(PCWSTR pName,
                                PCWSTR pServiceName,
                                DWORD dwNameSpace,
                                LPGUID lpNspId,
                                const ADDRINFOEXW* hints,
                                PADDRINFOEXW* ppResult,
                                timeval* timeout,
                                LPOVERLAPPED lpOverlapped,
                                LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine,
                                LPHANDLE lpHandle)
{
    if (!isLoopbackHostW(pName)) {
        WSASetLastError(WSAEACCES);
        return WSAEACCES;
    }
    return g_origGetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, hints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpHandle);
}

hostent* WSAAPI hookedGetHostByName(const char* name)
{
    if (!isLoopbackHostA(name)) {
        WSASetLastError(WSAEACCES);
        return nullptr;
    }
    return g_origGetHostByName(name);
}

BOOL PASCAL hookedConnectEx(SOCKET s,
                            const sockaddr* name,
                            int namelen,
                            PVOID lpSendBuffer,
                            DWORD dwSendDataLength,
                            LPDWORD lpdwBytesSent,
                            LPOVERLAPPED lpOverlapped)
{
    if (!isLoopbackSockaddr(name, namelen)) {
        WSASetLastError(WSAEACCES);
        return FALSE;
    }
    return g_origConnectEx ? g_origConnectEx(s, name, namelen, lpSendBuffer, dwSendDataLength, lpdwBytesSent, lpOverlapped) : FALSE;
}

int WSAAPI hookedWSAIoctl(SOCKET s,
                         DWORD dwIoControlCode,
                         LPVOID lpvInBuffer,
                         DWORD cbInBuffer,
                         LPVOID lpvOutBuffer,
                         DWORD cbOutBuffer,
                         LPDWORD lpcbBytesReturned,
                         LPWSAOVERLAPPED lpOverlapped,
                         LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    int res = g_origWSAIoctl(s, dwIoControlCode, lpvInBuffer, cbInBuffer, lpvOutBuffer, cbOutBuffer, lpcbBytesReturned, lpOverlapped, lpCompletionRoutine);
    if (res == 0 && dwIoControlCode == SIO_GET_EXTENSION_FUNCTION_POINTER && lpvInBuffer && cbInBuffer == sizeof(GUID) && lpvOutBuffer
        && cbOutBuffer >= sizeof(LPFN_CONNECTEX)) {
        constexpr GUID kConnectExGuid = WSAID_CONNECTEX;
        if (std::memcmp(lpvInBuffer, &kConnectExGuid, sizeof(GUID)) == 0) {
            auto* fnOut = reinterpret_cast<LPFN_CONNECTEX*>(lpvOutBuffer);
            if (*fnOut && *fnOut != &hookedConnectEx) {
                g_origConnectEx = *fnOut;
                *fnOut = &hookedConnectEx;
            }
        }
    }
    return res;
}

struct HookEntry {
    void* original;
    void* replacement;
};

std::vector<HookEntry> g_hooks;

FARPROC WINAPI hookedGetProcAddress(HMODULE hModule, LPCSTR lpProcName)
{
    FARPROC proc = g_origGetProcAddress(hModule, lpProcName);
    if (!proc) {
        return nullptr;
    }
    for (const auto& entry : g_hooks) {
        if (reinterpret_cast<void*>(proc) == entry.original) {
            return reinterpret_cast<FARPROC>(entry.replacement);
        }
    }
    return proc;
}

void patchModuleIat(HMODULE mod)
{
    if (!mod || mod == g_selfModule || mod == g_ws2Module) {
        return;
    }

    auto* base = reinterpret_cast<BYTE*>(mod);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return;
    }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return;
    }

    const auto& importDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (importDir.VirtualAddress == 0 || importDir.Size == 0) {
        return;
    }

    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + importDir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        if (desc->FirstThunk == 0) {
            continue;
        }
        auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->FirstThunk);
        for (; thunk->u1.Function != 0; ++thunk) {
            void* current = reinterpret_cast<void*>(thunk->u1.Function);
            void* replacement = nullptr;
            for (const auto& entry : g_hooks) {
                if (current == entry.original) {
                    replacement = entry.replacement;
                    break;
                }
            }
            if (!replacement && current == reinterpret_cast<void*>(g_origGetProcAddress)) {
                replacement = reinterpret_cast<void*>(&hookedGetProcAddress);
            }
            if (replacement && replacement != current) {
                DWORD oldProtect = 0;
                if (VirtualProtect(&thunk->u1.Function, sizeof(thunk->u1.Function), PAGE_READWRITE, &oldProtect)) {
                    thunk->u1.Function = reinterpret_cast<ULONG_PTR>(replacement);
                    VirtualProtect(&thunk->u1.Function, sizeof(thunk->u1.Function), oldProtect, &oldProtect);
                }
            }
        }
    }
}

VOID CALLBACK onDllNotification(ULONG reason, const LDR_DLL_NOTIFICATION_DATA_MIN* data, PVOID)
{
    if (reason == kLdrDllNotificationReasonLoaded && data && data->Loaded.DllBase) {
        std::lock_guard<std::mutex> lock(g_patchMutex);
        patchModuleIat(static_cast<HMODULE>(data->Loaded.DllBase));
    }
}

void installHooks()
{
    std::lock_guard<std::mutex> lock(g_patchMutex);
    if (!g_hooks.empty()) {
        return;
    }

    g_ws2Module = LoadLibraryW(L"ws2_32.dll");
    if (!g_ws2Module) {
        return;
    }

    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    if (hKernel32) {
        g_origGetProcAddress = reinterpret_cast<GetProcAddressFn>(GetProcAddress(hKernel32, "GetProcAddress"));
    }

    auto addHook = [](const char* name, auto& origOut, auto* hookFn) {
        FARPROC p = GetProcAddress(g_ws2Module, name);
        if (p) {
            origOut = reinterpret_cast<std::remove_reference_t<decltype(origOut)>>(p);
            g_hooks.push_back({ reinterpret_cast<void*>(p), reinterpret_cast<void*>(hookFn) });
        }
    };

    addHook("connect", g_origConnect, &hookedConnect);
    addHook("WSAConnect", g_origWSAConnect, &hookedWSAConnect);
    addHook("WSAConnectByNameA", g_origWSAConnectByNameA, &hookedWSAConnectByNameA);
    addHook("WSAConnectByNameW", g_origWSAConnectByNameW, &hookedWSAConnectByNameW);
    addHook("WSAConnectByList", g_origWSAConnectByList, &hookedWSAConnectByList);
    addHook("sendto", g_origSendTo, &hookedSendTo);
    addHook("WSASendTo", g_origWSASendTo, &hookedWSASendTo);
    addHook("getaddrinfo", g_origGetAddrInfoA, &hookedGetAddrInfoA);
    addHook("GetAddrInfoW", g_origGetAddrInfoW, &hookedGetAddrInfoW);
    addHook("GetAddrInfoExW", g_origGetAddrInfoExW, &hookedGetAddrInfoExW);
    addHook("gethostbyname", g_origGetHostByName, &hookedGetHostByName);
    addHook("WSAIoctl", g_origWSAIoctl, &hookedWSAIoctl);

    // Patch all modules already loaded in this process
    DWORD needed = 0;
    std::vector<HMODULE> mods(256);
    if (EnumProcessModules(GetCurrentProcess(), mods.data(), static_cast<DWORD>(mods.size() * sizeof(HMODULE)), &needed)) {
        size_t count = needed / sizeof(HMODULE);
        if (count > mods.size()) {
            mods.resize(count);
            if (EnumProcessModules(GetCurrentProcess(), mods.data(), static_cast<DWORD>(mods.size() * sizeof(HMODULE)), &needed)) {
                count = needed / sizeof(HMODULE);
            } else {
                count = 0;
            }
        }
        for (size_t i = 0; i < count; ++i) {
            patchModuleIat(mods[i]);
        }
    }

    // Automatically patch every DLL loaded later (including net.dll, nio.dll, mod natives)
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (hNtdll) {
        auto registerFn = reinterpret_cast<LdrRegisterDllNotificationFn>(GetProcAddress(hNtdll, "LdrRegisterDllNotification"));
        if (registerFn) {
            registerFn(0, &onDllNotification, nullptr, &g_ldrCookie);
        }
    }
}

}  // namespace

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID)
{
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_selfModule = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}

extern "C" __declspec(dllexport) int Agent_OnLoad(void*, char*, void*)
{
    installHooks();
    return 0;  // JNI_OK
}
