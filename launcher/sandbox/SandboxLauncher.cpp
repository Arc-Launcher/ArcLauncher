// SPDX-License-Identifier: GPL-3.0-only
/*
 *  Prism Launcher - Minecraft Launcher
 *  Copyright (C) 2026 Prism Launcher Contributors
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, version 3.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "SandboxLauncher.h"
#include "SandboxPathRules.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSet>
#include <QStandardPaths>
#include <QTemporaryFile>
#include <QTextStream>

#include "FileSystem.h"
#include "LoggedProcess.h"

#ifdef Q_OS_WIN
#include <windows.h>
#include <aclapi.h>
#include <objbase.h>
#include <sddl.h>
#include <vector>
#endif

namespace Sandbox {

namespace {

enum class GrantMode {
    Traverse,
    Read,
    Write,
};

QString jreRootFromJavaExecutable(const QString& javaPath)
{
    QFileInfo info(javaPath);
    QString canonical = info.canonicalFilePath();
    QDir dir(canonical.isEmpty() ? info.absolutePath() : QFileInfo(canonical).absolutePath());
    if (dir.dirName().compare("bin", Qt::CaseInsensitive) == 0) {
        dir.cdUp();
    }
    return dir.absolutePath();
}

void collectValidatedPaths(const SandboxConfig& config,
                           QStringList& readOnlyPaths,
                           QStringList& readWritePaths,
                           QStringList& logMessages)
{
    PathRules rules;

    // Built-in required read-only paths
    const QString jreRoot = jreRootFromJavaExecutable(config.javaPath);
    if (!jreRoot.isEmpty()) {
        readOnlyPaths.append(jreRoot);
    }
    if (!config.nativesPath.isEmpty()) {
        readOnlyPaths.append(config.nativesPath);
    }
    if (!config.assetsPath.isEmpty()) {
        readOnlyPaths.append(config.assetsPath);
    }
    for (const QString& cp : config.classPath) {
        if (!cp.isEmpty()) {
            QFileInfo info(cp);
            QString canonical = info.canonicalFilePath();
            readOnlyPaths.append(canonical.isEmpty() ? info.absoluteFilePath() : canonical);
        }
    }

    // Built-in required read-write paths
    if (!config.gameRoot.isEmpty()) {
        readWritePaths.append(config.gameRoot);
    }
    if (!config.assetsPath.isEmpty()) {
        QString skinsDir = FS::PathCombine(config.assetsPath, "skins");
        FS::ensureFolderPathExists(skinsDir);
        readWritePaths.append(skinsDir);
    }

    // User-configured extra read-only paths
    for (const QString& raw : config.extraReadOnlyPaths) {
        QString trimmed = raw.trimmed();
        if (trimmed.isEmpty()) {
            continue;
        }
        auto check = rules.evaluate(trimmed, false);
        if (check.decision == PathDecision::Blocked) {
            logMessages.append(QObject::tr("[Sandbox] Ignored blocked read-only path \"%1\": %2").arg(trimmed, check.reason));
            continue;
        }
        readOnlyPaths.append(trimmed);
    }

    // User-configured extra read-write paths
    for (const QString& raw : config.extraReadWritePaths) {
        QString trimmed = raw.trimmed();
        if (trimmed.isEmpty()) {
            continue;
        }
        auto check = rules.evaluate(trimmed, true);
        if (check.decision == PathDecision::Blocked) {
            logMessages.append(QObject::tr("[Sandbox] Ignored blocked read-write path \"%1\": %2").arg(trimmed, check.reason));
            continue;
        }
        if (check.decision == PathDecision::DowngradedToReadOnly) {
            logMessages.append(QObject::tr("[Sandbox] Downgraded path \"%1\" to read-only: %2").arg(trimmed, check.reason));
            readOnlyPaths.append(trimmed);
            continue;
        }
        readWritePaths.append(trimmed);
    }

    readOnlyPaths.removeDuplicates();
    readWritePaths.removeDuplicates();
}

#ifdef Q_OS_WIN

DWORD accessRightsForMode(GrantMode mode)
{
    constexpr DWORD kTraverse = FILE_GENERIC_READ | FILE_TRAVERSE;
    constexpr DWORD kRead = kTraverse | FILE_GENERIC_EXECUTE;
    constexpr DWORD kWrite = kRead | FILE_GENERIC_WRITE | DELETE;
    switch (mode) {
        case GrantMode::Traverse:
            return kTraverse;
        case GrantMode::Read:
            return kRead;
        case GrantMode::Write:
            return kWrite;
    }
    return kRead;
}

bool setFileAclForSid(PSID sid, const QString& path, GrantMode mode, QString* errorOut = nullptr, bool* accessDeniedOut = nullptr)
{
    if (accessDeniedOut) {
        *accessDeniedOut = false;
    }
    QString nativePath = QDir::toNativeSeparators(path);
    std::wstring wpath = nativePath.toStdWString();

    PACL oldAcl = nullptr;
    PSECURITY_DESCRIPTOR oldDesc = nullptr;
    DWORD err = GetNamedSecurityInfoW(wpath.c_str(),
                                      SE_FILE_OBJECT,
                                      DACL_SECURITY_INFORMATION,
                                      nullptr,
                                      nullptr,
                                      &oldAcl,
                                      nullptr,
                                      &oldDesc);
    if (err != ERROR_SUCCESS) {
        if (accessDeniedOut && err == ERROR_ACCESS_DENIED) {
            *accessDeniedOut = true;
        }
        if (errorOut) {
            *errorOut = QString("GetNamedSecurityInfoW failed (%1)").arg(err);
        }
        return false;
    }

    const bool isDir = QFileInfo(path).isDir();
    EXPLICIT_ACCESS_W ea{};
    ea.grfAccessMode = SET_ACCESS;
    ea.grfAccessPermissions = accessRightsForMode(mode);
    ea.grfInheritance = (mode == GrantMode::Traverse || !isDir) ? NO_INHERITANCE : (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE);
    ea.Trustee.MultipleTrusteeOperation = NO_MULTIPLE_TRUSTEE;
    ea.Trustee.pMultipleTrustee = nullptr;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_GROUP;
    ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sid);

    PACL newAcl = nullptr;
    err = SetEntriesInAclW(1, &ea, oldAcl, &newAcl);
    if (err != ERROR_SUCCESS || !newAcl) {
        LocalFree(oldDesc);
        if (errorOut) {
            *errorOut = QString("SetEntriesInAclW failed (%1)").arg(err);
        }
        return false;
    }

    if (mode == GrantMode::Traverse) {
        // Use SetFileSecurityW for Traverse grants so Windows does not recursively
        // propagate ACL changes across large parent folders such as C:\Users.
        BYTE sdBuf[SECURITY_DESCRIPTOR_MIN_LENGTH]{};
        auto* sd = reinterpret_cast<PSECURITY_DESCRIPTOR>(sdBuf);
        if (InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) &&
            SetSecurityDescriptorDacl(sd, TRUE, newAcl, FALSE)) {
            SECURITY_DESCRIPTOR_CONTROL oldControl = 0;
            DWORD revision = 0;
            if (GetSecurityDescriptorControl(oldDesc, &oldControl, &revision)) {
                constexpr SECURITY_DESCRIPTOR_CONTROL preserved = SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED;
                SECURITY_DESCRIPTOR_CONTROL flags = oldControl & preserved;
                if (flags & SE_DACL_AUTO_INHERITED) {
                    flags |= SE_DACL_AUTO_INHERIT_REQ;
                }
                SetSecurityDescriptorControl(sd, preserved | SE_DACL_AUTO_INHERIT_REQ, flags);
            }
            if (!SetFileSecurityW(wpath.c_str(), DACL_SECURITY_INFORMATION, sd)) {
                err = GetLastError();
            } else {
                err = ERROR_SUCCESS;
            }
        } else {
            err = GetLastError();
        }
    } else {
        err = SetNamedSecurityInfoW(const_cast<LPWSTR>(wpath.c_str()),
                                    SE_FILE_OBJECT,
                                    DACL_SECURITY_INFORMATION,
                                    nullptr,
                                    nullptr,
                                    newAcl,
                                    nullptr);
    }

    LocalFree(newAcl);
    LocalFree(oldDesc);

    if (err != ERROR_SUCCESS) {
        if (accessDeniedOut && err == ERROR_ACCESS_DENIED) {
            *accessDeniedOut = true;
        }
        if (errorOut) {
            *errorOut = QString("Setting ACL failed (%1)").arg(err);
        }
        return false;
    }
    return true;
}

QString findWindowsSandboxHelper()
{
    const QString appDir = QCoreApplication::applicationDirPath();
    const QStringList candidates = {
        FS::PathCombine(appDir, "arclauncher_sandbox.exe"),
        FS::PathCombine(appDir, "prismlauncher_sandbox.exe"),
    };
    for (const QString& candidate : candidates) {
        if (QFileInfo::exists(candidate)) {
            return candidate;
        }
    }
    return {};
}

QString findWindowsNetblockAgent()
{
    const QString appDir = QCoreApplication::applicationDirPath();
    const QStringList candidates = {
        FS::PathCombine(appDir, "arclauncher_netblock.dll"),
        FS::PathCombine(appDir, "prismlauncher_netblock.dll"),
    };
    for (const QString& candidate : candidates) {
        if (QFileInfo::exists(candidate)) {
            return candidate;
        }
    }
    return {};
}

#endif  // Q_OS_WIN

}  // namespace

struct SandboxLauncher::Impl {
#ifdef Q_OS_WIN
    PSID appContainerSid = nullptr;
    std::vector<std::vector<BYTE>> wellKnownCapSids;
    PSID* derivedGroupSids = nullptr;
    DWORD derivedGroupSidCount = 0;
    PSID* derivedCapSids = nullptr;
    DWORD derivedCapSidCount = 0;
    std::vector<SID_AND_ATTRIBUTES> capabilities;
    SECURITY_CAPABILITIES securityCapabilities{};
    std::vector<BYTE> attrListBuffer;
    LPPROC_THREAD_ATTRIBUTE_LIST attrList = nullptr;
    STARTUPINFOEXW startupInfoEx{};

    void cleanup()
    {
        if (attrList) {
            DeleteProcThreadAttributeList(attrList);
            attrList = nullptr;
        }
        if (derivedGroupSids) {
            for (DWORD i = 0; i < derivedGroupSidCount; ++i) {
                LocalFree(derivedGroupSids[i]);
            }
            LocalFree(derivedGroupSids);
            derivedGroupSids = nullptr;
            derivedGroupSidCount = 0;
        }
        if (derivedCapSids) {
            for (DWORD i = 0; i < derivedCapSidCount; ++i) {
                LocalFree(derivedCapSids[i]);
            }
            LocalFree(derivedCapSids);
            derivedCapSids = nullptr;
            derivedCapSidCount = 0;
        }
        if (appContainerSid) {
            FreeSid(appContainerSid);
            appContainerSid = nullptr;
        }
        wellKnownCapSids.clear();
        capabilities.clear();
        attrListBuffer.clear();
    }

    ~Impl() { cleanup(); }
#elif defined(Q_OS_MACOS)
    QString tempProfilePath;

    ~Impl()
    {
        if (!tempProfilePath.isEmpty()) {
            QFile::remove(tempProfilePath);
        }
    }
#endif
};

SandboxLauncher::SandboxLauncher() : m_impl(std::make_unique<Impl>()) {}
SandboxLauncher::~SandboxLauncher() = default;

bool SandboxLauncher::isAvailable(QString* reason)
{
#ifdef Q_OS_WIN
    if (!findWindowsSandboxHelper().isEmpty()) {
        return true;
    }
    if (reason) {
        *reason = QObject::tr("arclauncher_sandbox.exe was not found next to the launcher executable.");
    }
    return false;
#elif defined(Q_OS_MACOS)
    if (QFileInfo::exists("/usr/bin/sandbox-exec")) {
        return true;
    }
    if (reason) {
        *reason = QObject::tr("/usr/bin/sandbox-exec was not found on this system.");
    }
    return false;
#elif defined(Q_OS_LINUX)
    if (!QStandardPaths::findExecutable("bwrap").isEmpty()) {
        return true;
    }
    if (reason) {
        *reason = QObject::tr("Bubblewrap (bwrap) was not found in PATH. Install the 'bubblewrap' package to use sandboxing on Linux.");
    }
    return false;
#else
    if (reason) {
        *reason = QObject::tr("Sandboxing is not supported on this operating system.");
    }
    return false;
#endif
}

QString SandboxLauncher::backendName()
{
#ifdef Q_OS_WIN
    return QObject::tr("Windows Restricted Token");
#elif defined(Q_OS_MACOS)
    return QObject::tr("macOS Seatbelt");
#elif defined(Q_OS_LINUX)
    return QObject::tr("Linux Bubblewrap (bwrap)");
#else
    return QObject::tr("Unsupported");
#endif
}

QString SandboxLauncher::backendDescription()
{
#ifdef Q_OS_WIN
    return QObject::tr("Runs the game under a Windows Restricted Token with per-instance ACLs, isolated AppData/Home/Temp "
                       "folders, and optional outbound network blocking via a native JVM agent. "
                       "No administrator rights or UAC prompt are required.");
#elif defined(Q_OS_MACOS)
    return QObject::tr("Uses macOS Seatbelt (sandbox-exec) to restrict filesystem and optional network access.");
#elif defined(Q_OS_LINUX)
    return QObject::tr("Uses Bubblewrap (bwrap) user/mount/PID namespaces with isolated Home and XDG folders.");
#else
    return QObject::tr("Sandboxing is not supported on this platform.");
#endif
}

bool SandboxLauncher::prepareLaunch(const SandboxConfig& config,
                                    LoggedProcess& process,
                                    QString& executable,
                                    QStringList& args,
                                    QProcessEnvironment& env,
                                    QStringList& logMessages,
                                    QString& errorOut)
{
    QString availReason;
    if (!isAvailable(&availReason)) {
        errorOut = availReason;
        return false;
    }

    QStringList readOnlyPaths;
    QStringList readWritePaths;
    collectValidatedPaths(config, readOnlyPaths, readWritePaths, logMessages);

    env.insert("INSIDE_MODRINTH_SANDBOX", "1");
    env.insert("INSIDE_ARC_SANDBOX", "1");

#ifdef Q_OS_WIN
    Q_UNUSED(process);
    m_impl->cleanup();

    const QString helperPath = findWindowsSandboxHelper();
    if (helperPath.isEmpty()) {
        errorOut = QObject::tr("arclauncher_sandbox.exe was not found next to the launcher executable.");
        return false;
    }

    QByteArray idHash = QCryptographicHash::hash(config.instanceId.toUtf8(), QCryptographicHash::Sha1).toHex().left(16);
    QString profileName = QString("ArcLauncher.Sandbox.%1").arg(QString::fromLatin1(idHash));

    QString netblockAgentPath;
    if (!config.allowNetwork) {
        netblockAgentPath = findWindowsNetblockAgent();
        if (netblockAgentPath.isEmpty()) {
            errorOut = QObject::tr("arclauncher_netblock.dll was not found next to the launcher executable.");
            return false;
        }
        readOnlyPaths.append(netblockAgentPath);
        readOnlyPaths.removeDuplicates();
    }

    QString baseLocalAppData = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
    if (baseLocalAppData.isEmpty()) {
        baseLocalAppData = config.instanceRoot;
    }
    QString sandboxRoot = QDir::toNativeSeparators(FS::PathCombine(baseLocalAppData, "ArcLauncher", "Sandbox", QString::fromLatin1(idHash)));
    QString localState = QDir::toNativeSeparators(FS::PathCombine(sandboxRoot, "LocalState"));
    QString roamingState = QDir::toNativeSeparators(FS::PathCombine(sandboxRoot, "RoamingState"));
    QString tempState = QDir::toNativeSeparators(FS::PathCombine(sandboxRoot, "TempState"));
    QString sandboxHome = QDir::toNativeSeparators(FS::PathCombine(localState, "Home"));
    for (const QString& dir : { sandboxRoot, localState, roamingState, tempState, sandboxHome }) {
        FS::ensureFolderPathExists(dir);
    }
    readWritePaths.append(sandboxRoot);
    readWritePaths.removeDuplicates();

    env.insert("APPDATA", roamingState);
    env.insert("LOCALAPPDATA", localState);
    env.insert("HOME", sandboxHome);
    env.insert("USERPROFILE", sandboxHome);
    if (sandboxHome.size() >= 2 && sandboxHome[1] == QLatin1Char(':')) {
        env.insert("HOMEDRIVE", sandboxHome.left(2));
        env.insert("HOMEPATH", sandboxHome.mid(2));
    } else {
        env.insert("HOMEPATH", sandboxHome);
        env.insert("HOMEDRIVE", QString());
    }
    env.insert("TEMP", tempState);
    env.insert("TMP", tempState);
    args.prepend("-Duser.home=" + sandboxHome);
    if (!netblockAgentPath.isEmpty()) {
        args.prepend("-agentpath:" + QDir::toNativeSeparators(netblockAgentPath));
    }

    std::vector<BYTE> restrictedSidBuf(SECURITY_MAX_SID_SIZE);
    DWORD restrictedSidLen = static_cast<DWORD>(restrictedSidBuf.size());
    if (!CreateWellKnownSid(WinRestrictedCodeSid, nullptr, restrictedSidBuf.data(), &restrictedSidLen)) {
        errorOut = QObject::tr("CreateWellKnownSid(WinRestrictedCodeSid) failed (%1).").arg(GetLastError());
        return false;
    }
    PSID restrictedSid = restrictedSidBuf.data();

    // Collect ancestor traverse directories for all allowed paths (including parent dir of files)
    QSet<QString> traverseDirs;
    auto addAncestors = [&traverseDirs](const QString& path) {
        QFileInfo info(path);
        QDir dir = info.isDir() ? QDir(info.absoluteFilePath()) : info.dir();
        if (!info.isDir() && !dir.isRoot()) {
            traverseDirs.insert(dir.absolutePath());
        }
        while (dir.cdUp()) {
            if (dir.isRoot()) {
                break;
            }
            traverseDirs.insert(dir.absolutePath());
        }
    };

    for (const QString& p : readOnlyPaths) {
        if (QFileInfo::exists(p)) {
            addAncestors(p);
        }
    }
    for (const QString& p : readWritePaths) {
        if (QFileInfo::exists(p)) {
            addAncestors(p);
        }
    }

    // Grant the RESTRICTED SID Traverse on ancestors, Read on read-only paths,
    // and Write on read-write paths.
    for (const QString& p : traverseDirs) {
        QString aclErr;
        bool accessDenied = false;
        if (!setFileAclForSid(restrictedSid, p, GrantMode::Traverse, &aclErr, &accessDenied) && !accessDenied) {
            logMessages.append(QObject::tr("[Sandbox] Warning: could not grant traverse on \"%1\": %2").arg(p, aclErr));
        }
    }
    for (const QString& p : readOnlyPaths) {
        if (!QFileInfo::exists(p)) {
            continue;
        }
        QString aclErr;
        bool accessDenied = false;
        if (!setFileAclForSid(restrictedSid, p, GrantMode::Read, &aclErr, &accessDenied) && !accessDenied) {
            logMessages.append(QObject::tr("[Sandbox] Warning: could not grant read access on \"%1\": %2").arg(p, aclErr));
        }
    }
    for (const QString& p : readWritePaths) {
        if (!QFileInfo::exists(p)) {
            continue;
        }
        QString aclErr;
        bool accessDenied = false;
        if (!setFileAclForSid(restrictedSid, p, GrantMode::Write, &aclErr, &accessDenied) && !accessDenied) {
            logMessages.append(QObject::tr("[Sandbox] Warning: could not grant write access on \"%1\": %2").arg(p, aclErr));
        }
    }

    QStringList wrappedArgs;
    wrappedArgs << "--" << executable << args;
    executable = helperPath;
    args = wrappedArgs;

    logMessages.append(QObject::tr("[Sandbox] Enabled Windows sandbox (%1) [Network: %2]")
                           .arg(profileName,
                                config.allowNetwork ? QObject::tr("allowed")
                                                    : QObject::tr("blocked by agent")));
    return true;

#elif defined(Q_OS_LINUX)
    const QString bwrap = QStandardPaths::findExecutable("bwrap");
    if (bwrap.isEmpty()) {
        errorOut = QObject::tr("Bubblewrap (bwrap) was not found in PATH.");
        return false;
    }

    const QString sandboxRoot = FS::PathCombine(config.instanceRoot, ".sandbox");
    const QString sandboxHome = FS::PathCombine(sandboxRoot, "home");
    const QString sandboxData = FS::PathCombine(sandboxRoot, "data");
    const QString sandboxConfig = FS::PathCombine(sandboxRoot, "config");
    const QString sandboxCache = FS::PathCombine(sandboxRoot, "cache");
    const QString sandboxState = FS::PathCombine(sandboxRoot, "state");
    for (const QString& d : { sandboxHome, sandboxData, sandboxConfig, sandboxCache, sandboxState }) {
        FS::ensureFolderPathExists(d);
    }

    env.insert("HOME", sandboxHome);
    env.insert("XDG_DATA_HOME", sandboxData);
    env.insert("XDG_CONFIG_HOME", sandboxConfig);
    env.insert("XDG_CACHE_HOME", sandboxCache);
    env.insert("XDG_STATE_HOME", sandboxState);

    args.prepend("-Duser.home=" + sandboxHome);
    args.prepend("-Djna.tmpdir=/tmp");
    args.prepend("-Dorg.lwjgl.system.SharedLibraryExtractPath=/tmp");
    args.prepend("-Dio.netty.native.workdir=/tmp");

    QStringList bwrapArgs;
    bwrapArgs << "--unshare-all";
    if (config.allowNetwork) {
        bwrapArgs << "--share-net";
    }
    bwrapArgs << "--new-session" << "--die-with-parent";
    bwrapArgs << "--proc" << "/proc";
    bwrapArgs << "--dev" << "/dev";
    bwrapArgs << "--tmpfs" << "/tmp";
    bwrapArgs << "--chmod" << "1777" << "/tmp";
    bwrapArgs << "--chdir" << config.gameRoot;

    // GPU / audio / system devices
    const QStringList devBinds = { "/dev/dri", "/dev/snd", "/dev/udmabuf", "/dev/kfd" };
    for (const QString& dev : devBinds) {
        if (QFileInfo::exists(dev)) {
            bwrapArgs << "--dev-bind-try" << dev << dev;
        }
    }
    QDir devDir("/dev");
    for (const QString& entry : devDir.entryList({ "nvidia*" }, QDir::System | QDir::Files)) {
        QString devPath = "/dev/" + entry;
        bwrapArgs << "--dev-bind-try" << devPath << devPath;
    }

    // System read-only paths
    const QStringList sysRo = {
        "/bin", "/sbin", "/usr", "/lib", "/lib32", "/lib64",
        "/etc/alternatives", "/etc/resolv.conf", "/run/systemd/resolve",
        "/usr/share/ca-certificates", "/etc/ca-certificates", "/etc/ssl", "/etc/pki",
        "/etc/hosts", "/etc/ld.so.cache", "/etc/ld.so.conf.d", "/etc/localtime",
        "/etc/os-release", "/etc/machine-id", "/etc/timezone", "/etc/fonts",
        "/etc/glvnd", "/etc/vulkan", "/etc/alsa", "/etc/egl", "/etc/static/egl",
        "/sys/class", "/sys/dev", "/sys/devices", "/sys/bus", "/sys/block",
        "/sys/module/nvidia", "/sys/module/nvidia_drm", "/sys/module/nvidia_modeset", "/sys/module/nvidia_uvm",
        "/nix/store",
    };
    for (const QString& ro : sysRo) {
        if (QFileInfo::exists(ro)) {
            bwrapArgs << "--ro-bind-try" << ro << ro;
        }
    }

    // Display & audio sockets
    QString runtimeDir = qEnvironmentVariable("XDG_RUNTIME_DIR");
    if (!runtimeDir.isEmpty()) {
        bwrapArgs << "--dir" << runtimeDir;
        QString wayland = qEnvironmentVariable("WAYLAND_DISPLAY", "wayland-0");
        QString waylandPath = FS::PathCombine(runtimeDir, wayland);
        if (QFileInfo::exists(waylandPath)) {
            bwrapArgs << "--ro-bind-try" << waylandPath << waylandPath;
        }
        QString pipewire = FS::PathCombine(runtimeDir, "pipewire-0");
        if (QFileInfo::exists(pipewire)) {
            bwrapArgs << "--ro-bind-try" << pipewire << pipewire;
        }
        QString pulse = FS::PathCombine(runtimeDir, "pulse");
        if (QFileInfo::exists(pulse)) {
            bwrapArgs << "--ro-bind-try" << pulse << pulse;
        }
    }
    if (QFileInfo::exists("/tmp/.X11-unix")) {
        bwrapArgs << "--ro-bind-try" << "/tmp/.X11-unix" << "/tmp/.X11-unix";
    }
    QString xauth = qEnvironmentVariable("XAUTHORITY");
    if (xauth.isEmpty()) {
        xauth = FS::PathCombine(QDir::homePath(), ".Xauthority");
    }
    if (QFileInfo::exists(xauth)) {
        bwrapArgs << "--ro-bind-try" << xauth << xauth;
    }

    // Bind read-only paths first, then read-write paths
    bwrapArgs << "--ro-bind-try" << executable << executable;
    for (const QString& ro : readOnlyPaths) {
        if (QFileInfo::exists(ro)) {
            bwrapArgs << "--ro-bind-try" << ro << ro;
        }
    }
    readWritePaths.append(sandboxRoot);
    for (const QString& rw : readWritePaths) {
        if (QFileInfo::exists(rw)) {
            bwrapArgs << "--bind-try" << rw << rw;
        }
    }

    bwrapArgs << "--" << executable;
    bwrapArgs << args;

    executable = bwrap;
    args = bwrapArgs;

    logMessages.append(QObject::tr("[Sandbox] Enabled Linux Bubblewrap isolation, network: %1")
                           .arg(config.allowNetwork ? "allowed" : "blocked"));
    return true;

#elif defined(Q_OS_MACOS)
    const QString sandboxRoot = FS::PathCombine(config.instanceRoot, ".sandbox");
    const QString sandboxHome = FS::PathCombine(sandboxRoot, "home");
    FS::ensureFolderPathExists(sandboxHome);
    readWritePaths.append(sandboxRoot);

    env.insert("HOME", sandboxHome);
    args.prepend("-Duser.home=" + sandboxHome);

    auto escapeSbpl = [](QString s) {
        s.replace('\\', "\\\\");
        s.replace('"', "\\\"");
        return s;
    };

    QTemporaryFile profileFile(QDir::tempPath() + "/arc-sandbox-XXXXXX.sb");
    profileFile.setAutoRemove(false);
    if (!profileFile.open()) {
        errorOut = QObject::tr("Failed to create temporary macOS Seatbelt profile.");
        return false;
    }
    m_impl->tempProfilePath = profileFile.fileName();

    QTextStream out(&profileFile);
    out << "(version 1)\n";
    out << "(allow default)\n";
    out << "(deny file-read* file-write* (subpath \"" << escapeSbpl(QDir::homePath()) << "\"))\n";
    out << "(allow file-read* (literal \"" << escapeSbpl(QDir::homePath()) << "\"))\n";
    for (const QString& ro : readOnlyPaths) {
        out << "(allow file-read* (subpath \"" << escapeSbpl(ro) << "\"))\n";
    }
    for (const QString& rw : readWritePaths) {
        out << "(allow file-read* file-write* (subpath \"" << escapeSbpl(rw) << "\"))\n";
    }
    if (!config.allowNetwork) {
        out << "(deny network*)\n";
    }
    profileFile.close();

    QStringList wrappedArgs;
    wrappedArgs << "-f" << m_impl->tempProfilePath << executable << args;
    executable = "/usr/bin/sandbox-exec";
    args = wrappedArgs;

    logMessages.append(QObject::tr("[Sandbox] Enabled macOS Seatbelt isolation, network: %1")
                           .arg(config.allowNetwork ? "allowed" : "blocked"));
    return true;
#else
    Q_UNUSED(config)
    Q_UNUSED(process)
    Q_UNUSED(executable)
    Q_UNUSED(args)
    Q_UNUSED(env)
    Q_UNUSED(logMessages)
    errorOut = QObject::tr("Sandboxing is not supported on this platform.");
    return false;
#endif
}

}  // namespace Sandbox
