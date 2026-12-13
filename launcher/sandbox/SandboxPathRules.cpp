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

#include "SandboxPathRules.h"

#include <QDir>
#include <QFileInfo>
#include <QStandardPaths>

#include "FileSystem.h"

namespace Sandbox {

namespace {

const char* const kHardBlockedInHome[] = {
    ".aws",
    ".azure",
    ".bash_history",
    ".bash_login",
    ".bash_logout",
    ".bash_profile",
    ".bashrc",
    ".cargo/config.toml",
    ".cargo/credentials.toml",
    ".config/BraveSoftware",
    ".config/chromium",
    ".config/discord",
    ".config/discordcanary",
    ".config/discorddevelopment",
    ".config/discordptb",
    ".config/gcloud",
    ".config/gh",
    ".config/google-chrome",
    ".config/google-chrome-beta",
    ".config/google-chrome-unstable",
    ".config/microsoft-edge",
    ".config/mozilla",
    ".config/opera",
    ".config/vivaldi",
    ".config/yandex-browser",
    ".docker",
    ".git-credentials",
    ".gitconfig",
    ".gnupg",
    ".gradle/gradle.properties",
    ".gradle/init.d",
    ".kube",
    ".local/share/PrismLauncher/accounts.json",
    ".local/share/TelegramDesktop",
    ".lunarclient/settings/game/accounts.json",
    ".m2/settings.xml",
    ".mozilla",
    ".netrc",
    ".npmrc",
    ".password-store",
    ".profile",
    ".pypirc",
    ".ssh",
    ".thunderbird",
    ".var/app/com.discordapp.Discord",
    ".var/app/com.google.Chrome",
    ".var/app/org.mozilla.firefox",
    ".var/app/org.prismlauncher.PrismLauncher/data/PrismLauncher/accounts.json",
    ".zprofile",
    ".zsh_history",
    ".zshenv",
    ".zshrc",
    "_netrc",
    "snap/discord",
    "snap/firefox",
};

const char* const kHardBlockedInVanilla[] = {
    "launcher_accounts.json",
    "launcher_accounts_microsoft_store.json",
    "launcher_msa_credentials.bin",
    "launcher_msa_credentials_microsoft_store.bin",
};

#ifdef Q_OS_WIN
const char* const kHardBlockedInRoamingAppData[] = {
    "discord",
    "discordcanary",
    "discordptb",
    "discorddevelopment",
    "Discord Canary",
    "Discord PTB",
    "Discord Development",
    "Microsoft/Credentials",
    "Microsoft/Crypto",
    "Microsoft/Protect",
    "Microsoft/Vault",
    "Microsoft/Windows/Start Menu",
    "Mozilla",
    "Opera Software",
    "PrismLauncher/accounts.json",
    "Telegram Desktop",
    "Thunderbird",
};

const char* const kHardBlockedInLocalAppData[] = {
    "BraveSoftware",
    "Chromium",
    "Google/Chrome",
    "Google/Chrome Beta",
    "Google/Chrome Dev",
    "Google/Chrome SxS",
    "Microsoft/Credentials",
    "Microsoft/Edge",
    "Microsoft/Edge Beta",
    "Microsoft/Edge Dev",
    "Microsoft/Edge SxS",
    "Microsoft/Vault",
    "Vivaldi",
    "Yandex/YandexBrowser",
};
#endif

#ifdef Q_OS_MACOS
const char* const kHardBlockedInLibrary[] = {
    "Application Support/BraveSoftware",
    "Application Support/Chromium",
    "Application Support/Firefox",
    "Application Support/Google/Chrome",
    "Application Support/Google/Chrome Beta",
    "Application Support/Google/Chrome Canary",
    "Application Support/Google/Chrome Dev",
    "Application Support/Microsoft Edge",
    "Application Support/Microsoft Edge Beta",
    "Application Support/Microsoft Edge Canary",
    "Application Support/Microsoft Edge Dev",
    "Application Support/PrismLauncher/accounts.json",
    "Application Support/Telegram Desktop",
    "Application Support/Vivaldi",
    "Application Support/Yandex/YandexBrowser",
    "Application Support/com.operasoftware.Opera",
    "Application Support/com.operasoftware.OperaGX",
    "Application Support/discord",
    "Application Support/discordcanary",
    "Application Support/discorddevelopment",
    "Application Support/discordptb",
    "Cookies",
    "Keychains",
    "Safari",
    "Thunderbird",
};
#endif

QString vanillaMinecraftDir()
{
#ifdef Q_OS_WIN
    QString appData = qEnvironmentVariable("APPDATA");
    if (!appData.isEmpty()) {
        return FS::PathCombine(appData, ".minecraft");
    }
    return {};
#elif defined(Q_OS_MACOS)
    return FS::PathCombine(QDir::homePath(), "Library/Application Support/minecraft");
#else
    return FS::PathCombine(QDir::homePath(), ".minecraft");
#endif
}

}  // namespace

PathRules::PathRules()
{
    const QString home = QDir::homePath();
    if (!home.isEmpty()) {
        for (const char* rel : kHardBlockedInHome) {
            m_hardBlockedPaths.append(normalizePath(FS::PathCombine(home, QString::fromLatin1(rel))));
        }
    }

    const QString vanilla = vanillaMinecraftDir();
    if (!vanilla.isEmpty()) {
        for (const char* rel : kHardBlockedInVanilla) {
            m_hardBlockedPaths.append(normalizePath(FS::PathCombine(vanilla, QString::fromLatin1(rel))));
        }
    }

#ifdef Q_OS_WIN
    const QString roaming = qEnvironmentVariable("APPDATA");
    if (!roaming.isEmpty()) {
        for (const char* rel : kHardBlockedInRoamingAppData) {
            m_hardBlockedPaths.append(normalizePath(FS::PathCombine(roaming, QString::fromLatin1(rel))));
        }
    }

    const QString local = qEnvironmentVariable("LOCALAPPDATA");
    if (!local.isEmpty()) {
        for (const char* rel : kHardBlockedInLocalAppData) {
            m_hardBlockedPaths.append(normalizePath(FS::PathCombine(local, QString::fromLatin1(rel))));
        }
    }

    const QString docs = QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation);
    if (!docs.isEmpty()) {
        // Contains PowerShell profiles that run outside the sandbox
        m_hardWriteBlockedPaths.append(normalizePath(FS::PathCombine(docs, "PowerShell")));
        m_hardWriteBlockedPaths.append(normalizePath(FS::PathCombine(docs, "WindowsPowerShell")));
    }
#elif defined(Q_OS_MACOS)
    if (!home.isEmpty()) {
        const QString library = FS::PathCombine(home, "Library");
        for (const char* rel : kHardBlockedInLibrary) {
            m_hardBlockedPaths.append(normalizePath(FS::PathCombine(library, QString::fromLatin1(rel))));
        }
        m_hardWriteBlockedPaths.append(normalizePath(FS::PathCombine(library, "LaunchAgents")));
    }
#else
    m_hardBlockedPaths.append("/proc");
    if (!home.isEmpty()) {
        const QString dataDir = FS::PathCombine(home, ".local/share");
        m_hardBlockedPaths.append(normalizePath(FS::PathCombine(dataDir, "keyrings")));
        m_hardBlockedPaths.append(normalizePath(FS::PathCombine(dataDir, "kwalletd")));
        m_hardWriteBlockedPaths.append(normalizePath(FS::PathCombine(dataDir, "applications")));
        m_hardWriteBlockedPaths.append(normalizePath(FS::PathCombine(dataDir, "dbus-1")));
        m_hardWriteBlockedPaths.append(normalizePath(FS::PathCombine(dataDir, "systemd")));

        const QString configDir = FS::PathCombine(home, ".config");
        m_hardWriteBlockedPaths.append(normalizePath(FS::PathCombine(configDir, "autostart")));
        m_hardWriteBlockedPaths.append(normalizePath(FS::PathCombine(configDir, "environment.d")));
        m_hardWriteBlockedPaths.append(normalizePath(FS::PathCombine(configDir, "systemd")));

        m_hardWriteBlockedPaths.append(normalizePath(FS::PathCombine(home, ".local/bin")));
    }
#endif
}

QString PathRules::normalizePath(const QString& path)
{
    if (path.trimmed().isEmpty()) {
        return {};
    }
    QFileInfo info(path.trimmed());
    QString canonical = info.canonicalFilePath();
    QString cleaned = QDir::cleanPath(canonical.isEmpty() ? info.absoluteFilePath() : canonical);
#ifdef Q_OS_WIN
    cleaned = cleaned.toLower();
#endif
    return cleaned;
}

bool PathRules::isSameOrChild(const QString& candidate, const QString& base)
{
    if (candidate.isEmpty() || base.isEmpty()) {
        return false;
    }
    if (candidate == base) {
        return true;
    }
    QString prefix = base;
    if (!prefix.endsWith('/')) {
        prefix.append('/');
    }
    return candidate.startsWith(prefix);
}

bool PathRules::pathsOverlap(const QString& a, const QString& b)
{
    return isSameOrChild(a, b) || isSameOrChild(b, a);
}

PathCheckResult PathRules::evaluate(const QString& rawPath, bool wantsWrite) const
{
    const QString norm = normalizePath(rawPath);
    if (norm.isEmpty()) {
        return { PathDecision::Blocked, QObject::tr("Path is empty.") };
    }

    // Refuse exposing filesystem / drive root
    QDir dir(norm);
    if (dir.isRoot()) {
        return { PathDecision::Blocked, QObject::tr("Exposing a filesystem or drive root is not allowed.") };
    }

    for (const QString& blocked : m_hardBlockedPaths) {
        if (pathsOverlap(norm, blocked)) {
            return { PathDecision::Blocked,
                     QObject::tr("Path overlaps with a protected sensitive location (%1).").arg(blocked) };
        }
    }

    if (wantsWrite) {
        for (const QString& writeBlocked : m_hardWriteBlockedPaths) {
            if (pathsOverlap(norm, writeBlocked)) {
                return { PathDecision::DowngradedToReadOnly,
                         QObject::tr("Write access is blocked because this path contains or overlaps %1. Granted read-only access instead.")
                             .arg(writeBlocked) };
            }
        }
    }

    return { PathDecision::Allowed, {} };
}

}  // namespace Sandbox
