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

#pragma once

#include <QProcessEnvironment>
#include <QString>
#include <QStringList>
#include <memory>

class LoggedProcess;

namespace Sandbox {

struct SandboxConfig {
    QString instanceId;
    QString instanceRoot;
    QString gameRoot;
    QString javaPath;
    QString nativesPath;
    QString assetsPath;
    QStringList classPath;
    bool allowNetwork = true;
    QStringList extraReadOnlyPaths;
    QStringList extraReadWritePaths;
};

class SandboxLauncher {
   public:
    SandboxLauncher();
    ~SandboxLauncher();

    SandboxLauncher(const SandboxLauncher&) = delete;
    SandboxLauncher& operator=(const SandboxLauncher&) = delete;

    static bool isAvailable(QString* reason = nullptr);
    static QString backendName();
    static QString backendDescription();

    /**
     * Prepares the process, executable, arguments, and environment for sandboxed launch.
     * Keep this SandboxLauncher instance alive while the process is running.
     */
    bool prepareLaunch(const SandboxConfig& config,
                       LoggedProcess& process,
                       QString& executable,
                       QStringList& args,
                       QProcessEnvironment& env,
                       QStringList& logMessages,
                       QString& errorOut);

   private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

}  // namespace Sandbox
