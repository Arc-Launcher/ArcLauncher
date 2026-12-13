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

#include <QString>
#include <QStringList>

namespace Sandbox {

enum class PathDecision {
    Allowed,
    DowngradedToReadOnly,
    Blocked,
};

struct PathCheckResult {
    PathDecision decision = PathDecision::Allowed;
    QString reason;
};

class PathRules {
   public:
    PathRules();

    PathCheckResult evaluate(const QString& rawPath, bool wantsWrite) const;

    static QString normalizePath(const QString& path);
    static bool isSameOrChild(const QString& candidate, const QString& base);
    static bool pathsOverlap(const QString& a, const QString& b);

   private:
    QStringList m_hardBlockedPaths;
    QStringList m_hardWriteBlockedPaths;
};

}  // namespace Sandbox
