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

#include <QWidget>

#include "BaseInstance.h"
#include "ui/pages/BasePage.h"

namespace Ui {
class SandboxingPage;
}

class MinecraftInstance;

class SandboxingPage : public QWidget, public BasePage {
    Q_OBJECT

   public:
    explicit SandboxingPage(MinecraftInstance* inst, QWidget* parent = nullptr);
    ~SandboxingPage() override;

    QString displayName() const override { return tr("Sandboxing"); }
    QIcon icon() const override { return QIcon::fromTheme("server"); }
    QString id() const override { return "sandboxing"; }
    QString helpPage() const override { return "Sandboxing"; }
    bool apply() override;
    void retranslate() override;

   private slots:
    void onSandboxToggled(bool enabled);
    void onAllowNetworkToggled(bool allowed);
    void onAddFolderClicked();
    void onAddFileClicked();
    void onToggleAccessClicked();
    void onRemovePathClicked();
    void updateButtonStates();

   private:
    void loadSettings();
    void saveSettings();
    void addPathEntry(const QString& path, bool readWrite, bool validateAndWarn);

    Ui::SandboxingPage* ui = nullptr;
    MinecraftInstance* m_inst = nullptr;
    bool m_loading = false;
};
