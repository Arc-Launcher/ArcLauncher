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

#include "SandboxingPage.h"
#include "ui_SandboxingPage.h"

#include <QDir>
#include <QFileDialog>
#include <QHeaderView>
#include <QMessageBox>
#include <QTreeWidgetItem>

#include "minecraft/MinecraftInstance.h"
#include "sandbox/SandboxLauncher.h"
#include "sandbox/SandboxPathRules.h"

namespace {
constexpr int kPathRole = Qt::UserRole;
constexpr int kReadWriteRole = Qt::UserRole + 1;
}  // namespace

SandboxingPage::SandboxingPage(MinecraftInstance* inst, QWidget* parent)
    : QWidget(parent), ui(new Ui::SandboxingPage), m_inst(inst)
{
    ui->setupUi(this);

    ui->pathsTreeWidget->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    ui->pathsTreeWidget->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);

    QString unavailableReason;
    const bool available = Sandbox::SandboxLauncher::isAvailable(&unavailableReason);
    if (available) {
        ui->backendStatusLabel->setText(
            tr("<b>Backend:</b> %1 — %2")
                .arg(Sandbox::SandboxLauncher::backendName(), Sandbox::SandboxLauncher::backendDescription()));
    } else {
        ui->backendStatusLabel->setText(
            tr("<b>Backend unavailable (%1):</b> %2").arg(Sandbox::SandboxLauncher::backendName(), unavailableReason));
    }

    connect(ui->enableSandboxCheckBox, &QCheckBox::toggled, this, &SandboxingPage::onSandboxToggled);
    connect(ui->allowNetworkCheckBox, &QCheckBox::toggled, this, &SandboxingPage::onAllowNetworkToggled);
    connect(ui->addFolderButton, &QPushButton::clicked, this, &SandboxingPage::onAddFolderClicked);
    connect(ui->addFileButton, &QPushButton::clicked, this, &SandboxingPage::onAddFileClicked);
    connect(ui->toggleAccessButton, &QPushButton::clicked, this, &SandboxingPage::onToggleAccessClicked);
    connect(ui->removePathButton, &QPushButton::clicked, this, &SandboxingPage::onRemovePathClicked);
    connect(ui->pathsTreeWidget, &QTreeWidget::itemSelectionChanged, this, &SandboxingPage::updateButtonStates);

    loadSettings();
    updateButtonStates();
}

SandboxingPage::~SandboxingPage()
{
    delete ui;
}

bool SandboxingPage::apply()
{
    saveSettings();
    return true;
}

void SandboxingPage::retranslate()
{
    ui->retranslateUi(this);
}

void SandboxingPage::loadSettings()
{
    m_loading = true;
    auto settings = m_inst->settings();

    const bool enabled = settings->get("SandboxEnabled").toBool();
    const bool allowNetwork = settings->get("SandboxAllowNetwork").toBool();
    const QStringList roPaths = settings->get("SandboxReadOnlyPaths").toString().split('\n', Qt::SkipEmptyParts);
    const QStringList rwPaths = settings->get("SandboxReadWritePaths").toString().split('\n', Qt::SkipEmptyParts);

    ui->enableSandboxCheckBox->setChecked(enabled);
    ui->allowNetworkCheckBox->setChecked(allowNetwork);

    ui->pathsTreeWidget->clear();
    for (const QString& p : roPaths) {
        addPathEntry(p, false, false);
    }
    for (const QString& p : rwPaths) {
        addPathEntry(p, true, false);
    }

    ui->permissionsGroupBox->setEnabled(enabled);
    ui->allowedPathsGroupBox->setEnabled(enabled);

    m_loading = false;
}

void SandboxingPage::saveSettings()
{
    if (m_loading) {
        return;
    }

    auto settings = m_inst->settings();
    settings->set("SandboxEnabled", ui->enableSandboxCheckBox->isChecked());
    settings->set("SandboxAllowNetwork", ui->allowNetworkCheckBox->isChecked());

    QStringList roPaths;
    QStringList rwPaths;
    for (int i = 0; i < ui->pathsTreeWidget->topLevelItemCount(); ++i) {
        auto* item = ui->pathsTreeWidget->topLevelItem(i);
        const QString path = item->data(0, kPathRole).toString().trimmed();
        const bool isRw = item->data(0, kReadWriteRole).toBool();
        if (path.isEmpty()) {
            continue;
        }
        if (isRw) {
            rwPaths.append(path);
        } else {
            roPaths.append(path);
        }
    }

    roPaths.removeDuplicates();
    rwPaths.removeDuplicates();
    settings->set("SandboxReadOnlyPaths", roPaths.join('\n'));
    settings->set("SandboxReadWritePaths", rwPaths.join('\n'));
}

void SandboxingPage::addPathEntry(const QString& path, bool readWrite, bool validateAndWarn)
{
    const QString cleaned = QDir::toNativeSeparators(path.trimmed());
    if (cleaned.isEmpty()) {
        return;
    }

    bool finalReadWrite = readWrite;
    if (validateAndWarn) {
        Sandbox::PathRules rules;
        auto result = rules.evaluate(cleaned, readWrite);
        if (result.decision == Sandbox::PathDecision::Blocked) {
            QMessageBox::warning(this, tr("Path Blocked"), result.reason);
            return;
        }
        if (result.decision == Sandbox::PathDecision::DowngradedToReadOnly) {
            QMessageBox::information(this, tr("Read-Only Access Only"), result.reason);
            finalReadWrite = false;
        }
    }

    // Avoid duplicate rows
    const QString normalized = Sandbox::PathRules::normalizePath(cleaned);
    for (int i = 0; i < ui->pathsTreeWidget->topLevelItemCount(); ++i) {
        auto* existing = ui->pathsTreeWidget->topLevelItem(i);
        if (Sandbox::PathRules::normalizePath(existing->data(0, kPathRole).toString()) == normalized) {
            existing->setData(0, kReadWriteRole, finalReadWrite);
            existing->setText(1, finalReadWrite ? tr("Read & Write") : tr("Read-Only"));
            saveSettings();
            return;
        }
    }

    auto* item = new QTreeWidgetItem(ui->pathsTreeWidget);
    item->setText(0, cleaned);
    item->setText(1, finalReadWrite ? tr("Read & Write") : tr("Read-Only"));
    item->setData(0, kPathRole, cleaned);
    item->setData(0, kReadWriteRole, finalReadWrite);

    if (validateAndWarn) {
        saveSettings();
    }
}

void SandboxingPage::onSandboxToggled(bool enabled)
{
    ui->permissionsGroupBox->setEnabled(enabled);
    ui->allowedPathsGroupBox->setEnabled(enabled);
    updateButtonStates();
    saveSettings();
}

void SandboxingPage::onAllowNetworkToggled(bool)
{
    saveSettings();
}

void SandboxingPage::onAddFolderClicked()
{
    QString dir = QFileDialog::getExistingDirectory(this, tr("Select Folder to Allow in Sandbox"));
    if (!dir.isEmpty()) {
        addPathEntry(dir, false, true);
        updateButtonStates();
    }
}

void SandboxingPage::onAddFileClicked()
{
    QString file = QFileDialog::getOpenFileName(this, tr("Select File to Allow in Sandbox"));
    if (!file.isEmpty()) {
        addPathEntry(file, false, true);
        updateButtonStates();
    }
}

void SandboxingPage::onToggleAccessClicked()
{
    Sandbox::PathRules rules;
    const auto selected = ui->pathsTreeWidget->selectedItems();
    for (auto* item : selected) {
        const QString path = item->data(0, kPathRole).toString();
        const bool currentlyRw = item->data(0, kReadWriteRole).toBool();
        bool nextRw = !currentlyRw;

        if (nextRw) {
            auto result = rules.evaluate(path, true);
            if (result.decision == Sandbox::PathDecision::Blocked) {
                QMessageBox::warning(this, tr("Path Blocked"), result.reason);
                continue;
            }
            if (result.decision == Sandbox::PathDecision::DowngradedToReadOnly) {
                QMessageBox::information(this, tr("Read-Only Access Only"), result.reason);
                nextRw = false;
            }
        }

        item->setData(0, kReadWriteRole, nextRw);
        item->setText(1, nextRw ? tr("Read & Write") : tr("Read-Only"));
    }
    saveSettings();
}

void SandboxingPage::onRemovePathClicked()
{
    const auto selected = ui->pathsTreeWidget->selectedItems();
    for (auto* item : selected) {
        delete item;
    }
    updateButtonStates();
    saveSettings();
}

void SandboxingPage::updateButtonStates()
{
    const bool hasSelection = !ui->pathsTreeWidget->selectedItems().isEmpty();
    const bool enabled = ui->enableSandboxCheckBox->isChecked();
    ui->toggleAccessButton->setEnabled(enabled && hasSelection);
    ui->removePathButton->setEnabled(enabled && hasSelection);
}
