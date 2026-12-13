// SPDX-License-Identifier: GPL-3.0-only
/*
 *  Arc Launcher - Minecraft Launcher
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

#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QGroupBox>
#include <QHash>
#include <QImage>
#include <QLabel>
#include <QParallelAnimationGroup>
#include <QPointer>
#include <QPushButton>
#include <QRadioButton>
#include <QVector>
#include <QWidget>
#include <memory>

#include "minecraft/auth/MinecraftAccount.h"
#include "minecraft/skins/SkinList.h"
#include "minecraft/skins/SkinModel.h"
#include "net/NetJob.h"
#include "ui/dialogs/skins/draw/SkinOpenGLWindow.h"

class SkinSidebarWidget : public QWidget, public SkinProvider {
    Q_OBJECT

   public:
    explicit SkinSidebarWidget(QWidget* parent = nullptr);
    ~SkinSidebarWidget() override;

    void setAccount(MinecraftAccountPtr acct);

    SkinModel* getSelectedSkin() override;
    QHash<QString, QImage> capes() override;

   signals:
    void collapseRequested();

   private slots:
    void onSkinComboChanged(int index);
    void onImportFileClicked();
    void onApplySkinClicked();
    void onResetSkinClicked();
    void onOpenFolderClicked();
    void onPrevCapeClicked();
    void onNextCapeClicked();
    void onSteveBtnToggled(bool checked);
    void onElytraToggled();
    void onUploadBackgroundClicked();
    void onResetBackgroundClicked();

   private:
    struct CapeEntry {
        QString id;
        QString alias;
    };

    void refreshSkinCombo();
    void updatePreview(SkinModel* skin);
    void loadCustomBackground();
    void setupCapes();
    void populateCapeList();
    void setCurrentCapeIndex(int index, int slideDirection = 0);
    void updateCapeVisual(QLabel* label, int index);
    void updateEnabledState();

   private:
    MinecraftAccountPtr m_acct;
    std::unique_ptr<SkinList> m_list;
    QString m_selectedSkinKey;
    QString m_pendingSelectName;
    QHash<QString, QImage> m_capes;
    QHash<QString, int> m_capesIdx;
    QVector<CapeEntry> m_capeEntries;
    int m_currentCapeIndex = 0;
    NetJob::Ptr m_capeDownloadJob;

    QPushButton* m_bgBtn = nullptr;
    QAction* m_resetBgAction = nullptr;

    QPointer<SkinOpenGLWindow> m_skinPreview;
    QLabel* m_skinPreviewLabel = nullptr;
    QLabel* m_statusLabel = nullptr;

    QPushButton* m_importFileBtn = nullptr;
    QComboBox* m_skinCombo = nullptr;

    QGroupBox* m_modelBox = nullptr;
    QRadioButton* m_steveBtn = nullptr;
    QRadioButton* m_alexBtn = nullptr;

    QGroupBox* m_capeBox = nullptr;
    QCheckBox* m_elytraCB = nullptr;
    QPushButton* m_prevCapeBtn = nullptr;
    QPushButton* m_nextCapeBtn = nullptr;
    QWidget* m_capeViewport = nullptr;
    QLabel* m_capeCurrentLabel = nullptr;
    QLabel* m_capeIncomingLabel = nullptr;
    QLabel* m_capeNameLabel = nullptr;
    QPointer<QParallelAnimationGroup> m_capeAnim;

    QPushButton* m_applyBtn = nullptr;
    QPushButton* m_resetBtn = nullptr;
    QPushButton* m_openDirBtn = nullptr;
};
