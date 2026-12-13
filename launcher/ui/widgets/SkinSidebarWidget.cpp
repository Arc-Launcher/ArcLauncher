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

#include "SkinSidebarWidget.h"

#include <QEasingCurve>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QImageReader>
#include <QMenu>
#include <QMimeDatabase>
#include <QPainter>
#include <QPixmap>
#include <QPropertyAnimation>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QVBoxLayout>
#include <cmath>
#include <utility>

#include "Application.h"
#include "DesktopServices.h"
#include "FileSystem.h"
#include "minecraft/skins/SkinRequests.h"
#include "net/Request.h"
#include "settings/SettingsObject.h"
#include "ui/dialogs/CustomMessageBox.h"
#include "ui/dialogs/ProgressDialog.h"

namespace {
QPixmap previewCapeImage(const QImage& capeImage, bool elytra = false)
{
    if (elytra) {
        auto wing = capeImage.copy(34, 2, 12, 20);
        QImage mirrored = wing.mirrored(true, false);

        QImage combined((wing.width() * 2) + 1, wing.height() + 14, capeImage.format());
        combined.fill(Qt::transparent);

        QPainter painter(&combined);
        painter.drawImage(0, 7, wing);
        painter.drawImage(wing.width() + 1, 7, mirrored);
        painter.end();
        return QPixmap::fromImage(combined.scaled(84, 128, Qt::KeepAspectRatio, Qt::FastTransformation));
    }
    return QPixmap::fromImage(capeImage.copy(1, 1, 10, 16).scaled(80, 128, Qt::IgnoreAspectRatio, Qt::FastTransformation));
}

QImage prepareBackgroundImage(const QImage& src)
{
    if (src.isNull() || src.width() <= 0 || src.height() <= 0) {
        return {};
    }
    constexpr double targetAspect = 228.0 / 168.0;
    int w = src.width();
    int h = src.height();
    int cropW = std::min(w, static_cast<int>(std::lround(h * targetAspect)));
    int cropH = std::min(h, static_cast<int>(std::lround(cropW / targetAspect)));
    int left = (w - cropW) / 2;
    int top = (h - cropH) / 2;
    QImage cropped = src.copy(left, top, cropW, cropH);
    if (cropped.width() > 512) {
        cropped = cropped.scaledToWidth(512, Qt::SmoothTransformation);
    }
    return cropped.convertToFormat(QImage::Format_RGBA8888);
}
}  // namespace

SkinSidebarWidget::SkinSidebarWidget(QWidget* parent) : QWidget(parent)
{
    setFixedWidth(240);

    auto* outerLayout = new QHBoxLayout(this);
    outerLayout->setContentsMargins(0, 0, 0, 0);
    outerLayout->setSpacing(0);

    auto* scrollArea = new QScrollArea(this);
    scrollArea->setWidgetResizable(true);
    scrollArea->setFrameShape(QFrame::NoFrame);
    scrollArea->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);

    auto* content = new QWidget(scrollArea);
    auto* mainLayout = new QVBoxLayout(content);
    mainLayout->setContentsMargins(6, 6, 6, 6);
    mainLayout->setSpacing(6);

    // Sidebar and custom background controls
    auto* previewHeaderRow = new QHBoxLayout();
    previewHeaderRow->setSpacing(4);

    auto* collapse = new QPushButton(QStringLiteral("<"), content);
    collapse->setFixedWidth(28);
    collapse->setToolTip(tr("Hide skins and the account switcher"));
    collapse->setAccessibleName(collapse->toolTip());
    connect(collapse, &QPushButton::clicked, this, &SkinSidebarWidget::collapseRequested);
    previewHeaderRow->addWidget(collapse, 0);

    m_bgBtn = new QPushButton(tr("Background"), content);
    auto* bgMenu = new QMenu(m_bgBtn);
    auto* uploadBgAction = bgMenu->addAction(tr("Upload Background..."));
    connect(uploadBgAction, &QAction::triggered, this, &SkinSidebarWidget::onUploadBackgroundClicked);
    m_resetBgAction = bgMenu->addAction(tr("Reset Background"));
    connect(m_resetBgAction, &QAction::triggered, this, &SkinSidebarWidget::onResetBackgroundClicked);
    m_bgBtn->setMenu(bgMenu);
    previewHeaderRow->addWidget(m_bgBtn, 1);

    mainLayout->addLayout(previewHeaderRow);

    // 1. Player preview
    if (SkinOpenGLWindow::hasOpenGL()) {
        m_skinPreview = new SkinOpenGLWindow(this, palette().color(QPalette::Normal, QPalette::Base));
        auto* container = QWidget::createWindowContainer(m_skinPreview, content);
        container->setFixedHeight(168);
        container->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        mainLayout->addWidget(container);
    } else {
        m_skinPreviewLabel = new QLabel(content);
        m_skinPreviewLabel->setFixedHeight(168);
        m_skinPreviewLabel->setAlignment(Qt::AlignCenter);
        m_skinPreviewLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        mainLayout->addWidget(m_skinPreviewLabel);
    }

    // 2. Import File button right underneath the player preview
    m_importFileBtn = new QPushButton(tr("Import File"), content);
    connect(m_importFileBtn, &QPushButton::clicked, this, &SkinSidebarWidget::onImportFileClicked);
    mainLayout->addWidget(m_importFileBtn);

    // 3. Dropdown of all uploaded skin files
    auto* skinLabel = new QLabel(tr("Skin"), content);
    mainLayout->addWidget(skinLabel);

    m_skinCombo = new QComboBox(content);
    m_skinCombo->setIconSize(QSize(24, 24));
    m_skinCombo->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    connect(m_skinCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &SkinSidebarWidget::onSkinComboChanged);
    mainLayout->addWidget(m_skinCombo);

    // 4. Model selection (Classic / Slim)
    m_modelBox = new QGroupBox(tr("Model"), content);
    auto* modelLayout = new QHBoxLayout(m_modelBox);
    m_steveBtn = new QRadioButton(tr("Classic"), m_modelBox);
    m_steveBtn->setChecked(true);
    m_alexBtn = new QRadioButton(tr("Slim"), m_modelBox);
    connect(m_steveBtn, &QRadioButton::toggled, this, &SkinSidebarWidget::onSteveBtnToggled);
    modelLayout->addWidget(m_steveBtn);
    modelLayout->addWidget(m_alexBtn);
    mainLayout->addWidget(m_modelBox);

    // 5. Cape selection (animated < > carousel)
    m_capeBox = new QGroupBox(tr("Cape"), content);
    auto* capeLayout = new QVBoxLayout(m_capeBox);
    capeLayout->setSpacing(4);
    m_elytraCB = new QCheckBox(tr("Preview Elytra"), m_capeBox);
    connect(m_elytraCB, &QCheckBox::checkStateChanged, this, &SkinSidebarWidget::onElytraToggled);
    capeLayout->addWidget(m_elytraCB);

    auto* carouselRow = new QHBoxLayout();
    carouselRow->setSpacing(4);

    m_prevCapeBtn = new QPushButton(QStringLiteral("<"), m_capeBox);
    m_prevCapeBtn->setFixedSize(28, 36);
    m_prevCapeBtn->setToolTip(tr("Previous cape"));
    connect(m_prevCapeBtn, &QPushButton::clicked, this, &SkinSidebarWidget::onPrevCapeClicked);
    carouselRow->addWidget(m_prevCapeBtn, 0, Qt::AlignVCenter);

    m_capeViewport = new QWidget(m_capeBox);
    m_capeViewport->setFixedSize(108, 78);

    m_capeCurrentLabel = new QLabel(m_capeViewport);
    m_capeCurrentLabel->setAlignment(Qt::AlignCenter);
    m_capeCurrentLabel->setWordWrap(true);
    m_capeCurrentLabel->setGeometry(0, 0, m_capeViewport->width(), m_capeViewport->height());

    m_capeIncomingLabel = new QLabel(m_capeViewport);
    m_capeIncomingLabel->setAlignment(Qt::AlignCenter);
    m_capeIncomingLabel->setWordWrap(true);
    m_capeIncomingLabel->setGeometry(0, 0, m_capeViewport->width(), m_capeViewport->height());
    m_capeIncomingLabel->hide();

    carouselRow->addWidget(m_capeViewport, 1, Qt::AlignCenter);

    m_nextCapeBtn = new QPushButton(QStringLiteral(">"), m_capeBox);
    m_nextCapeBtn->setFixedSize(28, 36);
    m_nextCapeBtn->setToolTip(tr("Next cape"));
    connect(m_nextCapeBtn, &QPushButton::clicked, this, &SkinSidebarWidget::onNextCapeClicked);
    carouselRow->addWidget(m_nextCapeBtn, 0, Qt::AlignVCenter);

    capeLayout->addLayout(carouselRow);

    m_capeNameLabel = new QLabel(tr("No Cape"), m_capeBox);
    m_capeNameLabel->setAlignment(Qt::AlignCenter);
    capeLayout->addWidget(m_capeNameLabel);

    mainLayout->addWidget(m_capeBox);

    // 6. Action buttons (Apply Skin, Reset Skin, Open Folder)
    m_applyBtn = new QPushButton(tr("Apply Skin"), content);
    connect(m_applyBtn, &QPushButton::clicked, this, &SkinSidebarWidget::onApplySkinClicked);
    mainLayout->addWidget(m_applyBtn);

    auto* secondaryRow = new QHBoxLayout();
    secondaryRow->setSpacing(6);
    m_resetBtn = new QPushButton(tr("Reset Skin"), content);
    connect(m_resetBtn, &QPushButton::clicked, this, &SkinSidebarWidget::onResetSkinClicked);
    m_openDirBtn = new QPushButton(tr("Open Folder"), content);
    connect(m_openDirBtn, &QPushButton::clicked, this, &SkinSidebarWidget::onOpenFolderClicked);
    secondaryRow->addWidget(m_resetBtn);
    secondaryRow->addWidget(m_openDirBtn);
    mainLayout->addLayout(secondaryRow);

    // Status hint when no Microsoft account is active
    m_statusLabel = new QLabel(content);
    m_statusLabel->setWordWrap(true);
    m_statusLabel->setAlignment(Qt::AlignCenter);
    m_statusLabel->setVisible(false);
    mainLayout->addWidget(m_statusLabel);

    mainLayout->addStretch(1);

    scrollArea->setWidget(content);
    outerLayout->addWidget(scrollArea, 1);

    // Subtle divider line between sidebar and instance view
    auto* divider = new QFrame(this);
    divider->setFrameShape(QFrame::VLine);
    divider->setFrameShadow(QFrame::Sunken);
    outerLayout->addWidget(divider);

    loadCustomBackground();
    updateEnabledState();
}

SkinSidebarWidget::~SkinSidebarWidget()
{
    if (m_capeDownloadJob && m_capeDownloadJob->isRunning()) {
        m_capeDownloadJob->abort();
    }
    delete m_skinPreview;
}

void SkinSidebarWidget::setAccount(MinecraftAccountPtr acct)
{
    if (acct == m_acct && (m_list != nullptr || !m_acct)) {
        updateEnabledState();
        return;
    }

    m_acct = acct;
    m_selectedSkinKey.clear();
    m_pendingSelectName.clear();
    m_capes.clear();
    m_capesIdx.clear();
    m_capeEntries.clear();
    m_currentCapeIndex = 0;

    if (m_capeAnim) {
        m_capeAnim->stop();
        m_capeAnim->deleteLater();
        m_capeAnim.clear();
    }

    if (m_capeDownloadJob && m_capeDownloadJob->isRunning()) {
        m_capeDownloadJob->abort();
        m_capeDownloadJob.reset();
    }

    m_list.reset();

    if (m_acct) {
        auto skinsDir = APPLICATION->settings()->get("SkinsDir").toString();
        m_list = std::make_unique<SkinList>(this, skinsDir, m_acct);
        connect(m_list.get(), &QAbstractItemModel::modelReset, this, &SkinSidebarWidget::refreshSkinCombo);
        connect(m_list.get(), &QAbstractItemModel::dataChanged, this, &SkinSidebarWidget::refreshSkinCombo);

        setupCapes();
        refreshSkinCombo();
    } else {
        {
            QSignalBlocker blockSkin(m_skinCombo);
            m_skinCombo->clear();
        }
        m_capeCurrentLabel->clear();
        m_capeCurrentLabel->move(0, 0);
        m_capeIncomingLabel->clear();
        m_capeIncomingLabel->hide();
        m_capeNameLabel->setText(tr("No Cape"));
        updatePreview(nullptr);
    }

    updateEnabledState();
}

void SkinSidebarWidget::updateEnabledState()
{
    bool hasAccount = static_cast<bool>(m_acct);
    bool isMSA = hasAccount && m_acct->accountType() == AccountType::MSA && !m_acct->isActive();
    bool hasSkin = getSelectedSkin() != nullptr;
    bool canCycleCapes = isMSA && m_capeEntries.size() > 1;

    m_importFileBtn->setEnabled(hasAccount);
    m_skinCombo->setEnabled(hasAccount && m_skinCombo->count() > 0);
    m_modelBox->setEnabled(hasAccount && hasSkin);
    m_capeBox->setEnabled(isMSA);
    m_prevCapeBtn->setEnabled(canCycleCapes);
    m_nextCapeBtn->setEnabled(canCycleCapes);
    m_applyBtn->setEnabled(isMSA && hasSkin);
    m_resetBtn->setEnabled(isMSA);
    m_openDirBtn->setEnabled(true);

    if (!hasAccount) {
        m_statusLabel->setText(tr("Add a Microsoft account to manage skins."));
        m_statusLabel->setVisible(true);
    } else if (!isMSA) {
        m_statusLabel->setText(tr("Skin upload requires a Microsoft account."));
        m_statusLabel->setVisible(true);
    } else {
        m_statusLabel->setVisible(false);
    }
}

void SkinSidebarWidget::refreshSkinCombo()
{
    if (!m_list) {
        return;
    }

    QString targetKey = m_pendingSelectName.isEmpty() ? m_selectedSkinKey : m_pendingSelectName;
    int targetIndex = -1;

    {
        QSignalBlocker blocker(m_skinCombo);
        m_skinCombo->clear();

        int count = m_list->rowCount();
        for (int i = 0; i < count; ++i) {
            QModelIndex idx = m_list->index(i);
            QString name = idx.data(Qt::DisplayRole).toString();
            QImage preview = idx.data(Qt::DecorationRole).value<QImage>();
            QIcon icon;
            if (!preview.isNull()) {
                icon = QIcon(QPixmap::fromImage(preview));
            }
            m_skinCombo->addItem(icon, name, name);
            if (!targetKey.isEmpty() && name == targetKey) {
                targetIndex = i;
            }
        }

        if (targetIndex == -1 && count > 0) {
            int acctIdx = m_list->getSelectedAccountSkin();
            targetIndex = (acctIdx >= 0 && acctIdx < count) ? acctIdx : 0;
        }

        m_pendingSelectName.clear();

        if (targetIndex >= 0) {
            m_skinCombo->setCurrentIndex(targetIndex);
        }
    }

    onSkinComboChanged(m_skinCombo->currentIndex());
    updateEnabledState();
}

void SkinSidebarWidget::onSkinComboChanged(int index)
{
    if (!m_list || index < 0) {
        m_selectedSkinKey.clear();
        updatePreview(nullptr);
        updateEnabledState();
        return;
    }

    QString key = m_skinCombo->itemData(index).toString();
    if (key.isEmpty()) {
        return;
    }
    m_selectedSkinKey = key;

    auto* skin = getSelectedSkin();
    if (!skin) {
        updateEnabledState();
        return;
    }

    updatePreview(skin);

    int capeIdx = m_capesIdx.value(skin->getCapeId(), 0);
    setCurrentCapeIndex(capeIdx, 0);

    {
        QSignalBlocker blockSteve(m_steveBtn);
        QSignalBlocker blockAlex(m_alexBtn);
        m_steveBtn->setChecked(skin->getModel() == SkinModel::CLASSIC);
        m_alexBtn->setChecked(skin->getModel() == SkinModel::SLIM);
    }

    updateEnabledState();
}

void SkinSidebarWidget::updatePreview(SkinModel* skin)
{
    if (m_skinPreview) {
        m_skinPreview->updateScene(skin);
    } else if (m_skinPreviewLabel) {
        if (skin) {
            m_skinPreviewLabel->setPixmap(
                QPixmap::fromImage(skin->getPreview()).scaled(m_skinPreviewLabel->size(), Qt::KeepAspectRatio, Qt::FastTransformation));
        } else {
            QImage steve(":/backgrounds/default-steve");
            m_skinPreviewLabel->setPixmap(
                QPixmap::fromImage(steve).scaled(m_skinPreviewLabel->size(), Qt::KeepAspectRatio, Qt::FastTransformation));
        }
    }
}

void SkinSidebarWidget::onImportFileClicked()
{
    if (!m_list) {
        return;
    }
    auto filter = QMimeDatabase().mimeTypeForName("image/png").filterString();
    QString rawPath = QFileDialog::getOpenFileName(this, tr("Select Skin Texture"), QString(), filter);
    if (rawPath.isNull()) {
        return;
    }
    m_pendingSelectName = QFileInfo(rawPath).completeBaseName();
    auto message = m_list->installSkin(rawPath, {});
    if (!message.isEmpty()) {
        m_pendingSelectName.clear();
        CustomMessageBox::selectable(this, tr("Selected file is not a valid skin"), message, QMessageBox::Critical)->show();
        return;
    }
}

void SkinSidebarWidget::onApplySkinClicked()
{
    if (!m_acct || !m_list) {
        return;
    }
    auto* skin = m_list->skin(m_selectedSkinKey);
    if (!skin) {
        return;
    }
    auto path = skin->getPath();
    if (!QFile::exists(path)) {
        CustomMessageBox::selectable(this, tr("Skin Upload"), tr("Skin file does not exist!"), QMessageBox::Warning)->exec();
        return;
    }

    ProgressDialog prog(this);
    NetJob::Ptr skinUpload{ new NetJob(tr("Change skin"), APPLICATION->network(), 1) };

    skinUpload->addNetAction(makeSkinUploadRequest(m_acct->accessToken(), skin->getPath(), skin->getModelString()));

    auto selectedCape = skin->getCapeId();
    if (selectedCape != m_acct->accountData()->minecraftProfile.currentCape) {
        skinUpload->addNetAction(makeCapeChangeRequest(m_acct->accessToken(), selectedCape));
    }

    skinUpload->addTask(m_acct->refresh().staticCast<Task>());
    if (prog.execWithTask(skinUpload.get()) != QDialog::Accepted) {
        CustomMessageBox::selectable(this, tr("Skin Upload"), tr("Failed to upload skin!"), QMessageBox::Warning)->exec();
        return;
    }
    if (auto* updatedSkin = m_list ? m_list->skin(m_selectedSkinKey) : nullptr) {
        updatedSkin->setURL(m_acct->accountData()->minecraftProfile.skin.url);
    }
    if (m_list) {
        m_list->save();
    }
}

void SkinSidebarWidget::onResetSkinClicked()
{
    if (!m_acct) {
        return;
    }
    ProgressDialog prog(this);
    NetJob::Ptr skinReset{ new NetJob(tr("Reset skin"), APPLICATION->network(), 1) };
    skinReset->addNetAction(makeSkinDeleteRequest(m_acct->accessToken()));
    skinReset->addTask(m_acct->refresh().staticCast<Task>());
    if (prog.execWithTask(skinReset.get()) != QDialog::Accepted) {
        CustomMessageBox::selectable(this, tr("Skin Delete"), tr("Failed to delete current skin!"), QMessageBox::Warning)->exec();
        return;
    }
}

void SkinSidebarWidget::onOpenFolderClicked()
{
    auto skinsDir = m_list ? m_list->getDir() : APPLICATION->settings()->get("SkinsDir").toString();
    FS::ensureFolderPathExists(skinsDir);
    DesktopServices::openPath(skinsDir, true);
}

void SkinSidebarWidget::setupCapes()
{
    m_capes.clear();
    m_capesIdx.clear();
    if (!m_acct || !m_list) {
        return;
    }

    auto& accountData = *m_acct->accountData();
    auto capesDir = FS::PathCombine(m_list->getDir(), "capes");
    FS::ensureFolderPathExists(capesDir);

    NetJob::Ptr job{ new NetJob(tr("Download capes"), APPLICATION->network()) };
    bool needsToDownload = false;

    for (auto& cape : accountData.minecraftProfile.capes) {
        auto path = FS::PathCombine(capesDir, cape.id + ".png");
        if (!cape.data.isEmpty()) {
            QImage capeImage;
            if (capeImage.loadFromData(cape.data, "PNG") && capeImage.save(path)) {
                m_capes[cape.id] = capeImage;
                continue;
            }
        }
        if (QFileInfo(path).exists()) {
            QImage capeImage;
            if (capeImage.load(path)) {
                m_capes[cape.id] = capeImage;
            }
            continue;
        }
        if (!cape.url.isEmpty()) {
            needsToDownload = true;
            job->addNetAction(Net::Request::makeFile(cape.url, path));
        }
    }

    populateCapeList();

    if (needsToDownload) {
        m_capeDownloadJob = job;
        connect(job.get(), &Task::finished, this, [this, capesDir]() {
            if (!m_acct) {
                return;
            }
            for (const auto& cape : m_acct->accountData()->minecraftProfile.capes) {
                if (!m_capes.contains(cape.id)) {
                    auto path = FS::PathCombine(capesDir, cape.id + ".png");
                    QImage capeImage;
                    if (QFileInfo(path).exists() && capeImage.load(path)) {
                        m_capes[cape.id] = capeImage;
                    }
                }
            }
            populateCapeList();
            m_capeDownloadJob.reset();
        });
        job->start();
    }
}

void SkinSidebarWidget::populateCapeList()
{
    if (!m_acct) {
        return;
    }

    QString currentSelection;
    if (m_currentCapeIndex >= 0 && m_currentCapeIndex < m_capeEntries.size()) {
        currentSelection = m_capeEntries[m_currentCapeIndex].id;
    }

    auto& accountData = *m_acct->accountData();
    m_capeEntries.clear();
    m_capesIdx.clear();

    m_capeEntries.append({ QString(), tr("No Cape") });

    int index = 0;
    for (const auto& cape : accountData.minecraftProfile.capes) {
        index++;
        m_capeEntries.append({ cape.id, cape.alias });
        m_capesIdx[cape.id] = index;
    }

    QString desiredCape = currentSelection.isEmpty() ? accountData.minecraftProfile.currentCape : currentSelection;
    if (auto* skin = getSelectedSkin(); skin && !skin->getCapeId().isEmpty()) {
        desiredCape = skin->getCapeId();
    }
    int idx = m_capesIdx.value(desiredCape, 0);
    setCurrentCapeIndex(idx, 0);
    updateEnabledState();
}

void SkinSidebarWidget::updateCapeVisual(QLabel* label, int index)
{
    if (!label) {
        return;
    }
    if (index < 0 || index >= m_capeEntries.size()) {
        label->clear();
        return;
    }
    const auto& entry = m_capeEntries[index];
    auto cape = m_capes.value(entry.id, {});
    if (!cape.isNull()) {
        label->setText(QString());
        label->setPixmap(previewCapeImage(cape, m_elytraCB->isChecked()).scaled(60, 76, Qt::KeepAspectRatio, Qt::FastTransformation));
    } else {
        label->setPixmap(QPixmap());
        label->setText(QStringLiteral("—"));
    }
}

void SkinSidebarWidget::setCurrentCapeIndex(int index, int slideDirection)
{
    if (m_capeEntries.isEmpty()) {
        m_currentCapeIndex = 0;
        m_capeCurrentLabel->clear();
        m_capeCurrentLabel->move(0, 0);
        m_capeIncomingLabel->hide();
        m_capeNameLabel->setText(tr("No Cape"));
        if (m_skinPreview) {
            m_skinPreview->updateCape({});
        }
        return;
    }

    index = qBound(0, index, static_cast<int>(m_capeEntries.size()) - 1);

    if (m_capeAnim) {
        m_capeAnim->stop();
        m_capeAnim->deleteLater();
        m_capeAnim.clear();
        updateCapeVisual(m_capeCurrentLabel, m_currentCapeIndex);
        m_capeCurrentLabel->move(0, 0);
        m_capeIncomingLabel->hide();
    }

    bool shouldAnimate = (slideDirection != 0 && index != m_currentCapeIndex && m_capeViewport->isVisible());
    m_currentCapeIndex = index;

    const auto& entry = m_capeEntries[index];
    m_capeNameLabel->setText(entry.alias);

    auto cape = m_capes.value(entry.id, {});
    if (m_skinPreview) {
        m_skinPreview->updateCape(cape);
    }
    if (auto* skin = getSelectedSkin(); skin) {
        skin->setCapeId(entry.id);
        updatePreview(skin);
    }

    int w = m_capeViewport->width();
    int h = m_capeViewport->height();

    if (shouldAnimate) {
        m_capeCurrentLabel->setGeometry(0, 0, w, h);
        updateCapeVisual(m_capeIncomingLabel, index);

        int startX = slideDirection > 0 ? w : -w;
        int outEndX = slideDirection > 0 ? -w : w;

        m_capeIncomingLabel->setGeometry(startX, 0, w, h);
        m_capeIncomingLabel->show();

        auto* group = new QParallelAnimationGroup(this);

        auto* outAnim = new QPropertyAnimation(m_capeCurrentLabel, "pos", group);
        outAnim->setDuration(220);
        outAnim->setStartValue(QPoint(0, 0));
        outAnim->setEndValue(QPoint(outEndX, 0));
        outAnim->setEasingCurve(QEasingCurve::OutCubic);

        auto* inAnim = new QPropertyAnimation(m_capeIncomingLabel, "pos", group);
        inAnim->setDuration(220);
        inAnim->setStartValue(QPoint(startX, 0));
        inAnim->setEndValue(QPoint(0, 0));
        inAnim->setEasingCurve(QEasingCurve::OutCubic);

        group->addAnimation(outAnim);
        group->addAnimation(inAnim);
        m_capeAnim = group;

        connect(group, &QAbstractAnimation::finished, this, [this, group]() {
            if (m_capeAnim == group) {
                std::swap(m_capeCurrentLabel, m_capeIncomingLabel);
                m_capeCurrentLabel->move(0, 0);
                m_capeIncomingLabel->hide();
                m_capeAnim.clear();
            }
            group->deleteLater();
        });
        group->start();
    } else {
        m_capeCurrentLabel->setGeometry(0, 0, w, h);
        m_capeIncomingLabel->hide();
        updateCapeVisual(m_capeCurrentLabel, index);
    }
}

void SkinSidebarWidget::onPrevCapeClicked()
{
    if (m_capeEntries.size() <= 1) {
        return;
    }
    int prevIdx = (m_currentCapeIndex - 1 + static_cast<int>(m_capeEntries.size())) % static_cast<int>(m_capeEntries.size());
    setCurrentCapeIndex(prevIdx, -1);
}

void SkinSidebarWidget::onNextCapeClicked()
{
    if (m_capeEntries.size() <= 1) {
        return;
    }
    int nextIdx = (m_currentCapeIndex + 1) % static_cast<int>(m_capeEntries.size());
    setCurrentCapeIndex(nextIdx, 1);
}

void SkinSidebarWidget::onSteveBtnToggled(bool checked)
{
    if (auto* skin = getSelectedSkin(); skin) {
        skin->setModel(checked ? SkinModel::CLASSIC : SkinModel::SLIM);
        updatePreview(skin);
    }
}

void SkinSidebarWidget::onElytraToggled()
{
    if (m_skinPreview) {
        m_skinPreview->setElytraVisible(m_elytraCB->isChecked());
    }
    setCurrentCapeIndex(m_currentCapeIndex, 0);
}

void SkinSidebarWidget::loadCustomBackground()
{
    QString bgPath = APPLICATION->settings()->get("SkinPreviewBackground").toString();
    QImage bg;
    if (!bgPath.isEmpty() && QFileInfo::exists(bgPath)) {
        bg = prepareBackgroundImage(QImage(bgPath));
    }
    if (m_skinPreview) {
        m_skinPreview->setBackgroundImage(bg);
    }
    if (m_resetBgAction) {
        m_resetBgAction->setEnabled(!bg.isNull());
    }
}

void SkinSidebarWidget::onUploadBackgroundClicked()
{
    QStringList patterns;
    for (const auto& fmt : QImageReader::supportedImageFormats()) {
        patterns << QStringLiteral("*.") + QString::fromLatin1(fmt).toLower();
    }
    QString filter = tr("Images (%1)").arg(patterns.join(QLatin1Char(' ')));
    QString rawPath = QFileDialog::getOpenFileName(this, tr("Select Background Image"), QString(), filter);
    if (rawPath.isNull()) {
        return;
    }

    QImage loaded(rawPath);
    if (loaded.isNull()) {
        CustomMessageBox::selectable(this, tr("Invalid Background Image"),
                                     tr("Could not load the selected image file."), QMessageBox::Warning)
            ->show();
        return;
    }

    QImage prepared = prepareBackgroundImage(loaded);
    auto skinsDir = m_list ? m_list->getDir() : APPLICATION->settings()->get("SkinsDir").toString();
    auto bgDir = FS::PathCombine(skinsDir, "backgrounds");
    FS::ensureFolderPathExists(bgDir);
    auto savedPath = FS::PathCombine(bgDir, "custom_background.png");

    if (!prepared.save(savedPath, "PNG")) {
        CustomMessageBox::selectable(this, tr("Background Save Failed"),
                                     tr("Could not save the background image."), QMessageBox::Warning)
            ->show();
        return;
    }

    APPLICATION->settings()->set("SkinPreviewBackground", savedPath);
    if (m_skinPreview) {
        m_skinPreview->setBackgroundImage(prepared);
    }
    if (m_resetBgAction) {
        m_resetBgAction->setEnabled(true);
    }
}

void SkinSidebarWidget::onResetBackgroundClicked()
{
    APPLICATION->settings()->set("SkinPreviewBackground", QString());
    if (m_skinPreview) {
        m_skinPreview->setBackgroundImage(QImage());
    }
    if (m_resetBgAction) {
        m_resetBgAction->setEnabled(false);
    }
}

SkinModel* SkinSidebarWidget::getSelectedSkin()
{
    if (!m_list || m_selectedSkinKey.isEmpty()) {
        return nullptr;
    }
    return m_list->skin(m_selectedSkinKey);
}

QHash<QString, QImage> SkinSidebarWidget::capes()
{
    return m_capes;
}
