#include "mainwindow.h"
#include "sanitizer.h"
#include "translations.h"

#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeySequence>
#include <QMessageBox>
#include <QNetworkRequest>
#include <QProcess>
#include <QShortcut>
#include <QSplitter>
#include <QStandardPaths>
#include <QSysInfo>
#include <QTextCursor>
#include <QUrl>
#include <QVBoxLayout>

namespace {

QString findTsharkPath() {
    QString found = QStandardPaths::findExecutable("tshark");
    if (!found.isEmpty()) return found;

    const QStringList candidates = {
        "/usr/bin/tshark",
        "/usr/local/bin/tshark",
        "/opt/homebrew/bin/tshark",
        "/Applications/Wireshark.app/Contents/MacOS/tshark",
        "C:/Program Files/Wireshark/tshark.exe",
        "C:/Program Files (x86)/Wireshark/tshark.exe"
    };
    for (const QString& p : candidates) {
        if (QFileInfo::exists(p) && QFileInfo(p).isFile()) {
            return p;
        }
    }
    return {};
}

bool exportPcapToJsonHelper(const QString& pcapPath,
                            const QString& jsonPath,
                            const QString& lang,
                            QString& outEngine,
                            int& outCount,
                            QString& outError,
                            int maxPackets = 1000) {
    QString tshark = findTsharkPath();
    if (!tshark.isEmpty()) {
        static const QStringList fields = {
            "frame.number", "frame.time_relative", "ip.src", "ip.dst",
            "_ws.col.Protocol", "tcp.srcport", "tcp.dstport",
            "udp.srcport", "udp.dstport", "dns.qry.name",
            "http.host", "http.request.method", "http.request.uri",
            "tls.handshake.extensions_server_name", "_ws.col.Info"
        };

        QStringList args = {"-r", pcapPath, "-c", QString::number(maxPackets), "-T", "json"};
        for (const QString& f : fields) {
            args << "-e" << f;
        }

        QProcess proc;
        proc.start(tshark, args);
        if (proc.waitForFinished(120000) && proc.exitCode() == 0) {
            QByteArray raw = proc.readAllStandardOutput();
            QJsonDocument doc = QJsonDocument::fromJson(raw);
            if (doc.isArray()) {
                QJsonArray cleaned;
                for (const QJsonValue& val : doc.array()) {
                    QJsonObject layers = val.toObject().value("_source").toObject().value("layers").toObject();
                    QJsonObject flat;
                    for (auto it = layers.begin(); it != layers.end(); ++it) {
                        if (it.value().isArray()) {
                            QJsonArray arr = it.value().toArray();
                            if (arr.size() == 1) {
                                flat.insert(it.key(), arr.at(0));
                            } else if (!arr.isEmpty()) {
                                flat.insert(it.key(), arr);
                            }
                        } else if (!it.value().isNull()) {
                            flat.insert(it.key(), it.value());
                        }
                    }
                    if (!flat.isEmpty()) cleaned.append(flat);
                }

                QFile f(jsonPath);
                if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                    f.write(QJsonDocument(cleaned).toJson(QJsonDocument::Indented));
                    f.close();
                    outEngine = "tshark";
                    outCount = cleaned.size();
                    return true;
                }
            }
        }
    }

    std::string err;
    int count = 0;
    if (PcapSanitizer::exportFallbackJson(pcapPath.toStdString(), jsonPath.toStdString(), maxPackets, count, err)) {
        outEngine = trKey(lang, "engine_fallback");
        outCount = count;
        return true;
    }
    outError = QString::fromStdString(err);
    return false;
}

} // namespace

DropZone::DropZone(QWidget* parent) : QLabel(parent) {
    setAlignment(Qt::AlignCenter);
    setAcceptDrops(true);
    setCursor(Qt::PointingHandCursor);
    setDefaultStyle();
}

void DropZone::setDefaultStyle() {
    setStyleSheet(R"(
        QLabel {
            border: 2px dashed #38BDF8;
            border-radius: 14px;
            background-color: #161E2E;
            color: #E2E8F0;
            font-size: 14px;
            font-weight: 500;
            padding: 16px 14px;
        }
        QLabel:hover {
            border-color: #F5C542;
            background-color: #1C263B;
        }
    )");
}

void DropZone::setActiveStyle() {
    setStyleSheet(R"(
        QLabel {
            border: 2px dashed #10B981;
            border-radius: 14px;
            background-color: #122923;
            color: #FFFFFF;
            font-size: 14px;
            font-weight: bold;
            padding: 16px 14px;
        }
    )");
}

QStringList DropZone::extractValidFiles(const QMimeData* mime) {
    QStringList valid;
    if (!mime || !mime->hasUrls()) return valid;

    static const QStringList allowed = {"pcap", "pcapng", "cap"};
    for (const QUrl& url : mime->urls()) {
        if (!url.isLocalFile()) continue;
        QFileInfo fi(url.toLocalFile());
        if (fi.isFile() && allowed.contains(fi.suffix().toLower())) {
            QString abs = fi.absoluteFilePath();
            if (!valid.contains(abs)) valid.append(abs);
        }
    }
    return valid;
}

void DropZone::dragEnterEvent(QDragEnterEvent* event) {
    if (!extractValidFiles(event->mimeData()).isEmpty()) {
        event->acceptProposedAction();
        setActiveStyle();
    } else {
        event->ignore();
    }
}

void DropZone::dragLeaveEvent(QDragLeaveEvent* event) {
    setDefaultStyle();
    QLabel::dragLeaveEvent(event);
}

void DropZone::dropEvent(QDropEvent* event) {
    setDefaultStyle();
    QStringList files = extractValidFiles(event->mimeData());
    if (!files.isEmpty()) {
        emit filesDropped(files);
    }
}

void DropZone::mousePressEvent(QMouseEvent* event) {
    if (event->button() == Qt::LeftButton) {
        emit clicked();
    }
    QLabel::mousePressEvent(event);
}

BatchSanitizeWorker::BatchSanitizeWorker(const QStringList& files,
                                         bool anonymizePublicIps,
                                         bool autoExportJson,
                                         const QString& lang,
                                         QObject* parent)
    : QThread(parent),
      m_files(files),
      m_anonymizePublicIps(anonymizePublicIps),
      m_autoExportJson(autoExportJson),
      m_lang(lang) {}

void BatchSanitizeWorker::run() {
    QStringList sanitizedOutputs;
    QStringList jsonOutputs;
    int ok = 0;
    int fail = 0;
    int total = m_files.size();

    for (int i = 0; i < total; ++i) {
        if (isInterruptionRequested()) {
            emit logMessage(trKey(m_lang, "worker_stopped"));
            break;
        }

        QFileInfo fi(m_files.at(i));
        emit logMessage(trKey(m_lang, "worker_sanitizing").arg(i + 1).arg(total).arg(fi.fileName()));

        QString outPcap = fi.absolutePath() + "/" + fi.completeBaseName() + "_safe.pcap";
        PcapSanitizer sanitizer(m_anonymizePublicIps);
        std::string err;

        if (sanitizer.sanitizeFile(fi.absoluteFilePath().toStdString(), outPcap.toStdString(), err)) {
            sanitizedOutputs.append(outPcap);
            ok++;
            const auto& st = sanitizer.stats();
            emit logMessage(trKey(m_lang, "worker_sanitize_ok")
                                .arg(st.totalPackets)
                                .arg(st.anonymizedIps)
                                .arg(st.anonymizedMacs)
                                .arg(st.redactedPayloads));
            emit logMessage(trKey(m_lang, "worker_saved_to").arg(outPcap));

            if (m_autoExportJson) {
                QString outJson = fi.absolutePath() + "/" + fi.completeBaseName() + "_safe.json";
                QString engine;
                QString jErr;
                int pktCount = 0;
                if (exportPcapToJsonHelper(outPcap, outJson, m_lang, engine, pktCount, jErr)) {
                    jsonOutputs.append(outJson);
                    emit logMessage(trKey(m_lang, "worker_json_ok")
                                        .arg(engine)
                                        .arg(pktCount)
                                        .arg(QFileInfo(outJson).fileName()));
                } else {
                    emit logMessage(trKey(m_lang, "worker_err").arg(jErr));
                }
            }
        } else {
            fail++;
            emit logMessage(trKey(m_lang, "worker_err").arg(QString::fromStdString(err)));
        }
        emit progressUpdated(i + 1, total);
    }

    emit batchFinished(sanitizedOutputs, jsonOutputs, ok, fail);
}

BatchJsonExportWorker::BatchJsonExportWorker(const QStringList& pcapFiles,
                                             const QString& lang,
                                             QObject* parent)
    : QThread(parent), m_pcapFiles(pcapFiles), m_lang(lang) {}

void BatchJsonExportWorker::run() {
    QStringList jsonOutputs;
    int ok = 0;
    int fail = 0;
    int total = m_pcapFiles.size();

    for (int i = 0; i < total; ++i) {
        if (isInterruptionRequested()) {
            emit logMessage(trKey(m_lang, "worker_stopped"));
            break;
        }
        QFileInfo fi(m_pcapFiles.at(i));
        QString outJson = fi.absolutePath() + "/" + fi.completeBaseName() + ".json";
        emit logMessage(trKey(m_lang, "worker_exporting").arg(i + 1).arg(total).arg(fi.fileName()));

        QString engine;
        QString err;
        int pktCount = 0;
        if (exportPcapToJsonHelper(fi.absoluteFilePath(), outJson, m_lang, engine, pktCount, err)) {
            jsonOutputs.append(outJson);
            ok++;
            emit logMessage(trKey(m_lang, "worker_json_ok").arg(engine).arg(pktCount).arg(outJson));
        } else {
            fail++;
            emit logMessage(trKey(m_lang, "worker_err").arg(err));
        }
        emit progressUpdated(i + 1, total);
    }

    emit exportFinished(jsonOutputs, ok, fail);
}

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent),
      m_settings("TheHackers", "PcapSanitizerStudioCpp") {
    m_currentLang = m_settings.value("language", "ar").toString();

    setMinimumSize(640, 480);
    setMaximumSize(16777215, 16777215);
    setWindowFlags(Qt::Window | Qt::WindowMinimizeButtonHint |
                   Qt::WindowMaximizeButtonHint | Qt::WindowCloseButtonHint);

    m_netManager = new QNetworkAccessManager(this);

    auto* rootWidget = new QWidget(this);
    setCentralWidget(rootWidget);
    auto* rootLayout = new QVBoxLayout(rootWidget);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);

    auto* contentWidget = new QWidget(this);
    auto* layout = new QVBoxLayout(contentWidget);
    layout->setSpacing(9);
    layout->setContentsMargins(18, 12, 18, 10);

    auto* topBar = new QFrame(this);
    topBar->setObjectName("topBar");
    auto* topBarLayout = new QHBoxLayout(topBar);
    topBarLayout->setContentsMargins(12, 7, 12, 7);
    topBarLayout->setSpacing(10);

    m_headerTitleLabel = new QLabel(this);
    m_headerTitleLabel->setStyleSheet("color: #38BDF8; font-size: 15px; font-weight: bold;");

    m_fullscreenBtn = new QPushButton(this);
    m_fullscreenBtn->setObjectName("neutralBtn");
    m_fullscreenBtn->setFixedHeight(32);
    connect(m_fullscreenBtn, &QPushButton::clicked, this, &MainWindow::toggleFullscreen);

    m_langLabel = new QLabel(this);
    m_langLabel->setStyleSheet("color: #CBD5E1; font-weight: bold;");

    m_langCombo = new QComboBox(this);
    m_langCombo->setMinimumWidth(165);
    for (const auto& pair : supportedLanguages()) {
        m_langCombo->addItem(pair.second, pair.first);
    }
    int langIdx = m_langCombo->findData(m_currentLang);
    if (langIdx >= 0) m_langCombo->setCurrentIndex(langIdx);
    connect(m_langCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &MainWindow::onLanguageChanged);

    topBarLayout->addWidget(m_headerTitleLabel);
    topBarLayout->addStretch();
    topBarLayout->addWidget(m_fullscreenBtn);
    topBarLayout->addWidget(m_langLabel);
    topBarLayout->addWidget(m_langCombo);
    layout->addWidget(topBar);

    auto* f11Shortcut = new QShortcut(QKeySequence(Qt::Key_F11), this);
    connect(f11Shortcut, &QShortcut::activated, this, &MainWindow::toggleFullscreen);

    auto* escShortcut = new QShortcut(QKeySequence(Qt::Key_Escape), this);
    connect(escShortcut, &QShortcut::activated, this, &MainWindow::exitFullscreenIfActive);

    m_dropZone = new DropZone(this);
    connect(m_dropZone, &DropZone::filesDropped, this, &MainWindow::startBatchSanitization);
    connect(m_dropZone, &DropZone::clicked, this, &MainWindow::openFilesDialog);
    layout->addWidget(m_dropZone);

    auto* optionsRow = new QHBoxLayout();
    optionsRow->setSpacing(14);
    m_allIpsCheck = new QCheckBox(this);
    m_autoJsonCheck = new QCheckBox(this);
    m_autoJsonCheck->setChecked(true);
    m_autoOllamaCheck = new QCheckBox(this);
    m_autoOllamaCheck->setChecked(false);
    optionsRow->addWidget(m_allIpsCheck);
    optionsRow->addWidget(m_autoJsonCheck);
    optionsRow->addWidget(m_autoOllamaCheck);
    optionsRow->addStretch();
    layout->addLayout(optionsRow);

    auto* buttonsRow = new QHBoxLayout();
    buttonsRow->setSpacing(10);

    m_browseBtn = new QPushButton(this);
    m_browseBtn->setObjectName("primaryBtn");
    m_browseBtn->setFixedHeight(36);
    connect(m_browseBtn, &QPushButton::clicked, this, &MainWindow::openFilesDialog);

    m_exportJsonBtn = new QPushButton(this);
    m_exportJsonBtn->setObjectName("jsonBtn");
    m_exportJsonBtn->setFixedHeight(36);
    connect(m_exportJsonBtn, &QPushButton::clicked, this, &MainWindow::handleJsonExport);

    m_stopBtn = new QPushButton(this);
    m_stopBtn->setObjectName("dangerBtn");
    m_stopBtn->setFixedHeight(36);
    m_stopBtn->setEnabled(false);
    connect(m_stopBtn, &QPushButton::clicked, this, &MainWindow::cancelCurrentTask);

    m_clearBtn = new QPushButton(this);
    m_clearBtn->setObjectName("neutralBtn");
    m_clearBtn->setFixedHeight(36);
    connect(m_clearBtn, &QPushButton::clicked, this, &MainWindow::clearAllViews);

    buttonsRow->addWidget(m_browseBtn, 2);
    buttonsRow->addWidget(m_exportJsonBtn, 2);
    buttonsRow->addWidget(m_stopBtn, 1);
    buttonsRow->addWidget(m_clearBtn, 1);
    layout->addLayout(buttonsRow);

    auto* ollamaBar = new QFrame(this);
    ollamaBar->setObjectName("ollamaBar");
    auto* ollamaLayout = new QHBoxLayout(ollamaBar);
    ollamaLayout->setContentsMargins(10, 7, 10, 7);
    ollamaLayout->setSpacing(8);

    m_ollamaTitleLabel = new QLabel(this);
    m_ollamaTitleLabel->setStyleSheet("color: #F5C542; font-weight: bold;");

    m_ollamaUrlInput = new QLineEdit("http://localhost:11434", this);
    m_ollamaUrlInput->setLayoutDirection(Qt::LeftToRight);
    m_ollamaUrlInput->setMinimumWidth(145);
    m_ollamaUrlInput->setMaximumWidth(210);

    m_modelCombo = new QComboBox(this);
    m_modelCombo->setLayoutDirection(Qt::LeftToRight);
    m_modelCombo->setMinimumWidth(145);
    m_modelCombo->setEditable(true);
    m_modelCombo->addItems({"qwen2.5-coder:3b", "llama3.2", "dolphin-mistral", "phi3"});

    m_refreshModelsBtn = new QPushButton(this);
    m_refreshModelsBtn->setObjectName("neutralBtn");
    m_refreshModelsBtn->setFixedHeight(34);
    connect(m_refreshModelsBtn, &QPushButton::clicked, this, [this]() { refreshOllamaModels(false); });

    m_analyzeAiBtn = new QPushButton(this);
    m_analyzeAiBtn->setObjectName("aiBtn");
    m_analyzeAiBtn->setFixedHeight(34);
    connect(m_analyzeAiBtn, &QPushButton::clicked, this, [this]() { handleOllamaAnalysis(); });

    m_saveReportBtn = new QPushButton(this);
    m_saveReportBtn->setObjectName("neutralBtn");
    m_saveReportBtn->setFixedHeight(34);
    connect(m_saveReportBtn, &QPushButton::clicked, this, &MainWindow::saveAiReport);

    ollamaLayout->addWidget(m_ollamaTitleLabel);
    ollamaLayout->addWidget(m_ollamaUrlInput);
    ollamaLayout->addWidget(m_modelCombo);
    ollamaLayout->addWidget(m_refreshModelsBtn);
    ollamaLayout->addWidget(m_analyzeAiBtn, 1);
    ollamaLayout->addWidget(m_saveReportBtn);
    layout->addWidget(ollamaBar);

    m_progress = new QProgressBar(this);
    m_progress->setVisible(false);
    m_progress->setTextVisible(true);
    m_progress->setAlignment(Qt::AlignCenter);
    layout->addWidget(m_progress);

    auto* splitter = new QSplitter(Qt::Horizontal, this);
    m_logBox = new QTextEdit(this);
    m_logBox->setReadOnly(true);

    m_aiReportBox = new QTextEdit(this);
    m_aiReportBox->setReadOnly(true);

    splitter->addWidget(m_logBox);
    splitter->addWidget(m_aiReportBox);
    splitter->setSizes({450, 530});
    layout->addWidget(splitter, 1);

    rootLayout->addWidget(contentWidget, 1);

    auto* footerBar = new QFrame(this);
    footerBar->setObjectName("footerBar");
    footerBar->setFixedHeight(40);
    auto* footerLayout = new QHBoxLayout(footerBar);
    footerLayout->setContentsMargins(10, 0, 10, 0);
    footerLayout->setAlignment(Qt::AlignCenter);

    auto* footerLabel = new QLabel(this);
    footerLabel->setMinimumWidth(0);
    footerLabel->setLayoutDirection(Qt::LeftToRight);
    footerLabel->setTextFormat(Qt::RichText);
    footerLabel->setAlignment(Qt::AlignCenter);
    footerLabel->setWordWrap(false);
    footerLabel->setOpenExternalLinks(true);
    footerLabel->setText(QString::fromUtf8(
        "<span style=\"white-space: nowrap; font-size: 12px; letter-spacing: 0.2px;\">"
        "<span style=\"color: #94A3B8;\">© 2026</span> "
        "<span style=\"color: #38BDF8; font-weight: bold;\">The hackers</span> "
        "<span style=\"color: #F8FAFC; font-weight: bold;\">Ali Al-Kazaly (علي عاصف)</span> "
        "<span style=\"color: #64748B;\">–</span> "
        "<span style=\"color: #F5C542; font-weight: bold;\">aLi GeNiUs</span>"
        "<span style=\"color: #334155;\"> &nbsp;|&nbsp; </span>"
        "<a href=\"https://www.youtube.com/@aLiGeNiUs.TheHackers\" "
        "style=\"color: #22D3EE; text-decoration: none; font-weight: bold;\">"
        "🔗 https://www.youtube.com/@aLiGeNiUs.TheHackers</a>"
        "</span>"
    ));
    footerLayout->addWidget(footerLabel);
    rootLayout->addWidget(footerBar, 0);

    applyStyles();
    applyLanguage();
    logEnvironmentStatus();
    refreshOllamaModels(true);
}

MainWindow::~MainWindow() {
    if (m_activeWorker && m_activeWorker->isRunning()) {
        m_activeWorker->requestInterruption();
        m_activeWorker->wait(3000);
    }
    if (m_activeReply) {
        m_ollamaCancelled = true;
        m_activeReply->abort();
    }
}

void MainWindow::applyStyles() {
    setStyleSheet(R"(
        QMainWindow, QWidget {
            background-color: #0F141F;
            color: #E2E8F0;
            font-size: 13px;
        }
        QFrame#topBar, QFrame#ollamaBar {
            background-color: #131A29;
            border: 1px solid #1E293B;
            border-radius: 9px;
        }
        QCheckBox {
            color: #CBD5E1;
            spacing: 8px;
        }
        QLineEdit, QComboBox {
            background-color: #090D16;
            border: 1px solid #2A364F;
            border-radius: 6px;
            padding: 5px 8px;
            color: #F8FAFC;
        }
        QPushButton {
            border: none;
            border-radius: 7px;
            font-weight: bold;
            padding: 0 11px;
        }
        QPushButton#primaryBtn { background-color: #0284C7; color: #FFFFFF; }
        QPushButton#primaryBtn:hover { background-color: #0369A1; }
        QPushButton#jsonBtn { background-color: #059669; color: #FFFFFF; }
        QPushButton#jsonBtn:hover { background-color: #047857; }
        QPushButton#aiBtn { background-color: #7C3AED; color: #FFFFFF; }
        QPushButton#aiBtn:hover { background-color: #6D28D9; }
        QPushButton#dangerBtn { background-color: #DC2626; color: #FFFFFF; }
        QPushButton#dangerBtn:hover { background-color: #B91C1C; }
        QPushButton#neutralBtn { background-color: #334155; color: #E2E8F0; }
        QPushButton#neutralBtn:hover { background-color: #475569; }
        QPushButton:disabled { background-color: #1E293B; color: #64748B; }
        QTextEdit {
            background-color: #090D16;
            border: 1px solid #1E293B;
            border-radius: 8px;
            padding: 10px;
            color: #E2E8F0;
            font-family: "JetBrains Mono", "Consolas", "Menlo", monospace;
            font-size: 12.5px;
        }
        QProgressBar {
            border: 1px solid #1E293B;
            border-radius: 6px;
            background-color: #090D16;
            color: #F8FAFC;
            height: 18px;
            font-weight: bold;
        }
        QProgressBar::chunk { background-color: #10B981; border-radius: 5px; }
        QFrame#footerBar {
            background-color: #000000;
            border-top: 1px solid #2A2414;
        }
    )");
}

void MainWindow::applyLanguage() {
    setLayoutDirection(m_currentLang == "ar" ? Qt::RightToLeft : Qt::LeftToRight);
    m_ollamaUrlInput->setLayoutDirection(Qt::LeftToRight);
    m_modelCombo->setLayoutDirection(Qt::LeftToRight);

    setWindowTitle(trKey(m_currentLang, "window_title"));
    m_headerTitleLabel->setText(trKey(m_currentLang, "header_title"));
    m_langLabel->setText(trKey(m_currentLang, "lang_label"));
    updateFullscreenButtonText();
    m_dropZone->setText(trKey(m_currentLang, "drop_zone"));
    m_allIpsCheck->setText(trKey(m_currentLang, "chk_all_ips"));
    m_autoJsonCheck->setText(trKey(m_currentLang, "chk_auto_json"));
    m_autoOllamaCheck->setText(trKey(m_currentLang, "chk_auto_ollama"));
    m_browseBtn->setText(trKey(m_currentLang, "btn_browse"));
    m_exportJsonBtn->setText(trKey(m_currentLang, "btn_export_json"));
    m_stopBtn->setText(trKey(m_currentLang, "btn_stop"));
    m_clearBtn->setText(trKey(m_currentLang, "btn_clear"));
    m_ollamaTitleLabel->setText(trKey(m_currentLang, "ollama_title"));
    m_ollamaUrlInput->setPlaceholderText(trKey(m_currentLang, "ollama_url_placeholder"));
    m_refreshModelsBtn->setText(trKey(m_currentLang, "btn_refresh_models"));
    m_analyzeAiBtn->setText(trKey(m_currentLang, "btn_analyze_ai"));
    m_saveReportBtn->setText(trKey(m_currentLang, "btn_save_report"));
    m_logBox->setPlaceholderText(trKey(m_currentLang, "log_placeholder"));
    m_aiReportBox->setPlaceholderText(trKey(m_currentLang, "report_placeholder"));
}

void MainWindow::updateFullscreenButtonText() {
    m_fullscreenBtn->setText(trKey(m_currentLang, isFullScreen() ? "btn_exit_fullscreen" : "btn_fullscreen"));
}

void MainWindow::toggleFullscreen() {
    if (isFullScreen()) {
        if (m_wasMaximizedBeforeFullscreen) showMaximized();
        else showNormal();
    } else {
        m_wasMaximizedBeforeFullscreen = isMaximized();
        showFullScreen();
    }
    updateFullscreenButtonText();
}

void MainWindow::exitFullscreenIfActive() {
    if (isFullScreen()) toggleFullscreen();
}

void MainWindow::changeEvent(QEvent* event) {
    if (event->type() == QEvent::WindowStateChange) {
        updateFullscreenButtonText();
    }
    QMainWindow::changeEvent(event);
}

void MainWindow::onLanguageChanged(int index) {
    QString code = m_langCombo->itemData(index).toString();
    if (!code.isEmpty() && code != m_currentLang) {
        m_currentLang = code;
        m_settings.setValue("language", m_currentLang);
        applyLanguage();
    }
}

void MainWindow::logEnvironmentStatus() {
    m_logBox->append(trKey(m_currentLang, "env_os").arg(QSysInfo::prettyProductName()));
    QString tshark = findTsharkPath();
    if (!tshark.isEmpty()) {
        m_logBox->append(trKey(m_currentLang, "env_tshark_ok").arg(tshark));
    } else {
        m_logBox->append(trKey(m_currentLang, "env_tshark_missing"));
    }
}

bool MainWindow::isBusy() const {
    return (m_activeWorker && m_activeWorker->isRunning()) || (m_activeReply != nullptr);
}

void MainWindow::setBusy(bool busy, int totalItems) {
    m_dropZone->setEnabled(!busy);
    m_browseBtn->setEnabled(!busy);
    m_exportJsonBtn->setEnabled(!busy);
    m_analyzeAiBtn->setEnabled(!busy);
    m_refreshModelsBtn->setEnabled(!busy);
    m_langCombo->setEnabled(!busy);
    m_allIpsCheck->setEnabled(!busy);
    m_autoJsonCheck->setEnabled(!busy);
    m_autoOllamaCheck->setEnabled(!busy);
    m_stopBtn->setEnabled(busy);

    m_progress->setVisible(busy);
    if (busy) {
        if (totalItems > 0) {
            m_progress->setRange(0, totalItems);
            m_progress->setValue(0);
            m_progress->setFormat(QString("0 / %1").arg(totalItems));
        } else {
            m_progress->setRange(0, 0);
        }
    }
}

void MainWindow::openFilesDialog() {
    if (isBusy()) return;
    QStringList files = QFileDialog::getOpenFileNames(
        this,
        trKey(m_currentLang, "dlg_select_pcap_title"),
        "",
        trKey(m_currentLang, "dlg_pcap_filter"));
    if (!files.isEmpty()) startBatchSanitization(files);
}

void MainWindow::startBatchSanitization(const QStringList& files) {
    if (isBusy() || files.isEmpty()) return;

    m_lastSanitizedFiles.clear();
    m_lastJsonFiles.clear();
    setBusy(true, files.size());
    m_logBox->append(trKey(m_currentLang, "log_batch_start").arg(files.size()));

    auto* worker = new BatchSanitizeWorker(
        files, m_allIpsCheck->isChecked(), m_autoJsonCheck->isChecked(), m_currentLang, this);
    connect(worker, &BatchSanitizeWorker::logMessage, m_logBox, &QTextEdit::append);
    connect(worker, &BatchSanitizeWorker::progressUpdated, this, [this](int cur, int tot) {
        m_progress->setValue(cur);
        m_progress->setFormat(QString("%1 / %2").arg(cur).arg(tot));
    });
    connect(worker, &BatchSanitizeWorker::batchFinished, this, &MainWindow::onSanitizeFinished);
    connect(worker, &QThread::finished, worker, &QObject::deleteLater);

    m_activeWorker = worker;
    worker->start();
}

void MainWindow::onSanitizeFinished(const QStringList& pcaps,
                                    const QStringList& jsons,
                                    int ok,
                                    int fail) {
    m_lastSanitizedFiles = pcaps;
    if (!jsons.isEmpty()) m_lastJsonFiles = jsons;
    m_activeWorker = nullptr;
    setBusy(false);
    m_logBox->append(trKey(m_currentLang, "log_sanitize_done").arg(ok).arg(fail));

    if (m_autoOllamaCheck->isChecked() && !jsons.isEmpty()) {
        m_logBox->append(trKey(m_currentLang, "log_auto_ollama").arg(jsons.size()));
        handleOllamaAnalysis(jsons);
    }
}

void MainWindow::handleJsonExport() {
    if (isBusy()) return;

    QStringList targets = m_lastSanitizedFiles;
    if (targets.isEmpty()) {
        targets = QFileDialog::getOpenFileNames(
            this,
            trKey(m_currentLang, "dlg_select_json_export_title"),
            "",
            trKey(m_currentLang, "dlg_pcap_filter"));
    }
    if (targets.isEmpty()) return;

    setBusy(true, targets.size());
    m_logBox->append(trKey(m_currentLang, "log_json_start").arg(targets.size()));

    auto* worker = new BatchJsonExportWorker(targets, m_currentLang, this);
    connect(worker, &BatchJsonExportWorker::logMessage, m_logBox, &QTextEdit::append);
    connect(worker, &BatchJsonExportWorker::progressUpdated, this, [this](int cur, int tot) {
        m_progress->setValue(cur);
        m_progress->setFormat(QString("%1 / %2").arg(cur).arg(tot));
    });
    connect(worker, &BatchJsonExportWorker::exportFinished, this, &MainWindow::onJsonFinished);
    connect(worker, &QThread::finished, worker, &QObject::deleteLater);

    m_activeWorker = worker;
    worker->start();
}

void MainWindow::onJsonFinished(const QStringList& jsons, int ok, int fail) {
    m_lastJsonFiles = jsons;
    m_activeWorker = nullptr;
    setBusy(false);
    m_logBox->append(trKey(m_currentLang, "log_json_done").arg(ok).arg(fail));

    if (m_autoOllamaCheck->isChecked() && !jsons.isEmpty()) {
        m_logBox->append(trKey(m_currentLang, "log_auto_ollama").arg(jsons.size()));
        handleOllamaAnalysis(jsons);
    }
}

void MainWindow::refreshOllamaModels(bool silent) {
    QString baseUrl = m_ollamaUrlInput->text().trimmed();
    while (baseUrl.endsWith('/')) baseUrl.chop(1);
    if (baseUrl.isEmpty()) return;

    QNetworkRequest req(QUrl(baseUrl + "/api/tags"));
    QNetworkReply* reply = m_netManager->get(req);
    connect(reply, &QNetworkReply::finished, this, [this, reply, silent, baseUrl]() {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) {
            if (!silent) {
                m_logBox->append(trKey(m_currentLang, "ollama_conn_err").arg(baseUrl));
            }
            return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        QJsonArray arr = doc.object().value("models").toArray();
        QStringList models;
        for (const QJsonValue& v : arr) {
            QString name = v.toObject().value("name").toString();
            if (!name.isEmpty()) models.append(name);
        }
        if (!models.isEmpty()) {
            QString current = m_modelCombo->currentText();
            m_modelCombo->clear();
            m_modelCombo->addItems(models);
            if (models.contains(current)) m_modelCombo->setCurrentText(current);
            if (!silent) {
                m_logBox->append(trKey(m_currentLang, "ollama_models_loaded").arg(models.size()));
            }
        } else if (!silent) {
            m_logBox->append(trKey(m_currentLang, "ollama_no_models"));
        }
    });
}

void MainWindow::handleOllamaAnalysis(const QStringList& autoFiles) {
    if (isBusy()) return;

    QStringList targets = !autoFiles.isEmpty() ? autoFiles : m_lastJsonFiles;
    if (targets.isEmpty()) {
        targets = QFileDialog::getOpenFileNames(
            this,
            trKey(m_currentLang, "dlg_select_json_ai_title"),
            "",
            trKey(m_currentLang, "dlg_json_filter"));
    }
    if (targets.isEmpty()) return;

    QString model = m_modelCombo->currentText().trimmed();
    if (model.isEmpty()) {
        QMessageBox::warning(this, trKey(m_currentLang, "dlg_warn_title"),
                             trKey(m_currentLang, "dlg_warn_no_model"));
        return;
    }

    m_pendingOllamaFiles = targets;
    m_ollamaTotalCount = targets.size();
    m_ollamaCurrentIndex = 0;
    m_ollamaCancelled = false;

    setBusy(true, 0);
    m_logBox->append(trKey(m_currentLang, "log_ollama_start").arg(targets.size()).arg(model));
    startNextOllamaFile();
}

void MainWindow::startNextOllamaFile() {
    if (m_ollamaCancelled || m_pendingOllamaFiles.isEmpty()) {
        m_activeReply = nullptr;
        setBusy(false);
        if (!m_ollamaCancelled) {
            m_logBox->append(trKey(m_currentLang, "ollama_done"));
        }
        return;
    }

    QString jsonPath = m_pendingOllamaFiles.takeFirst();
    m_ollamaCurrentIndex++;

    QFile file(jsonPath);
    if (!file.open(QIODevice::ReadOnly)) {
        m_logBox->append(trKey(m_currentLang, "worker_err").arg(jsonPath));
        startNextOllamaFile();
        return;
    }

    QString rawText = QString::fromUtf8(file.readAll());
    file.close();
    if (rawText.size() > 45000) {
        rawText = rawText.left(45000) + "\n... [truncated]";
    }

    QString model = m_modelCombo->currentText().trimmed();
    appendAiChunk(trKey(m_currentLang, "ollama_header")
                      .arg(m_ollamaCurrentIndex)
                      .arg(m_ollamaTotalCount)
                      .arg(QFileInfo(jsonPath).fileName())
                      .arg(model));

    QString baseUrl = m_ollamaUrlInput->text().trimmed();
    while (baseUrl.endsWith('/')) baseUrl.chop(1);

    QJsonObject payload;
    payload["model"] = model;
    payload["prompt"] = trKey(m_currentLang, "ollama_prompt") + rawText;
    payload["stream"] = true;

    QNetworkRequest req(QUrl(baseUrl + "/api/generate"));
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");

    m_streamBuffer.clear();
    m_activeReply = m_netManager->post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));
    connect(m_activeReply, &QNetworkReply::readyRead, this, &MainWindow::onOllamaReadyRead);
    connect(m_activeReply, &QNetworkReply::finished, this, &MainWindow::onOllamaReplyFinished);
}

void MainWindow::onOllamaReadyRead() {
    if (!m_activeReply) return;
    m_streamBuffer.append(m_activeReply->readAll());

    int nlPos = -1;
    while ((nlPos = m_streamBuffer.indexOf('\n')) != -1) {
        QByteArray line = m_streamBuffer.left(nlPos).trimmed();
        m_streamBuffer.remove(0, nlPos + 1);
        if (line.isEmpty()) continue;

        QJsonDocument doc = QJsonDocument::fromJson(line);
        if (doc.isObject()) {
            QString token = doc.object().value("response").toString();
            if (!token.isEmpty()) appendAiChunk(token);
        }
    }
}

void MainWindow::onOllamaReplyFinished() {
    QNetworkReply* reply = m_activeReply;
    m_activeReply = nullptr;
    if (!reply) return;

    auto err = reply->error();
    QString errStr = reply->errorString();
    reply->deleteLater();

    if (m_ollamaCancelled || err == QNetworkReply::OperationCanceledError) {
        m_pendingOllamaFiles.clear();
        setBusy(false);
        return;
    }

    if (err != QNetworkReply::NoError) {
        m_pendingOllamaFiles.clear();
        setBusy(false);
        m_logBox->append(trKey(m_currentLang, "ollama_err").arg(errStr));
        return;
    }

    appendAiChunk("\n\n");
    startNextOllamaFile();
}

void MainWindow::appendAiChunk(const QString& text) {
    QTextCursor cursor = m_aiReportBox->textCursor();
    cursor.movePosition(QTextCursor::End);
    cursor.insertText(text);
    m_aiReportBox->setTextCursor(cursor);
    m_aiReportBox->ensureCursorVisible();
}

void MainWindow::saveAiReport() {
    QString content = m_aiReportBox->toPlainText().trimmed();
    if (content.isEmpty()) {
        QMessageBox::information(this, trKey(m_currentLang, "dlg_no_report_title"),
                                 trKey(m_currentLang, "dlg_no_report_body"));
        return;
    }
    QString path = QFileDialog::getSaveFileName(
        this,
        trKey(m_currentLang, "dlg_save_report_title"),
        "pcap_security_report.md",
        "Markdown Files (*.md);;Text Files (*.txt)");
    if (!path.isEmpty()) {
        QFile f(path);
        if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            f.write(content.toUtf8());
            f.close();
            m_logBox->append(trKey(m_currentLang, "dlg_report_saved").arg(path));
        }
    }
}

void MainWindow::clearAllViews() {
    m_logBox->clear();
    m_aiReportBox->clear();
}

void MainWindow::cancelCurrentTask() {
    if (m_activeWorker && m_activeWorker->isRunning()) {
        m_activeWorker->requestInterruption();
        m_stopBtn->setEnabled(false);
        m_logBox->append(trKey(m_currentLang, "log_stopping"));
    }
    if (m_activeReply) {
        m_ollamaCancelled = true;
        m_pendingOllamaFiles.clear();
        m_activeReply->abort();
        m_stopBtn->setEnabled(false);
        m_logBox->append(trKey(m_currentLang, "log_stopping"));
    }
}

void MainWindow::closeEvent(QCloseEvent* event) {
    if (m_activeWorker && m_activeWorker->isRunning()) {
        m_activeWorker->requestInterruption();
        m_activeWorker->wait(3000);
    }
    if (m_activeReply) {
        m_ollamaCancelled = true;
        m_activeReply->abort();
    }
    event->accept();
}
