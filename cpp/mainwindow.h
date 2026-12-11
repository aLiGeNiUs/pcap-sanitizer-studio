#pragma once

#include <QByteArray>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMimeData>
#include <QMouseEvent>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QProgressBar>
#include <QPushButton>
#include <QSettings>
#include <QStringList>
#include <QTextEdit>
#include <QThread>

class DropZone : public QLabel {
    Q_OBJECT
public:
    explicit DropZone(QWidget* parent = nullptr);

signals:
    void filesDropped(const QStringList& files);
    void clicked();

protected:
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dragLeaveEvent(QDragLeaveEvent* event) override;
    void dropEvent(QDropEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;

private:
    static QStringList extractValidFiles(const QMimeData* mime);
    void setDefaultStyle();
    void setActiveStyle();
};

class BatchSanitizeWorker : public QThread {
    Q_OBJECT
public:
    BatchSanitizeWorker(const QStringList& files,
                        bool anonymizePublicIps,
                        bool autoExportJson,
                        const QString& lang,
                        QObject* parent = nullptr);

signals:
    void logMessage(const QString& msg);
    void progressUpdated(int current, int total);
    void batchFinished(const QStringList& pcapOutputs,
                       const QStringList& jsonOutputs,
                       int successCount,
                       int failedCount);

protected:
    void run() override;

private:
    QStringList m_files;
    bool m_anonymizePublicIps;
    bool m_autoExportJson;
    QString m_lang;
};

class BatchJsonExportWorker : public QThread {
    Q_OBJECT
public:
    BatchJsonExportWorker(const QStringList& pcapFiles,
                          const QString& lang,
                          QObject* parent = nullptr);

signals:
    void logMessage(const QString& msg);
    void progressUpdated(int current, int total);
    void exportFinished(const QStringList& jsonOutputs,
                        int successCount,
                        int failedCount);

protected:
    void run() override;

private:
    QStringList m_pcapFiles;
    QString m_lang;
};

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

protected:
    void changeEvent(QEvent* event) override;
    void closeEvent(QCloseEvent* event) override;

private slots:
    void toggleFullscreen();
    void exitFullscreenIfActive();
    void onLanguageChanged(int index);
    void openFilesDialog();
    void startBatchSanitization(const QStringList& files);
    void handleJsonExport();
    void handleOllamaAnalysis(const QStringList& autoFiles = {});
    void refreshOllamaModels(bool silent = false);
    void saveAiReport();
    void clearAllViews();
    void cancelCurrentTask();

    void onSanitizeFinished(const QStringList& pcaps,
                            const QStringList& jsons,
                            int ok,
                            int fail);
    void onJsonFinished(const QStringList& jsons, int ok, int fail);
    void onOllamaReadyRead();
    void onOllamaReplyFinished();

private:
    void applyStyles();
    void applyLanguage();
    void updateFullscreenButtonText();
    void logEnvironmentStatus();
    void setBusy(bool busy, int totalItems = 0);
    bool isBusy() const;
    void startNextOllamaFile();
    void appendAiChunk(const QString& text);

    QSettings m_settings;
    QString m_currentLang;
    bool m_wasMaximizedBeforeFullscreen = true;

    QLabel* m_headerTitleLabel = nullptr;
    QPushButton* m_fullscreenBtn = nullptr;
    QLabel* m_langLabel = nullptr;
    QComboBox* m_langCombo = nullptr;

    DropZone* m_dropZone = nullptr;
    QCheckBox* m_allIpsCheck = nullptr;
    QCheckBox* m_autoJsonCheck = nullptr;
    QCheckBox* m_autoOllamaCheck = nullptr;

    QPushButton* m_browseBtn = nullptr;
    QPushButton* m_exportJsonBtn = nullptr;
    QPushButton* m_stopBtn = nullptr;
    QPushButton* m_clearBtn = nullptr;

    QLabel* m_ollamaTitleLabel = nullptr;
    QLineEdit* m_ollamaUrlInput = nullptr;
    QComboBox* m_modelCombo = nullptr;
    QPushButton* m_refreshModelsBtn = nullptr;
    QPushButton* m_analyzeAiBtn = nullptr;
    QPushButton* m_saveReportBtn = nullptr;

    QProgressBar* m_progress = nullptr;
    QTextEdit* m_logBox = nullptr;
    QTextEdit* m_aiReportBox = nullptr;

    QThread* m_activeWorker = nullptr;
    QNetworkAccessManager* m_netManager = nullptr;
    QNetworkReply* m_activeReply = nullptr;
    QByteArray m_streamBuffer;

    QStringList m_lastSanitizedFiles;
    QStringList m_lastJsonFiles;
    QStringList m_pendingOllamaFiles;
    int m_ollamaTotalCount = 0;
    int m_ollamaCurrentIndex = 0;
    bool m_ollamaCancelled = false;
};
