#include "mainwindow.h"

#include <QApplication>
#include <QTimer>

int main(int argc, char* argv[]) {
    qputenv("QT_LOGGING_RULES", "qt.text.font.db=false");
    QApplication app(argc, argv);
    app.setApplicationName("PCAP Sanitizer Studio");
    app.setOrganizationName("TheHackers");

    MainWindow window;
    window.showMaximized();
    QTimer::singleShot(100, &window, &QMainWindow::showMaximized);

    return app.exec();
}
