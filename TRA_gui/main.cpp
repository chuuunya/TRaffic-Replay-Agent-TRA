#include <QApplication>
#include "mainwindow.h"

int main(int argc, char *argv[])
{
    // —оздаетс€ объект Qt-приложени€, управл€ющий главным циклом обработки событий.
    QApplication app(argc,argv);

    // —оздаетс€ и отображаетс€ главное окно Traffic Replay Agent.
    MainWindow w;
    w.show();

    return app.exec();
}
