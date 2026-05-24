#ifndef CONFIG_H
#define CONFIG_H

#include <QString>

struct Config {
    QString source_ip;
    QString dest_ip;
    QString interface;

    QString source_mac;
    QString dest_mac;

    double speed_multiplier = 1.0;
    qint64 start_delay_ms = 0;
};

#endif // CONFIG_H
