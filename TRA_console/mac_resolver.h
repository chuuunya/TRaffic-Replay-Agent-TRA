#ifndef MAC_RESOLVER_H
#define MAC_RESOLVER_H

#include <QString>
#include <QNetworkInterface>
#include <tins/tins.h>
#include <QPair>
#include "config.h"

class MacResolver
{
public:
    //Mac выбранного интерфейса отправки
    static QString getInterfaceMac(const QString& interfaceName);

    //MAC узла назначения по IPv4 через ARP в локальной тестовой сети
    static QString resolveDestMac(const QString& interfaceName, const QString& targetIp, int timeoutMS = 3000);
    static bool resolveMacsForConfig(Config& config, int timeoutMs = 3000);
};

#endif // MAC_RESOLVER_H
