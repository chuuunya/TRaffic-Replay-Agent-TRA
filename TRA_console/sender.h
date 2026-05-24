#ifndef SENDER_H
#define SENDER_H

#include <QString>
#include <QVector>
#include "packet_parts.h"

class sender
{
public:
    explicit sender(const QString& interfaceName);

    bool sendPacket(const PacketParts& parts);
    bool sendPackets(const QVector<PacketParts>& packets);

private:
    QString interfaceName_;
};

#endif // SENDER_H
