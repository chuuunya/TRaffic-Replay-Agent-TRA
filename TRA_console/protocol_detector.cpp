#include "protocol_detector.h"
#include "packet_parts.h"
#include <QDebug>
protocol_detector::protocol_detector() {}


Protocol protocol_detector::detectProtocol(const QByteArray& pktData, PacketParts& parts) {
    // Проверка на минимальный размер Ethernet + IP заголовков
    if (pktData.size() < 14 + 20) // 14 Ethernet + 20 IP заголовок минимум
        return Protocol::Unknown;

    // Получаем EtherType из Ethernet заголовка
    quint16 etherType = (static_cast<quint8>(pktData[12]) << 8) | static_cast<quint8>(pktData[13]);
    if (etherType != 0x0800) // Не IPv4 — не интересует
        return Protocol::Unknown;

    // Читаем IP версию и длину заголовка
    quint8 ipVersion = (static_cast<quint8>(pktData[14]) >> 4) & 0x0F;
    if (ipVersion != 4)
        return Protocol::Unknown;

    quint8 ipHeaderLen = (static_cast<quint8>(pktData[14]) & 0x0F) * 4;
    if (pktData.size() < 14 + ipHeaderLen)
        return Protocol::Unknown;

    quint8 ipProto = static_cast<quint8>(pktData[14 + 9]);

    // Если это TCP или UDP — заполняем структуру
    if (ipProto == 6 || ipProto == 17) {
        parts.header = pktData.left(14 + ipHeaderLen);
        parts.transportLayer = pktData.mid(14 + ipHeaderLen);
        //qDebug() << "В структуру добавлен пакет, протокол:"
        //         << (ipProto == 6 ? "TCP" : "UDP");
        return (ipProto == 6) ? Protocol::TCP : Protocol::UDP;
    }

    return Protocol::Unknown;
}
