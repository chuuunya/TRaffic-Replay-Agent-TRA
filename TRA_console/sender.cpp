#include "sender.h"

#include <QByteArray>    // QByteArray для сборки полного пакета
#include <QDebug>        // qDebug, qWarning для логов
#include <QThread>       // QThread::usleep для задержек между пакетами
#include <tins/tins.h>   // libtins: EthernetII, PacketSender, NetworkInterface
#include <chrono>

using namespace Tins;


// Конструктор sender
sender::sender(const QString& interfaceName)
    : interfaceName_(interfaceName)   // сохраняем имя интерфейса в поле класса
{
    // Просто выводим в лог, через какой интерфейс будет работать sender.
    qDebug() << "sender: interface =" << interfaceName_;
}


// Отправка одного пакета
bool sender::sendPacket(const PacketParts& parts)
{
    // Собираем полный Ethernet-кадр.
    QByteArray fullPacket = parts.header + parts.transportLayer;

    // Если пакет пустой - отправлять нечего.
    if (fullPacket.isEmpty()) {
        qWarning() << "sender: packet is empty";
        return false;
    }

    try {
        // Создаём объект EthernetII из сырых байтов.
        EthernetII eth(
            reinterpret_cast<const uint8_t*>(fullPacket.constData()),
            static_cast<uint32_t>(fullPacket.size())
            );

        // Со здаём объект сетевого интерфейса по имени.
        // Например: "veth-ns1"
        NetworkInterface iface(interfaceName_.toStdString());

        // Создаём отправитель пакетов libtins.
        PacketSender packetSender;

        // Отправляем Ethernet-кадр через выбранный интерфейс.
        // Так как кадр уже полностью собран и содержит Ethernet header,
        // sender просто отправляет его в сеть.
        packetSender.send(eth, iface);

        // Лог успешной отправки одного пакета.
        qDebug() << "sender: packet sent, size =" << fullPacket.size();

        return true;
    }
    catch (const std::exception& ex) {
        // Если libtins выбросила исключение, пишем текст ошибки в лог.
        qWarning() << "sender::sendPacket error:" << ex.what();
        return false;
    }
}

// Отправка списка пакетов с учётом delayUsec и с компенсацией накладных расходов (мягкое реальное время)
bool sender::sendPackets(const QVector<PacketParts>& packets)
{
    // Если список пустой - сразу сообщаем об этом.
    if (packets.isEmpty()) {
        qWarning() << "sender: no packets to send";
        return false;
    }

    // Счётчик успешно отправленных пакетов.
    int sentCount = 0;

    // Проходим по всем пакетам по очереди.
    for (int i = 0; i < packets.size(); ++i) {
        const PacketParts& parts = packets[i];

        //Целевая задержка перел отправкой пакета
        std::chrono::microseconds targetDelay(parts.delayUsec);

        //Измеряем время выполнения sendPacket для компенсации
        auto packetStart = std::chrono::steady_clock::now();

        /*// Если у пакета есть задержка перед отправкой,
        // ждём именно это время.
        //
        // delayUsec хранится в микросекундах.
        // QThread::usleep тоже принимает микросекунды.
        if (parts.delayUsec > 0) {
            QThread::usleep(static_cast<unsigned long>(parts.delayUsec));
        }*/

        // Пытаемся отправить текущий пакет.
        if (sendPacket(parts)) {
            ++sentCount;
        } else {
            // Если конкретный пакет не ушёл - просто пишем предупреждение.
            // Весь цикл не рвём, чтобы попытаться отправить остальные.
            qWarning() << "sender: failed to send packet #" << i;
        }

        auto packetEnd = std::chrono::steady_clock::now();
        //измеренное время отправки пакета - его вычитаем из задержки delayUsec
        auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(packetEnd-packetStart);


        if(targetDelay > elapsed) {
            QThread::usleep(static_cast<unsigned long>((targetDelay - elapsed).count()));
        }


    }

    // Итоговый лог после завершения цикла отправки.
    qDebug() << "sender: sent" << sentCount << "of" << packets.size() << "packets";

    // Возвращаем true, если отправился хотя бы один пакет.
    return (sentCount > 0);
}
