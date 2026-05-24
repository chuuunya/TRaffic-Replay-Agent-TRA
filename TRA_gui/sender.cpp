#include "sender.h"

#include <QByteArray>
#include <QDebug>
#include <QThread>
#include <tins/tins.h>
#include <chrono>

using namespace Tins;

Sender::Sender(const QString& interfaceName)
    : interfaceName_(interfaceName)
{
    qDebug() << "sender: interface =" << interfaceName_;
}

bool Sender::sendPacket(const PacketParts& parts)
{
    // Восстанавливается полный Ethernet-кадр из частей, полученных при чтении PCAP.
    QByteArray fullPacket = parts.header + parts.transportLayer;

    if (fullPacket.isEmpty()) {
        qWarning() << "sender: packet is empty";
        return false;
    }

    try {
        // libtins разбирает байтовый массив как EthernetII-кадр для последующей отправки.
        EthernetII eth(
            reinterpret_cast<const uint8_t*>(fullPacket.constData()),
            static_cast<uint32_t>(fullPacket.size())
        );

        // Отправка выполняется через сетевой интерфейс, выбранный пользователем.
        NetworkInterface iface(interfaceName_.toStdString());
        PacketSender packetSender;
        packetSender.send(eth, iface);

        qDebug() << "sender: packet sent, size =" << fullPacket.size();
        return true;
    }
    catch (const std::exception& ex) {
        qWarning() << "sender::sendPacket error:" << ex.what();
        return false;
    }
}

bool Sender::sendPackets(const QVector<PacketParts>& packets)
{
    if (packets.isEmpty()) {
        qWarning() << "sender: no packets to send";
        return false;
    }

    int sentCount = 0;
    isStopped_.store(false);

    for (int i = 0; i < packets.size(); ++i) {
        
        // Проверяется запрос на остановку перед обработкой очередного пакета.
        if (isStopped_.load()) {
            qDebug() << "sender: stopped by user";
            break;
        }

        // При паузе поток отправки остается активным, но не переходит к следующему пакету.
        while (isPaused_.load() && !isStopped_.load()) {
            QThread::msleep(50);
        }

        if (isStopped_.load()) {
            break;
        }

        const PacketParts& parts = packets[i];
        
        // delayUsec содержит целевой интервал до следующего действия отправки
        std::chrono::microseconds targetDelay(parts.delayUsec);
        
        // Время начала нужно для учета затрат на саму отправку пакета.
        auto packetStart = std::chrono::steady_clock::now();

        if (sendPacket(parts)) {
            ++sentCount;
        } else {
            qWarning() << "sender: failed to send packet #" << i;
        }

        // После обработки пакета вызывается callback для обновления прогресса в GUI.
        if(progressCallback_) {
            progressCallback_(i+1, packets.size());
        }

        auto packetEnd = std::chrono::steady_clock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(packetEnd - packetStart);

        // Если отправка заняла меньше целевого интервала, поток ожидает оставшееся время.
        if (targetDelay > elapsed) {
            const auto sleepUsec = (targetDelay - elapsed).count();
            
            // Ожидание разбивается на короткие интервалы, чтобы Stop срабатывал быстрее.
            const qint64 chunkUsec = 50000; 
            qint64 remaining = static_cast<qint64>(sleepUsec);

            while (remaining > 0 && !isStopped_.load()) {
                const qint64 currentChunk = std::min(remaining, chunkUsec);
                QThread::usleep(static_cast<unsigned long>(currentChunk));
                remaining -= currentChunk;
            }
        }
    }

    qDebug() << "sender: sent" << sentCount << "of" << packets.size() << "packets";
    return sentCount > 0;
}

void Sender::setProgressCallback(std::function<void(int current, int total)> callback)
{
    progressCallback_ = std::move(callback);
}
