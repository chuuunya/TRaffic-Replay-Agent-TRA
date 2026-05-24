#ifndef TIMELINE_MANAGER_H
#define TIMELINE_MANAGER_H

#include <QObject>
#include <chrono>
#include "packet_parts.h"
#include "config.h"

class TimelineManager : public QObject
{
    Q_OBJECT
public:
    explicit TimelineManager(const Config& config, QObject *parent = nullptr);

    //заполняет delayUsec у всех пакетов
    void assignTimeline(QVector<PacketParts>& packets) const;

    //Вычисление задержки между двумя пакетами с учетом скорости
    qint64 calculateDelayUsec(const PacketParts& prev, const PacketParts& curr) const;



    qint64 startDelayMS() const;

private:
    const Config& config_;
    //Переводит PacketParts timestamps в микросекунды
    static qint64 packetTimeUsec(const PacketParts& packet);
};

#endif // TIMELINE_MANAGER_H
