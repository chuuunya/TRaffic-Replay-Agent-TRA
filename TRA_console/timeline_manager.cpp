#include "timeline_manager.h"

#include <QDebug>

//Конструктор
TimelineManager::TimelineManager(const Config& config, QObject *parent)
    : QObject(parent) , config_(config) {
    qDebug() << "TimelineManager: speed ="<< config_.speed_multiplier<<"\n start delay ="<< config_.start_delay_ms<<"ms";

}

//Главная функция - проходит по всем пакетам и вычисляет для каждого поле delayUsec - задержку перед его отправкой (в микросекундах)
void TimelineManager::assignTimeline(QVector<PacketParts>&packets) const {
    if(packets.isEmpty()) {
        qWarning() << "No packets to assign timeline";
        return;
    }

    //первый пакет: задержка из config (сек -> мс -> мкс)
    packets[0].delayUsec = static_cast<qint64>(config_.start_delay_ms) * 1000LL;

    //остальные пакет: промежутки между текущим и предыдыдущим
    for (int i = 1; i<packets.size(); ++i) {
        packets[i].delayUsec = calculateDelayUsec(packets[i-1], packets[i]);
    }

    qDebug() << "Timeline assigned to" << packets.size() << "packets";
}

//calculateDelayUsec вычисляет задержку между двумя пакетами: получает абсолютное время пакетов, считает разницу, делит на коэф. скорости
qint64 TimelineManager::calculateDelayUsec(const PacketParts& prev, const PacketParts& curr) const {
    //вычисляем время каждого пакета в микросекундах
    qint64 prevTimeUsec = packetTimeUsec(prev);
    qint64 currTimeUsec = packetTimeUsec(curr);

    //временной промежуток межу пакетами
    qint64 deltaUsec = currTimeUsec - prevTimeUsec;

    //защита от битого порядка timestamp в дампе
    if(deltaUsec < 0) {
        qWarning() << "Negative delta between packets, using 0";
        deltaUsec = 0;
    }

    //Защита от некорректного коэффициента скорости
    double speed = config_.speed_multiplier;
    if( speed <=0.0) {
        qWarning() << "Invalid speed multiplier, using 1.0";
        speed = 1.0;
    }

    //применяем коэффициент скорости
    qint64 adjustDelayUsec= static_cast<qint64>(deltaUsec / speed);
    //возвращаем задержку в микросекундах
    return adjustDelayUsec;
}

//преобразование timestamp пакета в одно число в микросекундах
qint64 TimelineManager::packetTimeUsec(const PacketParts& packet) {
    return static_cast<qint64>(packet.ts_sec) * 1000000LL + static_cast<qint64>(packet.ts_usec);

}

//возвращает стартовую задержку в миллисекундах  - не используется сейчас
qint64 TimelineManager::startDelayMS() const {
    //задержка перед первым пакетов из конфигурации (в миллисекундах)
    return config_.start_delay_ms;
}
