#include "timeline_manager.h"
#include <QDebug>

TimelineManager::TimelineManager(const Config& config, QObject *parent)
    : QObject(parent) , config_(config) {
    qDebug() << "TimelineManager: speed ="<< config_.speed_multiplier<<"\n start delay ="<< config_.start_delay_ms<<"ms";

}

void TimelineManager::assignTimeline(QVector<PacketParts>&packets) const {
    if(packets.isEmpty()) {
        qWarning() << "No packets to assign timeline";
        return;
    }

    // Для первого пакета используется стартовая задержка из конфигурации.
    // Значение хранится в миллисекундах, а delayUsec — в микросекундах.
    packets[0].delayUsec = static_cast<qint64>(config_.start_delay_ms) * 1000LL;

    // Для остальных пакетов рассчитывается интервал относительно предыдущего пакета.
    for (int i = 1; i<packets.size(); ++i) {
        packets[i].delayUsec = calculateDelayUsec(packets[i-1], packets[i]);
    }

    qDebug() << "Timeline assigned to" << packets.size() << "packets";
}

qint64 TimelineManager::calculateDelayUsec(const PacketParts& prev, const PacketParts& curr) const {
    // Временные метки соседних пакетов переводятся в единый формат — микросекунды.
    qint64 prevTimeUsec = packetTimeUsec(prev);
    qint64 currTimeUsec = packetTimeUsec(curr);

    // Разница временных меток соответствует исходному интервалу между пакетами в дампе.
    qint64 deltaUsec = currTimeUsec - prevTimeUsec;

    // Если в дампе нарушен порядок временных меток, отрицательная задержка не используется.
    if(deltaUsec < 0) {
        qWarning() << "Negative delta between packets, using 0";
        deltaUsec = 0;
    }

    // При некорректном коэффициенте скорости используется воспроизведение в реальном времени.
    double speed = config_.speed_multiplier;
    if( speed <=0.0) {
        qWarning() << "Invalid speed multiplier, using 1.0";
        speed = 1.0;
    }

    // Коэффициент скорости уменьшает или увеличивает исходный интервал между пакетами.
    qint64 adjustDelayUsec= static_cast<qint64>(deltaUsec / speed);
    return adjustDelayUsec;
}

qint64 TimelineManager::packetTimeUsec(const PacketParts& packet) {
    // Секунды и микросекунды из PCAP объединяются в одно значение для удобства расчета.
    return static_cast<qint64>(packet.ts_sec) * 1000000LL + static_cast<qint64>(packet.ts_usec);

}

qint64 TimelineManager::startDelayMS() const {
    // Возвращается стартовая задержка без пересчета единиц измерения.
    return config_.start_delay_ms;
}
