#include "packet_modifier.h"
#include <QDebug>
#include <QHostAddress>


PacketModifier::PacketModifier(const Config& config) : config_(config) {}

void PacketModifier::modifyPacket(PacketParts& parts) {
    // Восстанавливается полный Ethernet-кадр из частей, сохраненных в PacketParts.
    QByteArray fullPacket = parts.header + parts.transportLayer;

    // Ethernet-кадр должен содержать как минимум Ethernet-заголовок.
    if(fullPacket.size() < 14) {
        qWarning() << "PacketModifier: packet is empty or too short";
        return;
    }

    try {
        // libtins разбирает байтовое представление кадра в структуру EthernetII.
        EthernetII eth(reinterpret_cast<const uint8_t*>(fullPacket.constData()), static_cast<uint32_t>(fullPacket.size()) );

        // Переназначение выполняется только для пакетов, содержащих IPv4-слой.
        IP* ip_layer = eth.find_pdu<IP>();
        if(!ip_layer) {
            qWarning() << "PacketModifier: IP layer not found";
            return;
        }

        // В IPv4-заголовок подставляются адреса, заданные пользователем.
        ip_layer->src_addr(IPv4Address(config_.source_ip.toStdString()));
        ip_layer->dst_addr(IPv4Address(config_.dest_ip.toStdString()));

        // MAC-адреса должны быть заранее определены через MacResolver.
        if(config_.source_mac.isEmpty() || config_.dest_mac.isEmpty()) {
            qWarning() << "PacketModifier: MAC addresses are not pre-resolved";
        }

        // Ethernet-заголовок обновляется с учетом выбранного интерфейса и узла назначения.
        eth.src_addr(HWAddress<6>(config_.source_mac.toStdString()));
        eth.dst_addr(HWAddress<6>(config_.dest_mac.toStdString()));

        // После изменения адресов пакет сериализуется обратно в массив байтов.
        PDU::serialization_type raw_vec = eth.serialize();
        if(raw_vec.empty()) {
            qWarning()<< "PacketModifier: serialization failed";
            return;
        }
        
        QByteArray raw_bytes(
            reinterpret_cast<const char*>(raw_vec.data()), static_cast<int>(raw_vec.size()));

        // Повторно определяется граница между IPv4-заголовком и транспортными данными.
        const EthernetII* eth_layer = &eth;
        size_t eth_header_size = eth_layer ? eth_layer->header_size():0; 
        size_t ip_header_size = ip_layer ? ip_layer->header_size() :0;
        size_t header_end = eth_header_size + ip_header_size; 
        
        if(header_end > static_cast<size_t>(raw_bytes.size())) {
            qWarning() << "PacketModifier: invalid header_end";
            return;
        }
        
        // Обновленная версия пакета сохраняется обратно в PacketParts.
        parts.header = raw_bytes.left(header_end); 
        parts.transportLayer = raw_bytes.mid(header_end); 

        // После пересборки фиксируется актуальный размер пакета.
        parts.incl_len = static_cast<qint32>(raw_bytes.size());
        parts.orig_len = parts.incl_len; 

    } catch (const std::exception& ex) {
        qWarning() << "PacketModifier error: "<< ex.what();
    }

}
