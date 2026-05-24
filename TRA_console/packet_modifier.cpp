#include "packet_modifier.h"
#include <QDebug>
#include <QHostAddress>


PacketModifier::PacketModifier(const Config& config) : config_(config) {}

void PacketModifier::modifyPacket(PacketParts& parts) {
    //Собираем полный пакет из header+transportlayer
    QByteArray fullPacket = parts.header + parts.transportLayer;

    //если пакет меньше 34, в нем нет езернет и айпи заголовков
    if(fullPacket.isEmpty()) {
        qWarning() << "empty Packet";
        return;
    }

    try {
        //создаем объект EthernetII из сырых байтов пакета
        //libtins свм разбирает сложенные протоколы
        EthernetII eth(reinterpret_cast<const uint8_t*>(fullPacket.constData()), static_cast<uint8_t>(fullPacket.size()) );

        //ищем ip-слой внутри ethernet-кадра
        IP* ip_layer = eth.find_pdu<IP>();
        if(!ip_layer) {
            qWarning() << "PacketModifier: IP layer not found";
            return;
        }


        //подставляем новый ip адреса
        ip_layer->src_addr(IPv4Address(config_.source_ip.toStdString()));
        ip_layer->dst_addr(IPv4Address(config_.dest_ip.toStdString()));

        //проверяем что мак адреса уже получены
        if(config_.source_mac.isEmpty() || config_.dest_mac.isEmpty()) {
            qWarning() << "PacketModifier: MAC addresses are not pre-resolved";
        }

        //устанавливаем мак адреса
        eth.src_addr(HWAddress<6>(config_.source_mac.toStdString()));
        eth.dst_addr(HWAddress<6>(config_.dest_mac.toStdString()));

        //сериализуем измененный пакет обратно в массив байтов
        //libtins при этом пересобирает пакет
        PDU::serialization_type raw_vec = eth.serialize();
        if(raw_vec.empty()) {
            qWarning()<< "PacketModifier: serialization failed";
            return;
        }
        //запись сырых байтов пакета в структуру packet_parts -также, как в методе pcap_reader
        QByteArray raw_bytes(
            reinterpret_cast<const char*>(raw_vec.data()), static_cast<int>(raw_vec.size()));

        //получаем указатель на ethernet слой (он уже есть)
        const EthernetII* eth_layer = &eth;
        size_t eth_header_size = eth_layer ? eth_layer->header_size():0; //если не нашли ethernet заголовок, то 0
        size_t ip_header_size = ip_layer ? ip_layer->header_size() :0;
        size_t header_end = eth_header_size + ip_header_size; //конец звголовка, начало TCP/UDP
        if(header_end > static_cast<size_t>(raw_bytes.size())) {
            qWarning() << "PacketModifier: invalid header_end";
            return;
        }
        //Заполняем PacketParts
        //PacketParts parts;
        parts.header = raw_bytes.left(header_end); //в header записываем raw_bytes до header_end байта
        parts.transportLayer = raw_bytes.mid(header_end); //пос  ле

        parts.incl_len = static_cast<qint32>(raw_bytes.size());
        parts.orig_len = parts.incl_len; //libtins не определяет, не знаю, насколько это критично

    } catch (const std::exception& ex) {
        qWarning() << "PacketModifier error: "<< ex.what();
    }

}
