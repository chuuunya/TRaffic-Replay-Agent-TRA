#include "pcap_reader.h"
#include "packet_parts.h"
#include <QDebug>
#include <tins/tins.h>
#include <QVector>

using namespace Tins;

pcap_reader::pcap_reader() {}


QVector<PacketParts> pcap_reader::readPcapFile(const QString& filepath) {
    QVector<PacketParts> packets;  // сюда будут записываться разобранные пакеты

    try{
        // FileSniffer выполняет последовательное чтение пакетов из файла дампа.
        FileSniffer sniffer(filepath.toStdString());

        
        while(Packet packet =sniffer.next_packet()) {
            
            const PDU* pdu = packet.pdu();
            if (!pdu) continue;

            // В текущей версии приложения обрабатываются только IPv4-пакеты
            const IP* ip_layer = pdu->find_pdu<IP>();
            if(!ip_layer) continue; 

            // Для получения байтового представления создается изменяемая копия пакета.
            Packet mutable_packet = packet;
            PDU* mutable_pdu = mutable_packet.pdu();

            // Сериализация преобразует разобранный стек протоколов обратно в набор байтов.
            PDU::serialization_type raw_vec = mutable_pdu->serialize(); //raw_vec - сырые байты
            if(raw_vec.empty()) continue;

            QByteArray raw_bytes(
                reinterpret_cast<const char*>(raw_vec.data()), 
                static_cast<int>(raw_vec.size())
            );

            // Определяется граница между IP-заголовком и данными следующих уровней.
            // До этой границы в PacketParts::header сохраняются Ethernet- и IPv4-заголовки.
            const EthernetII* eth_layer = pdu->find_pdu<EthernetII>();
            size_t eth_header_size = eth_layer ? eth_layer->header_size():0; 
            size_t ip_header_size = ip_layer->header_size();
            size_t header_end = eth_header_size + ip_header_size; 
          
            // Заполняется структура PacketParts для текущего пакета.
            PacketParts parts; 
            // В header сохраняется заголовочная часть кадра: Ethernet + IPv4.
            parts.header = raw_bytes.left(header_end);
            
            // В transportLayer сохраняется оставшаяся часть пакета:
            // транспортный заголовок TCP/UDP и полезная нагрузка.  
            parts.transportLayer = raw_bytes.mid(header_end); 

            // Сохраняются временные метки исходного захвата пакета
            parts.ts_sec = static_cast<qint32>(packet.timestamp().seconds());
            parts.ts_usec =static_cast<qint32>(packet.timestamp().microseconds());

            // Сохраняется длина пакета после сериализации.
            // В текущей реализации исходная длина приравнивается к сохраненной длине.
            parts.incl_len = static_cast<qint32>(raw_bytes.size());
            parts.orig_len = parts.incl_len; 

            packets.append(parts);
           continue;

        }

    } catch (const std::exception& ex) {
        qWarning()<<"libtins:" <<ex.what();
    }
    return packets;

}
