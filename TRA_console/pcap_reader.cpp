#include "pcap_reader.h"
#include "packet_parts.h"
#include "protocol_detector.h"

//#include <QFile>
//#include <QByteArray>
//#include <QtEndian>  // для удобных функций преобразования
#include <QDebug>

#include <tins/tins.h>
#include <QVector>

using namespace Tins;

/*// Размеры заголовков pcap
constexpr int PCAP_GLOBAL_HEADER_SIZE = 24;
constexpr int PCAP_PACKET_HEADER_SIZE = 16;

#pragma pack(push, 1)
//Структура заголовка pcap файла
struct PcapGlobalHeader {
    quint32 magic_number;
    quint16 version_major;
    quint16 version_minor;
    qint32  thiszone;
    quint32 sigfigs;
    quint32 snaplen;
    quint32 network;
};
#pragma pack(pop)

// Структура pcap packet header
struct PcapPacketHeader {
    quint32 ts_sec;
    quint32 ts_usec;
    quint32 incl_len;
    quint32 orig_len;
};
*/
pcap_reader::pcap_reader() {}

 //функция для чтения и парсинга pcap файла
QVector<PacketParts> pcap_reader::readPcapFile(const QString& filepath, ProtoChoice filterProtocol) {
    QVector<PacketParts> packets;  // сюда будут записываться разобранные пакеты

    try{
        //Создаем FileSniffer для чтения pcap-файла. Аналог - QFile.open + ручной парсинг глобального заголовка
        FileSniffer sniffer(filepath.toStdString());

        //qDebug()<< "Открыт PCAP файл:" << filepath;

        //Основной цикл. next_packet возвращает Packet (PDU + timestamp)
        while(Packet packet =sniffer.next_packet()) {
            //const Packet& packet = sniffer.current_packet();
            //const PDU*     pdu = packet.pdu();
        // Запускаем чтение всех пакетов через callback. Аналог while(!file.atEnd())
        //На вход приходит уже разобранный стек протоколов
        //auto callback = [&](const Packet& packet)-> bool { //обработчик каждого пакета
            //получаем PDU из Packet
            const PDU* pdu = packet.pdu();
            if (!pdu) continue;

            //ищем IP в стеке протоколов
            const IP* ip_layer = pdu->find_pdu<IP>(); // ищем IP в стеке протоколов
            if(!ip_layer) continue; // не ipv4 - пропускаем

            //Ищем TCP или UDP поверх IP
            const TCP* tcp_layer = pdu->find_pdu<TCP>();
            const UDP* udp_layer = pdu->find_pdu<UDP>();

            //определение протокола
            Protocol proto = tcp_layer ? Protocol::TCP : Protocol::UDP;

            //фильтр по выбору пользователя
            bool passes_filter = (
                (filterProtocol == ProtoChoice::BОТН   && (proto == Protocol::TCP || proto == Protocol::UDP)) ||
                (filterProtocol == ProtoChoice::TCP    && proto == Protocol::TCP) ||
                (filterProtocol == ProtoChoice::UDP    && proto == Protocol::UDP)
            );

            if(!passes_filter) continue;

            //создаем копию Packet чтобы работал serialize() - PDU будет не const
            Packet mutable_packet = packet;
            PDU* mutable_pdu = mutable_packet.pdu();

            //сериализуем pdu в сырые байты (аналог pktData)
            PDU::serialization_type raw_vec = mutable_pdu->serialize(); //raw_vec - сырые байты
            if(raw_vec.empty()) continue;

            //PacketParts принимает на вход QByteArray
            QByteArray raw_bytes(reinterpret_cast<const char*>(raw_vec.data()), static_cast<int>(raw_vec.size()));


            //Вычисляем точное смещение конца header-а
            const EthernetII* eth_layer = pdu->find_pdu<EthernetII>();
            size_t eth_header_size = eth_layer ? eth_layer->header_size():0; //если не нашли ethernet заголовок, то 0
            size_t ip_header_size = ip_layer->header_size();
            size_t header_end = eth_header_size + ip_header_size; //конец звголовка, начало TCP/UDP

            //Заполняем PacketParts
            PacketParts parts;
            parts.header = raw_bytes.left(header_end); //в header записываем raw_bytes до header_end байта
            parts.transportLayer = raw_bytes.mid(header_end); //пос  ле

            /*qDebug()<<"header_end ="<< header_end;
            qDebug()<<"header.size() ="<< parts.header.size();
            qDebug()<<"transport.size() ="<< parts.transportLayer.size();
            qDebug()<<"header конец (последние 4 байта)"<< parts.header.right(8).toHex(' ').toUpper();
            qDebug()<<"transport начало (первые 8 байта)"<< parts.transportLayer.left(8).toHex(' ').toUpper();*/

            //Таймстемпы
            parts.ts_sec = static_cast<qint32>(packet.timestamp().seconds());
            parts.ts_usec =static_cast<qint32>(packet.timestamp().microseconds());

            //parts.pduPacket = std::make_unique<Packet>(mutable_packet);
            //parts.rawFrame = raw_bytes;


            parts.incl_len = static_cast<qint32>(raw_bytes.size());
            parts.orig_len = parts.incl_len; //libtins не определяет, не знаю, насколько это критично



            packets.append(parts);
           continue;

        }


    } catch (const std::exception& ex) {
        qWarning()<<"libtins:" <<ex.what();
    }

    /*QFile file(filepath);
    if (!file.open(QIODevice::ReadOnly)) {
        qWarning() << "Не удалось открыть pcap-файл:" << filepath;
        return packets;
    }

    QByteArray globalHeaderBytes = file.read(PCAP_GLOBAL_HEADER_SIZE);
    if (globalHeaderBytes.size() != PCAP_GLOBAL_HEADER_SIZE) {
        qWarning() << "Файл слишком мал, нет глобального заголовка";
        return packets;
    }

    // Читаем global header из байтов
    const PcapGlobalHeader* pGlobalHeader = reinterpret_cast<const PcapGlobalHeader*>(globalHeaderBytes.constData());

    // Определяем порядок байтов
    quint32 magic = pGlobalHeader->magic_number;
    bool swapBytes = false;

    if (magic == 0xa1b2c3d4) {
        qDebug() << "Файл pcap little endian";
    } else if (magic == 0xd4c3b2a1) {
        qDebug() << "Файл pcap big endian, нужен своп байт";
        swapBytes = true;
    } else {
        qWarning() << "Неизвестный magic number в pcap:" << QString::number(magic, 16);

        return packets;
    }

    // Если нужно, делаем своп заголовка, чтобы корректно его читать
    PcapGlobalHeader globalHeader;
    if (swapBytes) {
        globalHeader.magic_number = qFromBigEndian(pGlobalHeader->magic_number);
        globalHeader.version_major = qFromBigEndian(pGlobalHeader->version_major);
        globalHeader.version_minor = qFromBigEndian(pGlobalHeader->version_minor);
        globalHeader.thiszone = qFromBigEndian(pGlobalHeader->thiszone);
        globalHeader.sigfigs = qFromBigEndian(pGlobalHeader->sigfigs);
        globalHeader.snaplen = qFromBigEndian(pGlobalHeader->snaplen);
        globalHeader.network = qFromBigEndian(pGlobalHeader->network);
    } else {
        globalHeader = *pGlobalHeader;
    }

    // Вывод параметров глобальног заголовка на экран
    qDebug() << "Версия pcap:" << globalHeader.version_major << "." << globalHeader.version_minor;
    qDebug() << "Snaplen:" << globalHeader.snaplen;
    qDebug() << "Тип link:" << globalHeader.network;

    protocol_detector detector;  // объект для определения протоколов

    // Цикл чтения всех пакетов, пока есть данные
    while (!file.atEnd()) {
        QByteArray pktHeaderBytes = file.read(PCAP_PACKET_HEADER_SIZE);
        if (pktHeaderBytes.size() != PCAP_PACKET_HEADER_SIZE) {
            qWarning() << "Не хватает данных для заголовка пакета, заканчиваем";
            break;
        }

        // Разбор заголовка пакета с учетом порядка байтов
        const PcapPacketHeader* pPktHdr = reinterpret_cast<const PcapPacketHeader*>(pktHeaderBytes.constData());
        PcapPacketHeader pktHeader;

        if (swapBytes) {
            pktHeader.ts_sec = qFromBigEndian(pPktHdr->ts_sec);
            pktHeader.ts_usec = qFromBigEndian(pPktHdr->ts_usec);
            pktHeader.incl_len = qFromBigEndian(pPktHdr->incl_len);
            pktHeader.orig_len = qFromBigEndian(pPktHdr->orig_len);
        } else {
            pktHeader = *pPktHdr;
        }

        // Считываем тело пакета в соответствии с incl_len
        QByteArray pktData = file.read(pktHeader.incl_len);
        if (pktData.size() != pktHeader.incl_len) {
            qWarning() << "Не хватило данных для тела пакета, заканчиваем";
            break;
        }

        // Вызываем детектор протоколов, чтобы определить TCP/UDP и заполнить PacketParts
        PacketParts parts;
        Protocol proto = detector.detectProtocol(pktData, parts);

        parts.ts_sec = pktHeader.ts_sec;
        parts.ts_usec = pktHeader.ts_usec;
        parts.incl_len = pktHeader.incl_len;
        parts.orig_len = pktHeader.orig_len;


        // Добавляем только пакеты, соответствующие фильтру пользователя
        if (
            (filterProtocol == ProtoChoice::BОТН   && (proto == Protocol::TCP || proto == Protocol::UDP)) ||
            (filterProtocol == ProtoChoice::TCP    && proto == Protocol::TCP) ||
            (filterProtocol == ProtoChoice::UDP    && proto == Protocol::UDP)
            ) {
            packets.append(parts);
            qDebug() << QString("Пакет #%1 записан, протокол: %2, время: %3.%4, длина захваченного: %5, оригинальная длина: %6")
                            .arg(packets.size())
                            .arg(proto == Protocol::TCP ? "TCP" : (proto == Protocol::UDP ? "UDP" : "Unknown"))
                            .arg(parts.ts_sec)
                            .arg(parts.ts_usec)
                            .arg(parts.incl_len)
                            .arg(parts.orig_len);
        }

    }*/

    return packets;
}
