#include "mac_resolver.h"

#include <QDebug>
#include <QHostAddress>
#include <QNetworkInterface>
#include <QThread>

using namespace Tins;

QString MacResolver::getInterfaceMac(const QString& interfaceName) {
    const auto interfaces = QNetworkInterface::allInterfaces();
    for (const QNetworkInterface& iface : interfaces) {
        if(iface.name() == interfaceName) {
            QString mac = iface.hardwareAddress().trimmed();
            if(mac.isEmpty()){
                    qWarning()<<"MacResolver^ interface MAC is empty for" << interfaceName;
                }
            return mac;
        }
    }
    qWarning()<<"MacResolver: interface not found:"<<interfaceName;
    return{};
}

QString MacResolver::resolveDestMac(const QString& interfaceName, const QString& targetIp, int timeoutMs) {

    //проверяем ip
    QHostAddress ipCheck(targetIp);
    if(ipCheck.isNull()){
        qWarning()<<"MacResolver: invalid target IP:" << targetIp;
        return {};
    }

    //Отскрываем интерфейс libtins
    NetworkInterface iface(interfaceName.toStdString());

    //Получаем свой mac и ipv4 адрес интерфейса (они содержатся в info)
    auto info = iface.info();

    if(info.hw_addr.is_broadcast()){
        qWarning()<<"MacResolver: invalid interface MAC for"<<interfaceName;
        return{};
    }

    //ip нашего интерфейса (отправителя arp-запроса)
    IPv4Address myIp = info.ip_addr;
    if(myIp == IPv4Address()) {
        qWarning() <<"MacResolver: interface has no IPv4 address: "<<interfaceName;
        return {};
    }

    //ip, для которого мы хотим узнать mac
    IPv4Address dstIp(targetIp.toStdString());

    //Создаем sender и sniffer
    PacketSender sender;

    //настраиваем сниффер для перехвата ARP - ответов
    SnifferConfiguration cfg;

    cfg.set_promisc_mode(true);//включаем перехват всех пакетов (promiscuous mode)
    cfg.set_immediate_mode(true);//без буферизации
    cfg.set_filter("arp");  //фильтр только arp

    //создаем сниффер на выбранном интерфейсе
    Sniffer sniffer(interfaceName.toStdString(), cfg);

    //Формируем ARP request: make_arp_request возвращает готовый ethernet кадр, ыключая broadcast
    EthernetII arpRequest = ARP::make_arp_request(dstIp, myIp, info.hw_addr);

    //отправляем арп запрос в сеть
    sender.send(arpRequest, iface);

    //засекаем время (для timeout)
    auto start = std::chrono::steady_clock::now();
    //ждем arp reply
    while(true) {
        auto now = std::chrono::steady_clock::now();
        //если таймаут - прекращаем ожидание
        if(std::chrono::duration_cast<std::chrono::milliseconds>(now-start).count() > timeoutMs)
            break;
        //получаем след пакет из сети
        Packet pkt = sniffer.next_packet();

        //берем pdu
        const PDU* pdu = pkt.pdu();
        if(!pdu) continue;

        //пытаемся найти arp внутри пакета
        const ARP* arp = pdu->find_pdu<ARP>();
        if (!arp) continue;

        //проверяем, что это именно ARP reply
        //opcode == REPLY означает что это ответ
        if(arp->sender_ip_addr()==dstIp) {
            //возвращаем mac адрес
            return QString::fromStdString(
                arp->sender_hw_addr().to_string());
        }
    }

    //если не нашли - возвращаем пустую строку
    qWarning()<<"ARP resolve timeout for"<<targetIp;
    return {};

}

bool MacResolver::resolveMacsForConfig(Config& config, int timeoutMs)
{
    if(config.interface.trimmed().isEmpty()) {
        qWarning()<<"MacResolver: interface is empty";
        return false;
    }

    if(config.dest_ip.trimmed().isEmpty()) {
        qWarning()<<"MacResolver: dest IP is empty";
        return false;
    }

    QString srcMac = getInterfaceMac(config.interface);
    if(srcMac.isEmpty()) {
        qWarning()<<"MacResolver: failed to get source MAC for interface" << config.interface;
        return false;
    }

    QString dstMac = resolveDestMac(config.interface, config.dest_ip, timeoutMs);
    if(dstMac.isEmpty()) {
        qWarning()<<"MacResolver: failed to resolve destination MAC for IP" << config.dest_ip;
        return false;
    }

    config.source_mac = srcMac;
    config.dest_mac = dstMac;

    qDebug()<<"MacResolver: resolved MACs: "<<"src = "<<config.source_mac<<"; dst ="<<config.dest_mac;
    return true;
}













