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
                    qWarning()<<"MacResolver: interface MAC is empty for" << interfaceName;
                }
            return mac;
        }
    }
    qWarning()<<"MacResolver: interface not found:"<<interfaceName;
    return{};
}

QString MacResolver::resolveDestMac(const QString& interfaceName, const QString& targetIp, int timeoutMs) {

    // Проверяется корректность IPv4-адреса, для которого нужно определить MAC.
    QHostAddress ipCheck(targetIp);
    if(ipCheck.isNull()){
        qWarning()<<"MacResolver: invalid target IP:" << targetIp;
        return {};
    }

    // Открывается сетевой интерфейс libtins, через который будет отправлен ARP-запрос.
    NetworkInterface iface(interfaceName.toStdString());

    // Из интерфейса извлекаются собственные IPv4- и MAC-адреса отправителя.
    auto info = iface.info();

    if(info.hw_addr.is_broadcast()){
        qWarning()<<"MacResolver: invalid interface MAC for"<<interfaceName;
        return{};
    }

    IPv4Address myIp = info.ip_addr;
    if(myIp == IPv4Address()) {
        qWarning() <<"MacResolver: interface has no IPv4 address: "<<interfaceName;
        return {};
    }

    IPv4Address dstIp(targetIp.toStdString());

    PacketSender sender;

    // Сниффер настраивается только на прием ARP-пакетов.
    SnifferConfiguration cfg;
    cfg.set_promisc_mode(true);
    cfg.set_immediate_mode(true);
    cfg.set_filter("arp");  

    // Сниффер слушает тот же интерфейс, через который отправляется ARP-запрос.
    Sniffer sniffer(interfaceName.toStdString(), cfg);

    // Формируется широковещательный ARP-запрос для поиска MAC-адреса targetIp.
    EthernetII arpRequest = ARP::make_arp_request(dstIp, myIp, info.hw_addr);

    // ARP-запрос отправляется в локальную сеть через выбранный интерфейс.
    sender.send(arpRequest, iface);

    // Засекается время начала ожидания, чтобы ограничить поиск заданным таймаутом.
    auto start = std::chrono::steady_clock::now();

    while(true) {
        auto now = std::chrono::steady_clock::now();
        
        // При превышении таймаута ожидание ARP-ответа завершается.
        if(std::chrono::duration_cast<std::chrono::milliseconds>(now-start).count() > timeoutMs)
            break;
        
        // Получается следующий ARP-пакет, перехваченный сниффером.
        Packet pkt = sniffer.next_packet();

        const PDU* pdu = pkt.pdu();
        if(!pdu) continue;

        // Внутри принятого кадра ищется ARP-слой.
        const ARP* arp = pdu->find_pdu<ARP>();
        if (!arp) continue;

        // Подходящим считается ответ от узла с искомым IPv4-адресом.
        if(arp->sender_ip_addr()==dstIp) {
            return QString::fromStdString(
                arp->sender_hw_addr().to_string());
        }
    }

    qWarning()<<"ARP resolve timeout for"<<targetIp;
    return {};

}

bool MacResolver::resolveMacsForConfig(Config& config, int timeoutMs)
{
    // Для определения MAC-адресов должны быть заданы интерфейс и IP назначения.
    if(config.interface.trimmed().isEmpty()) {
        qWarning()<<"MacResolver: interface is empty";
        return false;
    }

    if(config.dest_ip.trimmed().isEmpty()) {
        qWarning()<<"MacResolver: dest IP is empty";
        return false;
    }

    // Получается MAC-адрес интерфейса, который будет источником Ethernet-кадров.
    QString srcMac = getInterfaceMac(config.interface);
    if(srcMac.isEmpty()) {
        qWarning()<<"MacResolver: failed to get source MAC for interface" << config.interface;
        return false;
    }

    // Через ARP определяется MAC-адрес узла назначения.
    QString dstMac = resolveDestMac(config.interface, config.dest_ip, timeoutMs);
    if(dstMac.isEmpty()) {
        qWarning()<<"MacResolver: failed to resolve destination MAC for IP" << config.dest_ip;
        return false;
    }

    // Найденные адреса сохраняются в конфигурации для дальнейшей модификации пакетов.
    config.source_mac = srcMac;
    config.dest_mac = dstMac;

    qDebug()<<"MacResolver: resolved MACs: "<<"src = "<<config.source_mac<<"; dst ="<<config.dest_mac;
    return true;
}













