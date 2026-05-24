#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QFileDialog>
#include <QNetworkInterface>
#include <QMessageBox>
#include <QMetaObject>
#include <atomic>
#include <thread>

#include "pcap_reader.h"
#include "packet_modifier.h"
#include "timeline_manager.h"
#include "sender.h"
#include "mac_resolver.h"
#include "config_manager.h"

QT_BEGIN_NAMESPACE
namespace Ui { class MainWindow; }
QT_END_NAMESPACE

/**
 * @brief Главное окно приложения Traffic Replay Agent.
 *
 * Класс реализует графический интерфейс пользователя и связывает элементы GUI
 * с основными модулями приложения: чтением PCAP-файла, подготовкой пакетов,
 * переназначением адресов, расчетом временной линии и запуском отправки.
 */
class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    /**
     * @brief Создает главное окно приложения.
     *
     * В конструкторе выполняется инициализация интерфейса, заполнение списка
     * сетевых интерфейсов и подключение обработчиков пользовательских действий.
     *
     * @param parent Родительский виджет Qt.
     */
    explicit MainWindow(QWidget *parent = nullptr);
    
    /**
    * @brief Освобождает ресурсы главного окна.
    *
    * При уничтожении окна останавливается рабочий поток отправки,
    * освобождается объект Sender и удаляется пользовательский интерфейс.
    */
    ~MainWindow();

private slots:
    /**
     * @brief Обрабатывает выбор файла сетевого дампа.
     *
     * Открывает диалог выбора PCAP-файла, считывает пакеты
     * и обновляет статистику в интерфейсе.
     */
    void onBrowseClicked();
    
    /**
     * @brief Подготавливает пакеты к воспроизведению.
     *
     * Метод считывает параметры из интерфейса, при необходимости выполняет
     * переназначение IP- и MAC-адресов, а также рассчитывает временную линию.
     */
    void onPrepareClicked();
    
    /**
     * @brief Запускает или возобновляет воспроизведение трафика.
     *
     * При первом запуске создает объект Sender и рабочий поток отправки.
     * Если воспроизведение находится на паузе, снимает паузу.
     */
    void onStartClicked();
    
    /**
     * @brief Приостанавливает текущее воспроизведение трафика.
     */
    void onPauseClicked();
    
    /**
    * @brief Останавливает воспроизведение трафика.
    */
    void onStopClicked();

private:
    Ui::MainWindow *ui = nullptr; ///< Указатель на объект пользовательского интерфейса Qt.

    QVector<PacketParts> packets_;  ///< Пакеты, считанные из файла дампа и подготовленные к отправке.
    Sender* sender_ = nullptr;  ///< Объект отправки пакетов через выбранный интерфейс.
    Config config_; ///< Текущая конфигурация воспроизведения.

    std::atomic<bool> running_{false};  ///< Флаг активного воспроизведения.
    std::atomic<bool> paused_{false};   ///< Флаг приостановленного воспроизведения.
    bool prepared_ = false; ///< Признак успешной подготовки пакетов к отправке.
    std::thread senderWorker_;  ///< Рабочий поток, в котором выполняется отправка пакетов.

    /**
     * @brief Обновляет статистику загруженного файла в интерфейсе.
     *
     * Выводит количество пакетов и общий объем данных, считанных из PCAP-файла.
     */
    void updateStats();
    
    /**
     * @brief Добавляет сообщение в журнал событий интерфейса.
     *
     * @param msg Текст сообщения для отображения в логе.
     */
    void logMessage(const QString& msg);
    
    /**
    * @brief Заполняет выпадающий список доступными сетевыми интерфейсами.
    */
    void populateInterfaces();
    
    /**
     * @brief Останавливает рабочий поток отправки пакетов.
     *
     * Метод сбрасывает флаги выполнения, снимает паузу, передает Sender запрос
     * на остановку и ожидает завершения потока отправки.
     */
    void stopWorker();
};

#endif // MAINWINDOW_H
