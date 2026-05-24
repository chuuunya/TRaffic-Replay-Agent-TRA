#include "mainwindow.h"
#include "ui_mainwindow.h"

#include <QDebug>
#include <QHostAddress>
#include <QMessageBox>
#include <QNetworkInterface>
#include <QDir>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);

    // При запуске окна в выпадающий список добавляются доступные сетевые интерфейсы.
    populateInterfaces();

    // Кнопки интерфейса связываются с обработчиками пользовательских действий.
    connect(ui->browseButton, &QPushButton::clicked, this, &MainWindow::onBrowseClicked);
    connect(ui->prepareButton, &QPushButton::clicked, this, &MainWindow::onPrepareClicked);
    connect(ui->startButton, &QPushButton::clicked, this, &MainWindow::onStartClicked);
    connect(ui->pauseButton, &QPushButton::clicked, this, &MainWindow::onPauseClicked);
    connect(ui->stopButton, &QPushButton::clicked, this, &MainWindow::onStopClicked);
}

MainWindow::~MainWindow()
{
    // Перед закрытием окна необходимо остановить рабочий поток отправки.
    stopWorker();

    delete sender_;
    sender_ = nullptr;
    delete ui;
}

void MainWindow::stopWorker()
{
    // Сбрасываются флаги состояния воспроизведения.
    running_.store(false);
    paused_.store(false);

    // Если объект отправки создан, ему передается запрос на остановку.
    if (sender_) {
        sender_->stop();
        sender_->setPaused(false);
    }

    // Основной поток ожидает завершения рабочего потока отправки.
    if (senderWorker_.joinable()) {
        senderWorker_.join();
    }
}

void MainWindow::populateInterfaces()
{
    ui->ifaceComboBox->clear();
    
    // Получается список сетевых интерфейсов, доступных в операционной системе.
    const auto interfaces = QNetworkInterface::allInterfaces();

    for (const QNetworkInterface& iface : interfaces) {
        // В список добавляются только активные интерфейсы, кроме loopback.
        if (iface.flags().testFlag(QNetworkInterface::IsUp)
            && !iface.flags().testFlag(QNetworkInterface::IsLoopBack)) {
            ui->ifaceComboBox->addItem(iface.name());
        }
    }
}

void MainWindow::onBrowseClicked()
{
    // Открывается диалог выбора файла дампа из домашней директории пользователя.
    const QString file = QFileDialog::getOpenFileName(
        this,
        "Выберите PCAP файл",
        QDir::homePath(),
        "PCAP Files (*.pcap *.pcapng)"
    );

    if (file.isEmpty()) {
        return;
    }

    // При выборе нового файла предыдущая отправка останавливается,
    // а состояние подготовки пакетов сбрасывается.
    stopWorker();
    prepared_ = false;
    config_ = Config{};

    ui->filePathLineEdit->setText(file);

    // Файл дампа считывается и преобразуется в список структур PacketParts.
    pcap_reader reader;
    packets_ = reader.readPcapFile(file);

    // После загрузки обновляется статистика и добавляется запись в журнал событий.
    updateStats();
    logMessage(QString("Файл загружен: %1").arg(file));
}

void MainWindow::updateStats()
{
    if (packets_.isEmpty()) {
        ui->fileStatsLabel->setText("Статистика: пакетов 0, объем 0 B");
        return;
    }

    // Общий объем рассчитывается как сумма длин всех считанных пакетов.
    qint64 totalSize = 0;
    for (const auto& pkt : packets_) {
        totalSize += pkt.incl_len;
    }

    ui->fileStatsLabel->setText(
        QString("Статистика: пакетов %1, объем %2 B")
            .arg(packets_.size())
            .arg(totalSize)
    );
}

void MainWindow::logMessage(const QString& msg)
{
    // Сообщение добавляется в текстовый журнал интерфейса.
    ui->logTextEdit->append(msg);
}

void MainWindow::onPrepareClicked()
{
    if (packets_.isEmpty()) {
        QMessageBox::warning(this, "Ошибка", "Нет загруженных пакетов для подготовки");
        return;
    }

    // Перед повторной подготовкой останавливается возможная текущая отправка.
    stopWorker();
    prepared_ = false;

    // Конфигурация заполняется значениями, выбранными пользователем в интерфейсе.
    config_ = Config{};
    config_.interface = ui->ifaceComboBox->currentText();
    config_.speed_multiplier = ui->speedSpinBox->value();

    if (config_.interface.isEmpty()) {
        QMessageBox::warning(this, "Ошибка", "Не выбран сетевой интерфейс");
        return;
    }

    if (config_.speed_multiplier <= 0.0) {
        QMessageBox::warning(this, "Ошибка", "Коэффициент скорости должен быть больше 0");
        return;
    }

    if (ui->ipRemapCheckBox->isChecked()) {
        // При включенном переназначении IP считываются новые адреса источника и назначения.
        const QString srcIP = ui->srcSubnetLineEdit->text().trimmed();
        const QString dstIP = ui->dstSubnetLineEdit->text().trimmed();

        if (QHostAddress(srcIP).isNull() || QHostAddress(dstIP).isNull()) {
            QMessageBox::warning(this, "Ошибка", "Введите корректные IPv4-адреса источника и назначения");
            return;
        }

        config_.source_ip = srcIP;
        config_.dest_ip = dstIP;
    } else {
        // Если переназначение IP отключено, содержимое пакетов не изменяется.
        // Для отправки достаточно рассчитать временную линию воспроизведения.
        TimelineManager timeline(config_);
        timeline.assignTimeline(packets_);
        prepared_ = true;
        logMessage("Пакеты подготовлены к отправке без переназначения IP");
        return;
    }

    // Для корректной отправки измененных Ethernet-кадров определяются MAC-адреса.
    if (!MacResolver::resolveMacsForConfig(config_)) {
        QMessageBox::warning(this, "Ошибка", "Не удалось определить MAC адреса. Проверьте интерфейс, IP назначения и права запуска.");
        return;
    }

    // Каждый пакет модифицируется с учетом новых IP- и MAC-адресов.
    PacketModifier modifier(config_);
    for (auto& pkt : packets_) {
        modifier.modifyPacket(pkt);
    }

    // После модификации рассчитываются задержки между пакетами.
    TimelineManager timeline(config_);
    timeline.assignTimeline(packets_);

    prepared_ = true;
    logMessage("Пакеты подготовлены к отправке");
}

void MainWindow::onStartClicked()
{
    if (packets_.isEmpty()) {
        QMessageBox::warning(this, "Ошибка", "Нет пакетов для отправки");
        return;
    }

    if (!prepared_ || config_.interface.isEmpty()) {
        QMessageBox::warning(this, "Ошибка", "Сначала нажмите кнопку подготовки пакетов");
        return;
    }

    if (running_.load()) {
        // Если отправка уже идет, кнопка Start используется для снятия паузы.
        if (paused_.load() && sender_) {
            sender_->setPaused(false);
            paused_.store(false);

            ui->statusLabel->setText("Статус: воспроизведение");
            logMessage("Воспроизведение продолжено");
            return;
        }
        QMessageBox::information(this, "Информация", "Воспроизведение уже запущено");
        return;
    }

    // Если предыдущий рабочий поток завершился, его необходимо присоединить.
    if (senderWorker_.joinable()) {
        senderWorker_.join();
    }

    // Перед новым запуском создается объект отправки для выбранного интерфейса.
    delete sender_;
    sender_ = new Sender(config_.interface);
    sender_->resetStop();
    sender_->setPaused(false);

    // Callback передает прогресс отправки из рабочего потока в GUI.
    sender_->setProgressCallback([this](int current, int total){
        QMetaObject::invokeMethod(this, [this, current, total]() {
            if(total<=0) {
                ui->progressBar->setValue(0);
                ui->statusLabel->setText("Статус: отправка");
                return;
            }
            
            // Процент выполнения рассчитывается по количеству обработанных пакетов.
            int percent = static_cast<int>(
                (static_cast<double>(current)/ static_cast<double>(total))*100.0
                );
            ui->progressBar->setValue(percent);
            ui->statusLabel->setText(
                QString("Статус: отправлено %1/%2 пакетов").arg(current).arg(total)
            );
        }, Qt::QueuedConnection);

    });

    running_.store(true);
    ui->statusLabel->setText("Статус: воспроизведение");
    ui->progressBar->setValue(0);
    logMessage("Воспроизведение начато");

    // Отправка выполняется в отдельном потоке, чтобы графический интерфейс не зависал.
    senderWorker_ = std::thread([this]() {
        const bool ok = sender_ && sender_->sendPackets(packets_);
        running_.store(false);

        // После завершения отправки результат передается обратно в GUI-поток.
        QMetaObject::invokeMethod(this, [this, ok]() {
            ui->statusLabel->setText(ok ? "Статус: завершено" : "Статус: завершено с ошибкой");
            ui->progressBar->setValue(100);
            logMessage(ok ? "Воспроизведение завершено" : "Воспроизведение завершено: пакеты не отправлены");
        }, Qt::QueuedConnection);
    });
}

void MainWindow::onPauseClicked()
{
    if (!sender_ || !running_.load()) {
        return;
    }

    if(paused_.load()) {
        logMessage("Воспроизведение уже на паузе");
        return;
    }

    // Объекту Sender передается флаг паузы, а состояние фиксируется в MainWindow.
    sender_->setPaused(true);
    paused_.store(true);

    ui->statusLabel->setText("Статус: пауза");
    logMessage("Воспроизведение приостановлено");
}

void MainWindow::onStopClicked()
{
    // Останавливается рабочий поток и сбрасывается состояние паузы.
    stopWorker();
    paused_.store(false);

    ui->statusLabel->setText("Статус: остановлено");
    logMessage("Воспроизведение остановлено");
}
