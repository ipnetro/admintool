#include "rcon.h"
#include "serverinfo.h"
#include "worker.h"
#include "mainwindow.h"
#include <QtEndian>

RconQuery::RconQuery(MainWindow *main, ServerInfo *info)
{
    this->isAuthed = false;
    this->packetSize = 0;
    this->packetId = 0;
    this->packetType = 0;
    this->socket = new QTcpSocket();
    this->server = info;

    connect(this->socket, &QTcpSocket::destroyed, this, &RconQuery::deleteLater);
    connect(this->socket, &QTcpSocket::readyRead, this, &RconQuery::socketReadyRead);
    connect(this->socket, &QTcpSocket::disconnected, this, &RconQuery::socketDisconnected);
    connect(this, &RconQuery::rconAuth, main, &MainWindow::RconAuthReady);
    connect(this, &RconQuery::rconOutput, main, &MainWindow::RconOutput);
    connect(this, &RconQuery::rconHistory, main, &MainWindow::AddRconHistory);
}

void RconQuery::socketDisconnected()
{
    this->isAuthed = false;
    this->packetSize = 0;
    this->socket->readAll();
}

void RconQuery::socketReadyRead()
{
    const qint64 headerSize = sizeof(qint32)*3; // size, id, type
    const qint32 minPacketSize = sizeof(qint32)*2; // id + type

    while(this->socket->state() == QAbstractSocket::ConnectedState)
    {
        if(this->packetSize == 0)
        {
            // Wait until the full header has arrived before parsing it.
            if(this->socket->bytesAvailable() < headerSize)
                return;

            QByteArray header = this->socket->read(headerSize);
            const uchar *raw = reinterpret_cast<const uchar *>(header.constData());
            this->packetSize = qFromLittleEndian<qint32>(raw);
            this->packetId = qFromLittleEndian<qint32>(raw + sizeof(qint32));
            this->packetType = qFromLittleEndian<qint32>(raw + sizeof(qint32)*2);

            if(this->packetSize < minPacketSize || this->packetSize > RCON_MAX_PACKET_SIZE)
            {
                // Malformed packet, the stream can't be resynchronised.
                this->packetSize = 0;
                this->isAuthed = false;
                this->socket->abort();
                return;
            }
        }

        const qint64 bodySize = this->packetSize - minPacketSize;

        if(this->socket->bytesAvailable() < bodySize)
            return;

        QByteArray body = this->socket->read(bodySize);
        const qint32 id = this->packetId;
        const qint32 type = this->packetType;
        this->packetSize = 0;

        if(type == RCON_AUTH_RESPONSE)
        {
            if(id == -1)
            {
                this->isAuthed = false;
            }
            else if(id == rconID)
            {
                this->isAuthed = true;
            }
            emit rconAuth(this->server, this->queuedList);
            this->queuedList.clear();
        }
        else if(type == RCON_EXEC_RESPONSE && id == rconID)
        {
            // Body is a null terminated string followed by an empty string.
            int nul = body.indexOf('\0');
            if(nul >= 0)
                body.truncate(nul);
            emit rconOutput(this->server, body);
        }
        //Anything else is something we dont handle, the bytes are already consumed.
    }
}

void RconQuery::auth()
{
    if(this->socket->state() != QAbstractSocket::ConnectedState)
    {
        this->socket->connectToHost(this->server->host, this->server->port);
    }

    this->socket->readAll();

    if(this->server->rconPassword.length() == 0 || this->isAuthed)
        return;

    QByteArray query;
    QDataStream data(&query, QIODevice::ReadWrite);
    data.setByteOrder(QDataStream::LittleEndian);

    // Size must be computed from the UTF-8 bytes actually sent, not the QString length.
    QByteArray password = this->server->rconPassword.toUtf8();
    qint32 size = sizeof(qint32)*2 + password.length()+1 + sizeof(qint8);

    data << size;
    data << rconID;
    data << RCON_AUTH;
    data.writeRawData(password.constData(), password.length()+1);
    data << qint8(0x00);

    this->socket->write(query);
}

void RconQuery::execCommand(QString command, bool history)
{
    if(!this->isAuthed)
    {
        this->auth();
        return;
    }

    if(command.length() == 0)
        return;

    if(history)
        emit rconHistory(command);

    QByteArray query;
    QDataStream data(&query, QIODevice::ReadWrite);
    data.setByteOrder(QDataStream::LittleEndian);

    // Size must be computed from the UTF-8 bytes actually sent, not the QString length.
    QByteArray commandBytes = command.toUtf8();
    qint32 size = sizeof(qint32)*2 + commandBytes.length()+1 + sizeof(qint8);

    data << size;
    data << rconID;
    data << RCON_EXEC_COMMAND;
    data.writeRawData(commandBytes.constData(), commandBytes.length()+1);
    data << qint8(0x00);

    this->socket->write(query);
}
