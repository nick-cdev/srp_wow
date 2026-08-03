#include <stdint.h>
#include <stdio.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include "socket_wrap.h"

#pragma comment(lib, "ws2_32.lib")

#define MAX_SOCKETS 100

WSADATA wsaData;

SOCKET socket_array[MAX_SOCKETS];
int socket_counter=0;
int sw_initialized = 0;

int SocketWrap_NewSocket(struct stSocketWrap* sw)
{
    SOCKET* s = &socket_array[socket_counter];
    *s= socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

    if (*s == INVALID_SOCKET) {
        printf("Socket creation failed: %d\n", WSAGetLastError());
        goto RETURN_ERROR;
    }
    struct sockaddr_in serverAddr;

    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(sw->port);
    inet_pton(AF_INET, sw->IP, &serverAddr.sin_addr);
    inet_pton(AF_INET, sw->IP, &sw->ip);

    printf("Connecting to %s:%d...\n", sw->IP, sw->port);
    if (connect(*s, (struct sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) {
        printf("Connection failed: %d\n", WSAGetLastError());
        goto RETURN_ERROR;
    }

    sw->socket_ID = socket_counter;
    socket_counter++;
    return 1;
RETURN_ERROR:
    sw->socket_ID = -1;
    return 0;
}

void SocketWrap_CloseSocket(struct stSocketWrap* sw)
{
    SOCKET* s = &socket_array[sw->socket_ID];
    if (*s != INVALID_SOCKET) {
        closesocket(*s);
        *s = INVALID_SOCKET;
    }
    sw->socket_ID = -1;
}

int SocketWrap_Init()
{
    // 1. Initialize Winsock
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        printf("Winsock initialization failed.\n");
        goto RETURN_ERROR;
    }

    for (int i = 0; i < MAX_SOCKETS; i++)
    {
        socket_array[i] = INVALID_SOCKET;
    }

    sw_initialized = 1;
    return 1;
RETURN_ERROR:
    return 0;
}
void SocketWrap_Free()
{

    for (int i = 0; i < MAX_SOCKETS; i++)
    {
        if (socket_array[i] != INVALID_SOCKET) {
            closesocket(socket_array[i]);
            socket_array[i] = INVALID_SOCKET;
        }
    }

    WSACleanup();
    socket_counter = 0;
    sw_initialized = 0;

}

int SocketWrap_send(struct stSocketWrap* sw, uint8_t* payloadBuffer, int payloadBuffer_size)
{
    if (!sw_initialized) return 0;
    if (sw->socket_ID == -1)
    {
        return 0;
    }
        SOCKET* s = &socket_array[sw->socket_ID];
        if (*s==INVALID_SOCKET)
        {
            return 0;
        }

    int bytesSent = send(*s, (const char*)payloadBuffer, payloadBuffer_size, 0);
    if (bytesSent == SOCKET_ERROR) {
        printf("Failed to send packet: %d\n", WSAGetLastError());
    }
    else {
        printf("Successfully sent packet (%d bytes).\n", bytesSent);
    }

    return 1;
}
int SocketWrap_recv(struct stSocketWrap* sw, uint8_t* payloadBuffer, int payloadBuffer_size)
{
    if (!sw_initialized) return 0;
    if (sw->socket_ID == -1)
    {
        return 0;
    }
    SOCKET* s = &socket_array[sw->socket_ID];
    if (*s == INVALID_SOCKET)
    {
        return 0;
    }

    printf("Waiting for response from server...\n");

    // Block and read data from the server socket
    int bytesReceived = recv(*s, (char*)payloadBuffer, payloadBuffer_size, 0);

    if (bytesReceived == SOCKET_ERROR) {
        printf("Receive failed with error: %d\n", WSAGetLastError());
        return 0;
    }
    else if (bytesReceived == 0) {
        printf("Server closed the connection prematurely.\n");
        return 0;
    }

    printf("Received %d bytes from server.\n", bytesReceived);

    return 1;
}