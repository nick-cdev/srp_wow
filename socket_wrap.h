#include <stdint.h>
#include <winsock2.h>

struct stSocketWrap
{
    int socket_ID;//readonly. -1 = INVALID_SOCKET
    PCSTR IP;
    uint32_t ip;//readonly
    u_short port;
};

extern int SocketWrap_NewSocket(struct stSocketWrap* sw);
extern void SocketWrap_CloseSocket(struct stSocketWrap* sw);
extern int SocketWrap_Init();
extern void SocketWrap_Free();
extern int SocketWrap_send(struct stSocketWrap* sw, uint8_t* payloadBuffer, int payloadBuffer_size);
extern int SocketWrap_recv(struct stSocketWrap* sw, uint8_t* payloadBuffer, int payloadBuffer_size);
