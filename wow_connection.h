#include <winsock2.h>

extern int Init_WowConnection();
extern void Free_WowConnection();
extern int OpenAuth_WowConnection(PCSTR server_ip, u_short port);
extern void CloseAuth_WowConnection();