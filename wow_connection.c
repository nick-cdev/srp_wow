#define _CRT_SECURE_NO_WARNINGS
#include <stdint.h>
#include <stdlib.h>

#include "socket_wrap.h"
#include "packet_structs.h"
#include "prepare_packets.h"
#include "wow_SRP6.h"

extern void string_to_uppercase(char* str);

#define MAX_AUTH_PACKET_SIZE 65535
#define SERVER_AUTH_PORT_335a 3724
#define SERVER_WORLD_PORT_335a 8085
#define MAX_ACCOUNT_STR 16
#define MAX_PASSWORD_STR 100

enum eWowVersion
{
    WOW_TRINITYCORE_335a = 1,//
    WOW_ = 2,
};

void string_to_uppercase2(char* str,char* buffer,size_t size) {
    memset(buffer,0, size);
    // Loop until we hit the null terminator '\0'
    for (int i = 0; str[i] != '\0'; i++) {
        // toupper() automatically leaves numbers, colons, and symbols alone
        buffer[i] = toupper((unsigned char)str[i]);
    }
}

void printarray2(uint8_t* pointer, uint32_t size, char* header)
{
    printf("%s: ", header);
    for (unsigned int i = 0; i < size; i++) {
        printf("%02x", pointer[i]);
    }
    printf("\n");
}

int wow_Login(PCSTR server_ip, enum eWowVersion ver,char* username,char* password)
{
  
    if (!BIGNUM_Init())
    {
        return 0;
    }

    // 1. Allocate the absolute maximum possible size for an auth packet
    uint8_t* packetBuffer = (uint8_t*)malloc(MAX_AUTH_PACKET_SIZE);
    if (packetBuffer == NULL) {
        printf("Memory allocation failed!\n");
        return 0;
    }
    if (!SocketWrap_Init())
    {
        return 0;
    }
    char usr[MAX_ACCOUNT_STR+1] = { 0 };
    char pass[MAX_PASSWORD_STR+1] = { 0 };
    string_to_uppercase2(username,&usr, MAX_ACCOUNT_STR+1);
    string_to_uppercase2(password,&pass, MAX_PASSWORD_STR+1);


    //test
     //wow_SRP6_TEST();
    //end test
    struct stSocketWrap sw_auth;
    sw_auth.IP = server_ip;
    sw_auth.port = SERVER_AUTH_PORT_335a;
    if (!SocketWrap_NewSocket(&sw_auth))
    {
        return 0;
    }
    //strcpy(packetBuffer,"TEST123");
    //PACKET ROUND 1. Client Sends Request (Opcode 0x00 CMD_AUTH_LOGON_CHALLENGE)
    int payloadsize=client_CMD_AUTH_LOGON_CHALLENGE(&usr,sw_auth.ip, packetBuffer);
    SocketWrap_send(&sw_auth, packetBuffer,payloadsize);
    //PACKET ROUND 1. Server Responds(Opcode 0x00 CMD_AUTH_LOGON_CHALLENGE)
    SocketWrap_recv(&sw_auth, packetBuffer, sizeof(Server_AuthLogonChallenge));
    Server_AuthLogonChallenge* server_challenge = (Server_AuthLogonChallenge*)packetBuffer;
    printarray2(&server_challenge->s,32,"s[32]");
    
    //PACKET ROUND 2: Logon Proof Validation(Opcode 0x01 CMD_AUTH_LOGON_PROOF)
    generate_client_A();


    SocketWrap_CloseSocket(&sw_auth);
    //jkjkj

    free(packetBuffer);
    SocketWrap_Free();
    BIGNUM_Free();
    return 1;
}