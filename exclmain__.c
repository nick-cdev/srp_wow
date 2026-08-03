
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h> 
#include <openssl/bn.h>

#include "socket_wrap.h"


#pragma comment(lib, "libssl.lib")
#pragma comment(lib, "libcrypto.lib")

struct stPacketData
{
    uint8_t* packetBuffer;
    uint16_t packetPayloadSize;
};


extern int wow_SRP6_Start();
//extern int fill_CMD_AUTH_LOGON_CHALLENGE(char* USERNAME, struct stPacketData* pd);
//extern int server_CMD_AUTH_LOGON_CHALLENGE(uint8_t* recvBuffer, int size);
extern struct stPacketData packetdata;

extern struct stWOW_SRP6Data srp6;
int exiting = 0;

#define SERVER_IP "127.0.0.1"
#define SERVER_AUTH_PORT 3724
#define SERVER_WORLD_PORT 8085
#define USERNAME "Q"
#define PASSWORD "Q"

struct stPacketData packetdata;
struct stSRP6Data srp6;


int main()
{
    if (!SocketWrap_Init())
    {
        return 0;
    }
   
    wow_SRP6_Start();

    SocketWrap_Free();
    return 0;
    ///////
    // 1. Allocate a temporary buffer to hold the maximum possible server response
    uint8_t recvBuffer[1024];
    memset(recvBuffer, 0, sizeof(recvBuffer));
    // 5. Success! Extract and display the cryptographic Salt and B values
    printf("\n=== Logon Challenge Success ===\n");

    printf("Salt (s) [32 bytes]:\n");
    for (int i = 0; i < 32; i++) {
        printf("%02X ", response->s[i]);
    }
    printf("\n\n");

    printf("Server Public Value (B) [32 bytes]:\n");
    for (int i = 0; i < 32; i++) {
        printf("%02X ", response->B[i]);
    }
    printf("\n================================\n");

    // ... Proceed to local SRP6 math calculations here ...
    uint8_t A_bytes[32];
    uint8_t m1_buffer[20 + 20 + 32 + 32 + 32 + 40];
    uint8_t K_bytes[40];
    
    calculate_srp6_proof(
        USERNAME,
        PASSWORD,
        response->s,
        response->B,
        response->N,
        response->g[0], // FIX: Pass the actual value (0x07) instead of the address!
        A_bytes,
        m1_buffer,
        K_bytes
    );

    printf("Client Public Ephemeral Key (A)[32]:\n");
    for (int i = 0; i < 32; i++) {
        printf("%02X ", A_bytes[i]);
    }
    printf("\n================================\n");
    printf("Client Proof (M1) - SHA-1[20]:\n");
    for (int i = 0; i < 20; i++) {
        printf("%02X ", m1_buffer[i]);
    }
    printf("\n================================\n");
   
    printf("K_bytes[40]:\n");
    for (int i = 0; i < 40; i++) {
        printf("%02X ", K_bytes[i]);
    }
    printf("\n================================\n");

    //proof client
    //proof_client(&A_bytes, &m1_buffer, connectSocket);
    proof_client(A_bytes, m1_buffer, connectSocket);
    
    EXIT:
    // 6. Clean up
    Stop(0);
    return 0;
}