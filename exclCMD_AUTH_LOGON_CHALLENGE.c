#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "socket_wrap.h"



#pragma pack(push, 1)
typedef struct {
    uint8_t  cmd;             // 0x00 (CMD_AUTH_LOGON_CHALLENGE)
    uint8_t  pversion;           // 0x08
    uint16_t size;            // Total bytes in packet minus these first 4 bytes
    char     gamename[4];     // "WoW\0" 
    uint8_t  version1;        // 3
    uint8_t  version2;        // 3
    uint8_t  version3;        // 5
    uint16_t build;           // 12340
    char     platform[4];     // "68x\0" (Intel x86)
    char     os[4];           // "niW\0" (Windows)
    char     country[4];      // "SUne"  (enUS locale reversed)
    uint32_t timezone_bias;   // e.g., 0
    uint32_t ip;              // Client IP (Network Byte Order)
    uint8_t  I_len;           // Length of Username string
    // Followed by: char username[I_len]
} Client_AuthLogonChallenge;
#pragma pack(pop)


#pragma pack(push, 1)
typedef struct {
    uint8_t  cmd;        // 0x00 (CMD_AUTH_LOGON_CHALLENGE)
    uint8_t  pversion;   // 0x00 protocol version Int
    uint8_t  error;      // 0x00 if successful. Non-zero means login failed/error.

    // The following fields only exist if error == 0x00
    uint8_t  B[32];      // Server public ephemeral value (B)
    uint8_t  g_len;      // Length of generator (g) - usually 1 byte
    uint8_t  g[1];       // Generator value (usually 0x07)
    uint8_t  N_len;      // Length of modulus (N) - usually 32 bytes
    uint8_t  N[32];      // Modulus value
    uint8_t  s[32];      // Account Salt (s)
    uint8_t  CRCsalt[16];   // CRC salt
    uint8_t  security_flags; // Security flags (e.g., authenticator matrix)
} Server_AuthLogonChallenge;
#pragma pack(pop)

int client_CMD_AUTH_LOGON_CHALLENGE(char* USERNAME, struct stPacketData* pd)
{
    // Define structures & compute variable-length fields
    uint8_t usernameLen = (uint8_t)strlen(USERNAME);
    pd->packetBuffer = sizeof(Client_AuthLogonChallenge) + usernameLen;// pd->packetPayloadSize ??

    // Allocate memory for packet struct + the variable length username string
    pd->packetBuffer = (uint8_t*)malloc(pd->packetPayloadSize);
    if (!pd->packetBuffer) {
        goto EXIT;
    }
    Client_AuthLogonChallenge* challenge = (Client_AuthLogonChallenge*)pd->packetBuffer;

    // 3. Populate WoW specific packet structure fields
    challenge->cmd = 0x00; // CMD_AUTH_LOGON_CHALLENGE
    challenge->pversion = 0x08;
    // Size field counts everything after the 'size' field itself (packetPayloadSize - 4)
    challenge->size = pd->packetPayloadSize - 4;

    memcpy(challenge->gamename, "WoW\0", 4);
    challenge->version1 = 3;
    challenge->version2 = 3;
    challenge->version3 = 5;
    challenge->build = 12340; // 3.3.5a Build 12340

    memcpy(challenge->platform, "68x\0", 4); // x86
    memcpy(challenge->os, "niW\0", 4);       // Win
    memcpy(challenge->country, "SUne", 4);    // enUS (Little Endian representation)

    challenge->timezone_bias = 0;
    inet_pton(AF_INET, SERVER_IP, &challenge->ip);
    challenge->I_len = usernameLen;

    // Append the raw username directly after the structured fields
    memcpy(pd->packetBuffer + sizeof(Client_AuthLogonChallenge), USERNAME, usernameLen);

    return 1;
EXIT:
    free(pd->packetBuffer);
    Stop(1);
    return 0;
}

int server_CMD_AUTH_LOGON_CHALLENGE(uint8_t* recvBuffer, int size)
{
    // Cast the buffer to our server response structure
    Server_AuthLogonChallenge* response = (Server_AuthLogonChallenge*)recvBuffer;

    // Validate the response Opcode and Error status
    if (response->cmd != 0x00) {
        printf("Error: Unexpected command opcode received (0x%02X).\n", response->cmd);
        goto EXIT;
    }

    if (response->error != 0x00) {
        // Common WoW error codes: 0x03 = Account banned, 0x04 = Unknown account, 0x06 = Wrong build
        printf("Server rejected logon challenge. Error Code: 0x%02X\n", response->error);
        goto EXIT;
    }

    srp6.B = response->B;

    return 1;
EXIT:
    Stop(1);
    return 0;

}