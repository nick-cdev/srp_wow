#include "packet_structs.h"

//returns payload size
int client_CMD_AUTH_LOGON_CHALLENGE(char* USERNAME,uint32_t ip, uint8_t* p)
{
    // Define structures & compute variable-length fields
    uint8_t usernameLen = (uint8_t)strlen(USERNAME);
    int PayloadSize = sizeof(Client_AuthLogonChallenge) + usernameLen;
    Client_AuthLogonChallenge* challenge = (Client_AuthLogonChallenge*)p;

    // 3. Populate WoW specific packet structure fields
    challenge->cmd = 0x00; // CMD_AUTH_LOGON_CHALLENGE
    challenge->pversion = 0x08;
    // Size field counts everything after the 'size' field itself (packetPayloadSize - 4)
    challenge->size = PayloadSize - 4;

    memcpy(challenge->gamename, "WoW\0", 4);
    challenge->version1 = 3;
    challenge->version2 = 3;
    challenge->version3 = 5;
    challenge->build = 12340; // 3.3.5a Build 12340

    memcpy(challenge->platform, "68x\0", 4); // x86
    memcpy(challenge->os, "niW\0", 4);       // Win
    memcpy(challenge->country, "SUne", 4);    // enUS (Little Endian representation)

    challenge->timezone_bias = 0;
    //inet_pton(AF_INET, SERVER_IP, &challenge->ip);
    challenge->ip = ip;
    challenge->I_len = usernameLen;

    // Append the raw username directly after the structured fields
    memcpy(p + sizeof(Client_AuthLogonChallenge), USERNAME, usernameLen);

    return PayloadSize;
}

//returns payload size
int client_CMD_AUTH_LOGON_PROOF()
{
    
}