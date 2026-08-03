#pragma once
#include <stdint.h>


//Client CMD_AUTH_LOGON_CHALLENGE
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

#pragma pack(push, 1)
typedef struct {
    uint8_t  cmd;             // 0x01 (CMD_AUTH_LOGON_PROOF)
    uint8_t  A[32];           // Client public ephemeral value (Little Endian)
    uint8_t  M1[20];          // SHA-1 Client Proof hash
    uint8_t  crc_hash[20];    // File matrix check (can be all zeros in 3.3.5a)
    uint8_t  number_of_keys;  // 0x00
    uint8_t  security_flags;  // 0x00
} ClientLogonProof;
#pragma pack(pop)