#include <stdio.h>
#include <stdint.h>
#include <openssl/evp.h> 
#include <openssl/bn.h>
#include <openssl/rand.h>

#pragma comment(lib, "libssl.lib")
#pragma comment(lib, "libcrypto.lib")

#define MAX_ACCOUNT_STR 16

//hardcoded in trinity core 3.3.5a auth
uint8_t TRINITY_g = 7;
uint8_t TRINITY_N[32] = { 0xB7, 0x9B, 0x3E, 0x2A, 0x87, 0x82, 0x3C, 0xAB, 0x8F, 0x5E, 0xBF, 0xBF, 0x8E, 0xB1, 0x01, 0x08, 0x53, 0x50, 0x06, 0x29, 0x8B, 0x5B, 0xAD, 0xBD, 0x5B, 0x53, 0xE1, 0x89, 0x5E, 0x64, 0x4B, 0x89 };

struct stWOW_SRP6Data
{
    uint8_t login[MAX_ACCOUNT_STR];
    uint8_t K[40];
    uint8_t M1[20];
    uint8_t M2[20];

    struct stBIGNUM
    {
        BIGNUM* v;  // Result
        BIGNUM* g;  // Base
        BIGNUM* x;  // Exponent
        BIGNUM* N;  // Modulus

        BIGNUM* b;  // random private ephemeral key b
        BIGNUM* B; // generated server public key B

        BIGNUM* a;  // random private ephemeral key a
        BIGNUM* A; // generated client public key A
        BIGNUM* u;

        BIGNUM* S;
    };
};
struct stWOW_SRP6Data srp6;
BN_CTX* ctx;

int BIGNUM_Init()
{
    // 1. Allocate the context wrapper
    ctx = BN_CTX_new();
    if (!ctx) {

        return 0;

    }

    // 2. Open a new stack frame inside the context memory pool
    BN_CTX_start(ctx);

    // 3. Fast-fetch variables directly from the pool (Returns initialized BIGNUM*)
    srp6.v = BN_CTX_get(ctx);
    srp6.g = BN_CTX_get(ctx);
    srp6.x = BN_CTX_get(ctx);
    srp6.N = BN_CTX_get(ctx);
    srp6.b = BN_CTX_get(ctx);
    srp6.B = BN_CTX_get(ctx);
    srp6.a = BN_CTX_get(ctx);
    srp6.A = BN_CTX_get(ctx);
    srp6.u = BN_CTX_get(ctx);
    srp6.S = BN_CTX_get(ctx);

    // 4. Verify all allocations succeeded at once
    if (!srp6.S) {
        // If any BN_CTX_get failed or ran out of pool space, the final one returns NULL
        return 0;
    }


    return 1;
}
void BIGNUM_Free()
{
    // 5. Cleanup: Closes the frame and resets the memory pool instantly
    BN_CTX_end(ctx);      // Releases all 8 BIGNUMs safely
    BN_CTX_free(ctx);     // Destroys the main context object
}

void Array_To_BIGNUMBER(uint8_t* array, uint32_t array_len, BIGNUM* BN)
{
    if (BN_lebin2bn(array, array_len, BN) == NULL) {
        printf("ArrayToBIGNUMBER: Conversion failed.\n");
    }
}

void generate_client_A() {
    BN_CTX* ctx = BN_CTX_new();

    // Set generator g = 7
    BN_set_word(srp6.g, (BN_ULONG)TRINITY_g);

    //LE TO BE : TRINITY_N
    Array_To_BIGNUMBER(TRINITY_N, sizeof(TRINITY_N), srp6.N);

    unsigned char a_bytes[19];
    unsigned char A_bytes[32];

    do {
        // 1. Generate random 19-byte private key 'a'
        RAND_bytes(a_bytes, 19);
        BN_bin2bn(a_bytes, 19, srp6.a);

        // 2. Calculate A = g^a mod N
        BN_mod_exp(srp6.A, srp6.g, srp6.a, srp6.N, ctx);

        // 3. Safety check: A % N cannot equal 0
    } while (BN_is_zero(srp6.A));

    // 4. Export BigNumber A to 32-byte array (padded if necessary)
    BN_bn2binpad(srp6.A, A_bytes, 32);

    // Clean up memory
    BN_CTX_free(ctx);
}