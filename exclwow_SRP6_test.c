#include <stdint.h>
#include <openssl/evp.h> 
#include <openssl/bn.h>
#include "socket_wrap.h"

#pragma comment(lib, "libssl.lib")
#pragma comment(lib, "libcrypto.lib")

#define MAX_ACCOUNT_STR 16

#define SALT_LEN 32
#define SHA1_LEN 20

//hardcoded in trinity core 3.3.5a auth
uint8_t TRINITY_g = 7;
uint8_t TRINITY_N[32] = { 0xB7, 0x9B, 0x3E, 0x2A, 0x87, 0x82, 0x3C, 0xAB, 0x8F, 0x5E, 0xBF, 0xBF, 0x8E, 0xB1, 0x01, 0x08, 0x53, 0x50, 0x06, 0x29, 0x8B, 0x5B, 0xAD, 0xBD, 0x5B, 0x53, 0xE1, 0x89, 0x5E, 0x64, 0x4B, 0x89 };

//for testing
#define USERNAME "test"
#define PASSWORD "TEST"
uint8_t test_salt[SALT_LEN] = { 0x85,0x98,0x91,0x6D,0x31,0x6F,0xF8,0x15,0x3C,0x23,0xAE,0x77,0xCE,0x67,0x00,0x9C,0x68,0x3F,0xD1,0x0D,0xF8,0xF6,0x6F,0x6E,0x96,0x05,0x0C,0x87,0x02,0x08,0xDB,0x16 };
uint8_t test_b[] = { 0x86, 0xC4, 0xC5, 0x39, 0xC8, 0xBD, 0xA1, 0xF6, 0x50, 0xCA, 0xB0, 0x32, 0x19, 0x99, 0x59, 0xD4, 0x9E, 0x53, 0xE9, 0x53, 0x9F, 0x4F, 0x97, 0x05, 0xB2, 0xC7, 0x10, 0xB2, 0x24, 0x48, 0xD9, 0x6D };
uint8_t test_A[] = { 0xEC, 0x89, 0x5E, 0x04, 0x5B, 0xB7, 0xDD, 0x62, 0x8C, 0xCF, 0xA7, 0x15, 0x11, 0x6A, 0x39, 0xCB, 0x00, 0xC5, 0x5B, 0x63, 0x61, 0xA2, 0x29, 0xFA, 0x8D, 0xAC, 0x5B, 0x73, 0xD6, 0x38, 0x77, 0x3E };
//end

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

        BIGNUM* B; // generated server public key B
        BIGNUM* b;  // random private ephemeral key b

        BIGNUM* a;  // random private ephemeral key a
        BIGNUM* A; // generated client public key A
        BIGNUM* u;

        BIGNUM* S;
    };
};
struct stWOW_SRP6Data srp6;
BN_CTX* ctx;
//////////// helper functions
void string_to_uppercase(char* str) {
    // Loop until we hit the null terminator '\0'
    for (int i = 0; str[i] != '\0'; i++) {
        // toupper() automatically leaves numbers, colons, and symbols alone
        str[i] = toupper((unsigned char)str[i]);
    }
}
int concat_credentials(char* username, char* password, uint8_t* buffer, uint32_t buffer_size)
{
    memset(buffer, 0, buffer_size);
    snprintf(buffer, buffer_size, "%s:%s", username, password);
    //  string_to_uppercase(buffer);
    return strlen(username) + strlen(password) + 1;
}
void calculate_sha1(uint8_t* input, uint32_t input_size, uint8_t* output_hash) {
    // Create a message digest context
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();

    // Fetch the SHA-1 algorithm implementation
    const EVP_MD* md = EVP_get_digestbyname("SHA1");

    // Initialize, Update, and Finalize using the EVP API
    EVP_DigestInit_ex(mdctx, md, NULL);
    EVP_DigestUpdate(mdctx, input, input_size);
    EVP_DigestFinal_ex(mdctx, output_hash, 0);

    // Clean up memory
    EVP_MD_CTX_free(mdctx);
}
void printarray(uint8_t* pointer, uint32_t size, char* header)
{
    printf("%s: ", header);
    for (unsigned int i = 0; i < size; i++) {
        printf("%02x", pointer[i]);
    }
    printf("\n");
}
void print_bignum_as_little_endian(const BIGNUM* bn, char* header) {
    // 1. Determine how many bytes the BIGNUM needs
    int total_bytes = BN_num_bytes(bn);
    if (total_bytes == 0) {
        printf("00\n");
        return;
    }

    // 2. Allocate a temporary buffer for the bytes
    unsigned char* buffer = malloc(total_bytes);
    if (buffer == NULL) {
        printf("Memory allocation error\n");
        return;
    }

    // 3. Export the BIGNUM directly into the buffer as Little-Endian
    BN_bn2lebinpad(bn, buffer, total_bytes);

    // 4. Print the bytes sequentially (index 0 is the least significant byte)
    printf("%s: ", header);
    for (int i = 0; i < total_bytes; i++) {
        printf("%02X", buffer[i]);
    }
    printf("\n");

    // 5. Clean up memory
    free(buffer);
}
void Array_To_BIGNUMBER(uint8_t* array, uint32_t array_len, BIGNUM* BN)
{
    if (BN_lebin2bn(array, array_len, BN) == NULL) {
        printf("ArrayToBIGNUMBER: Conversion failed.\n");
    }
}
void BIGNUMBER_To_Array(uint8_t* array, uint32_t array_len, BIGNUM* BN)
{
    if (BN_bn2lebinpad(BN, array, array_len) == NULL) {
        printf("BIGNUMBER_To_Array: Conversion failed.\n");
    }
}
////////////meat of wow srp6 auth
void calculate_verifier()
{
    BN_set_word(srp6.g, (BN_ULONG)TRINITY_g);

    //LE TO BE : TRINITY_N
    Array_To_BIGNUMBER(TRINITY_N, sizeof(TRINITY_N), srp6.N);
    print_bignum_as_little_endian(srp6.N, "BIGNUM LE TO BE : N ");

    //////////////////////////////////

    // 4. Perform the Math: v = g^x (mod N)
    // Signature: BN_mod_exp(result, base, exponent, modulus, context);
    if (BN_mod_exp(srp6.v, srp6.g, srp6.x, srp6.N, ctx) != 1) {
        printf("Error during modular exponentiation.\n");
    }

    print_bignum_as_little_endian(srp6.v, "BIGNUM LE TO BE : v ");

}
int generate_server_public_key() {

    // 1. Allocate temporary variables for our intermediate steps
    BIGNUM* k = BN_new();
    BIGNUM* gb_mod_N = BN_new();
    BIGNUM* kv_mod_N = BN_new();

    BN_set_word(k, 3);

    Array_To_BIGNUMBER(test_b, sizeof(test_b), srp6.b);
    print_bignum_as_little_endian(srp6.b, "BIGNUM LE TO BE : b ");


    // 3. Step A: Calculate (g^b) mod N
    if (BN_mod_exp(gb_mod_N, srp6.g, srp6.b, srp6.N, ctx) != 1) {
        goto error;
    }

    // 4. Step B: Calculate (k * v) mod N
    if (BN_mod_mul(kv_mod_N, k, srp6.v, srp6.N, ctx) != 1) {
        goto error;
    }

    // 5. Step C: Combine them -> B = (k*v + g^b) mod N
    if (BN_mod_add(srp6.B, kv_mod_N, gb_mod_N, srp6.N, ctx) != 1) {
        goto error;
    }

    // 6. SRP Safety Check: B mod N must NEVER equal 0
    if (BN_is_zero(srp6.B)) {
        printf("Security Alert: Generated public key B is 0. Aborting session!\n");
        goto error;
    }

    print_bignum_as_little_endian(srp6.B, "BIGNUM : B ");

    // Cleanup and success
    BN_clear_free(gb_mod_N);
    BN_clear_free(kv_mod_N);
    BN_clear_free(k);
    return 1; // Success!

error:
    BN_clear_free(gb_mod_N);
    BN_clear_free(kv_mod_N);
    return 0; // Failed
}
int calculate_scrambling_parameter() {

    Array_To_BIGNUMBER(test_A, sizeof(test_A), srp6.A);
    print_bignum_as_little_endian(srp6.A, "BIGNUM LE TO BE : A ");

    // 1. Determine the strict protocol block size based on N
    int block_size = BN_num_bytes(srp6.N);
    int combined_size = block_size * 2;

    // 2. Allocate a temporary layout buffer to hold the padded bytes of A and B
    uint8_t* combined_buffer = malloc(combined_size);
    if (!combined_buffer) return 0;

    BIGNUMBER_To_Array(combined_buffer, BN_num_bytes(srp6.A), srp6.A);
    BIGNUMBER_To_Array(combined_buffer + BN_num_bytes(srp6.A), BN_num_bytes(srp6.b), srp6.B);
    printarray(combined_buffer, combined_size, "combined_size");

    // 4. Compute the SHA-1 Hash

    uint8_t out_hash[SHA1_LEN];
    calculate_sha1(combined_buffer, combined_size, &out_hash);
    Array_To_BIGNUMBER(out_hash, sizeof(out_hash), srp6.u);
    print_bignum_as_little_endian(srp6.u, "BIGNUM  : u ");

    // Free the temporary buffer and hashing context immediately
    free(combined_buffer);

    // 6. Mandatory SRP Safety Check: u must NEVER equal 0!
    if (BN_is_zero(srp6.u)) {
        printf("Security Alert: Scrambling parameter u calculated as 0. Aborting session!\n");
        return 0;
    }

    return 1; // Success!
}
int calculate_server_session_key() {
    // Allocate temporary variables for our intermediate math steps
    BIGNUM* v_pow_u = BN_new();
    BIGNUM* A_times_v_pow_u = BN_new();

    // 1. Calculate: v^u mod N
    if (BN_mod_exp(v_pow_u, srp6.v, srp6.u, srp6.N, ctx) != 1) goto error;

    // 2. Calculate: (A * (v^u)) mod N
    if (BN_mod_mul(A_times_v_pow_u, srp6.A, v_pow_u, srp6.N, ctx) != 1) goto error;

    // 3. Calculate the final secret: S = (A * v^u)^b mod N
    if (BN_mod_exp(srp6.S, A_times_v_pow_u, srp6.b, srp6.N, ctx) != 1) goto error;

    print_bignum_as_little_endian(srp6.S, "BIGNUM  : S ");

    // Cleanup and success
    BN_clear_free(v_pow_u);
    BN_clear_free(A_times_v_pow_u);
    return 1;

error:
    BN_clear_free(v_pow_u);
    BN_clear_free(A_times_v_pow_u);
    return 0;
}
void calculate_wow_interleaved_K() {

    // 1. TrinityCore 3.3.5a expects exactly 32 bytes for S
    uint8_t S_bytes[32] = { 0 };

    // TrinityCore variables are Little-Endian, extract S accordingly!
    BN_bn2lebinpad(srp6.S, S_bytes, sizeof(S_bytes));

    // 2. Separate into Even and Odd byte arrays
    uint8_t S_even[16];
    uint8_t S_odd[16];

    for (int i = 0; i < 16; i++) {
        S_even[i] = S_bytes[i * 2];     // Indices: 0, 2, 4, 6...
        S_odd[i] = S_bytes[i * 2 + 1]; // Indices: 1, 3, 5, 7...
    }

    // 3. Hash both tracks independently using SHA-1
    uint8_t hash_even[20];
    uint8_t hash_odd[20];

    EVP_MD_CTX* ctx2 = EVP_MD_CTX_new();
    const EVP_MD* md = EVP_get_digestbyname("SHA1");

    // Hash the Even Track
    EVP_DigestInit_ex(ctx2, md, NULL);
    EVP_DigestUpdate(ctx2, S_even, 16);
    EVP_DigestFinal_ex(ctx2, hash_even, NULL);

    // Hash the Odd Track
    EVP_DigestInit_ex(ctx2, md, NULL);
    EVP_DigestUpdate(ctx2, S_odd, 16);
    EVP_DigestFinal_ex(ctx2, hash_odd, NULL);

    EVP_MD_CTX_free(ctx2);

    // 4. Interleave the hash results into the final 40-byte Key buffer
    for (int i = 0; i < 20; i++) {
        srp6.K[i * 2] = hash_even[i]; // Even slots: 0, 2, 4...
        srp6.K[i * 2 + 1] = hash_odd[i];  // Odd slots:  1, 3, 5...
    }
    return;
}
void calculate_wow_M1()
{
    EVP_MD_CTX* ctx2 = EVP_MD_CTX_new();
    const EVP_MD* md = EVP_get_digestbyname("SHA1");

    // 1. Calculate H(N) XOR H(g)
    uint8_t N_bytes[32], g_bytes[1];
    uint8_t hash_N[20], hash_g[20];
    uint8_t xor_N_g[20];

    BN_bn2lebinpad(srp6.N, N_bytes, 32);
    BN_bn2lebinpad(srp6.g, g_bytes, 1);

    EVP_Digest(N_bytes, 32, hash_N, NULL, md, NULL);
    EVP_Digest(g_bytes, 1, hash_g, NULL, md, NULL);

    for (int i = 0; i < 20; i++) {
        xor_N_g[i] = hash_N[i] ^ hash_g[i];
    }

    // 2. Calculate H(U)
    uint8_t hash_U[20];
    EVP_Digest(&srp6.login, strlen(&srp6.login), hash_U, NULL, md, NULL);

    // 3. Extract A and B to 32-byte Little-Endian arrays
    uint8_t A_bytes[32], B_bytes[32];
    BN_bn2lebinpad(srp6.A, A_bytes, 32);
    BN_bn2lebinpad(srp6.B, B_bytes, 32);

    // 4. Stream and concatenate ALL fields into a single final SHA-1 context
    EVP_DigestInit_ex(ctx2, md, NULL);
    EVP_DigestUpdate(ctx2, xor_N_g, 20);                  // 1st: XOR buffer
    EVP_DigestUpdate(ctx2, hash_U, 20);                   // 2nd: H(Username)
    EVP_DigestUpdate(ctx2, &test_salt, 32);                  // 3rd: Salt
    EVP_DigestUpdate(ctx2, A_bytes, 32);                  // 4th: Client Pub Key
    EVP_DigestUpdate(ctx2, B_bytes, 32);                  // 5th: Server Pub Key
    EVP_DigestUpdate(ctx2, &srp6.K, 40);    // 6th: Interleaved Key


    EVP_DigestFinal_ex(ctx2, &srp6.M1, NULL);
    printarray(&srp6.M1, 20, "M1");
    EVP_MD_CTX_free(ctx2);
}
void calculate_wow_M2() {
    // 1. Create a local, short-lived hashing context to prevent access violations
    EVP_MD_CTX* ctx2 = EVP_MD_CTX_new();
    const EVP_MD* md = EVP_get_digestbyname("SHA1");

    EVP_DigestInit_ex(ctx2, md, NULL);

    // 2. Extract public key 'A' into a 32-byte Little-Endian footprint
    uint8_t A_bytes[32];
    BN_bn2lebinpad(srp6.A, A_bytes, 32);

    // 3. Stream and concatenate the fields in order: A || M1 || K
    EVP_DigestUpdate(ctx2, A_bytes, 32);                  // 1st: 32-byte Client Public Key
    EVP_DigestUpdate(ctx2, &srp6.M1, 20);                       // 2nd: 20-byte M1 Proof
    EVP_DigestUpdate(ctx2, &srp6.K, 40);    // 3rd: 40-byte Interleaved Key

    // 4. Finalize the 20-byte M2 confirmation token
    EVP_DigestFinal_ex(ctx2, &srp6.M2, NULL);

    printarray(&srp6.M2, 20, "M2");
    // 5. Clean up context memory immediately
    EVP_MD_CTX_free(ctx2);
}


///////////////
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

    // ... Perform your SRP6 crypto calculations (e.g. BN_mod_exp) ...

    return 1;
}
void BIGNUM_Free()
{
    // 5. Cleanup: Closes the frame and resets the memory pool instantly
    BN_CTX_end(ctx);      // Releases all 8 BIGNUMs safely
    BN_CTX_free(ctx);     // Destroys the main context object
}

int wow_SRP6_TEST()
{
    if (!BIGNUM_Init())
    {
        return 0;
    }
    //doing auth here
    uint8_t credentials[50]; // Ensure this is large enough
    memcpy(&srp6.login, USERNAME, strlen(USERNAME));
    uint8_t password[MAX_ACCOUNT_STR] = PASSWORD;
    string_to_uppercase(&srp6.login);
    string_to_uppercase(&password);

    uint32_t credentials_size = concat_credentials(&srp6.login, &password, &credentials, sizeof(credentials));
    printf("credentials: %s\n", &credentials);

    //hash out credentials
    uint8_t credentials_hash[SHA1_LEN];
    calculate_sha1(&credentials, credentials_size, &credentials_hash);
    printarray(&credentials_hash, sizeof(credentials_hash), "credentials Hash");
    ////////////////////
   // Allocate a buffer big enough to hold both the test_salt and the 20-byte hash
    uint8_t x_buffer[SALT_LEN + SHA1_LEN];

    // 1. Copy the test_salt into the beginning of the buffer
    memcpy(x_buffer, test_salt, SALT_LEN);

    // 2. Concatenate (||) the inner hash right after the test_salt
    memcpy(x_buffer + SALT_LEN, credentials_hash, SHA1_LEN);

    // 3. Hash the entire combined buffer to get 'x'
    uint8_t x[SHA1_LEN];
    calculate_sha1(&x_buffer, sizeof(x_buffer), &x);
    printarray(x, sizeof(x), "x");
    //LE TO BE : x
    Array_To_BIGNUMBER(&x, sizeof(x), srp6.x);
    print_bignum_as_little_endian(srp6.x, "BIGNUM LE TO BE : x ");
    /////////////
    calculate_verifier();
    generate_server_public_key();
    calculate_scrambling_parameter();
    calculate_server_session_key();
    calculate_wow_interleaved_K();
    calculate_wow_M1();
    calculate_wow_M2();

    BIGNUM_Free();
    return 1;
}

