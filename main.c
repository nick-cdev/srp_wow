#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "wow_connection.h"


#define SERVER_IP "127.0.0.1"


//test
extern int wow_SRP6_TEST();

extern int wow_Login(PCSTR server_ip, enum eWowVersion ver, char* username, char* password);

//end test



int main()
{
	wow_Login(SERVER_IP,1,"q","q");
}