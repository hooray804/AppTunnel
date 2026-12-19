#ifndef ATN_ENGINE_BRIDGE_H
#define ATN_ENGINE_BRIDGE_H

#ifdef __cplusplus
extern "C" {
#endif

char *ATN_ValidateConfig(char *confText);
int ATN_StartTunnel(char *confText, char *user, char *pass, int listenerFD, int port);
char *ATN_GetStatus(void);
int ATN_Rebind(void);
char *ATN_ResolveDNS(char *host);
void ATN_FreeString(char *ptr);

#ifdef __cplusplus
}
#endif

#endif
