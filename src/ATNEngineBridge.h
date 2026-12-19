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

// Launch-lifetime loopback listeners (transparent socket redirect, WebKit).
int ATN_StartAux(int redirectFD4, int redirectFD6, int webkitFD);
int ATN_AuxPort(int kind);
int ATN_RegisterRedirect(int v6, int localPort, void *addr, int addrLen, int dstPort);
int ATN_LookupRedirect(int v6, int localPort, void *outAddr, int *outLen, int *outPort);

#ifdef __cplusplus
}
#endif

#endif
