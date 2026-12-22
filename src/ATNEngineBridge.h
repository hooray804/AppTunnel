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
int ATN_StartAux(int redirectFD4, int redirectFD6, int webkitFD, int mediaFD);
int ATN_AuxPort(int kind);
int ATN_RegisterRedirect(int v6, int localPort, void *addr, int addrLen, int dstPort);
int ATN_LookupRedirect(int v6, int localPort, void *outAddr, int *outLen, int *outPort);

// AVFoundation media routing (loopback HTTP proxy). cookie: JSON array of the
// asset's cookies or NULL. Free the result with ATN_FreeString.
char *ATN_RegisterMedia(char *url, char *cookie, int port);
// Re-binds loopback listeners reclaimed during suspension (call on foreground).
void ATN_EnsureListeners(void);

// LAN exception for requests that reach the local proxies; set before starting.
void ATN_SetBypassLAN(int enabled);

// Debug connection log (in memory). Free ATN_GetConnLog's result with ATN_FreeString.
void ATN_SetConnLog(int enabled);
char *ATN_GetConnLog(unsigned long long after);
void ATN_ClearConnLog(void);

#ifdef __cplusplus
}
#endif

#endif
