#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

// Local demonstration only. No payload, remote hosts or external programs.
int main(int argc, char **argv) {
    WSADATA w;
    if (WSAStartup(MAKEWORD(2,2), &w)) return 1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (argc == 2) {
        a.sin_port = htons((unsigned short)atoi(argv[1]));
        if (connect(s, (struct sockaddr*)&a, sizeof a)) return 2;
        Sleep(8000);
    } else {
        int len = sizeof a;
        if (bind(s,(struct sockaddr*)&a,len) || listen(s,1) ||
            getsockname(s,(struct sockaddr*)&a,&len)) return 3;
        char path[MAX_PATH], args[MAX_PATH+32];
        if (!GetModuleFileNameA(NULL,path,sizeof path)) return 4;
        snprintf(args,sizeof args,"\"%s\" %u",path,ntohs(a.sin_port));
        STARTUPINFOA si={0}; si.cb=sizeof si;
        PROCESS_INFORMATION pi={0};
        if (!CreateProcessA(path,args,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi)) return 5;
        fd_set ready;
        FD_ZERO(&ready); FD_SET(s,&ready);
        struct timeval wait={5,0};
        if (select(0,&ready,NULL,NULL,&wait)!=1) return 6;
        SOCKET peer = accept(s,NULL,NULL);
        if (peer==INVALID_SOCKET) return 7;
        printf("Loopback demo: child PID %lu connected to 127.0.0.1:%u\n",pi.dwProcessId,ntohs(a.sin_port));
        WaitForSingleObject(pi.hProcess,10000);
        closesocket(peer);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    closesocket(s);
    WSACleanup();
    return 0;
}
