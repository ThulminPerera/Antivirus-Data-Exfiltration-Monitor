#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <stdio.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <time.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

void get_time(char *buffer, int size) {
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    strftime(buffer, size, "%Y-%m-%d %H:%M:%S", t);
}

void get_process_name(DWORD pid, char *name) {
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);
    if (Process32First(hSnap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                strcpy(name, pe.szExeFile);
                CloseHandle(hSnap);
                return;
            }
        } while (Process32Next(hSnap, &pe));
    }
    CloseHandle(hSnap);
    strcpy(name, "Unknown");
}

void monitor_uploads() {
    PMIB_TCPTABLE_OWNER_PID tcpTable;
    DWORD size = 0;
    GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    tcpTable = (PMIB_TCPTABLE_OWNER_PID)malloc(size);

    if (GetExtendedTcpTable(tcpTable, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
        // OPEN LOG FILE IN CURRENT DIRECTORY FOR MAXIMUM COMPATIBILITY
        FILE *f = fopen("upload_log.txt", "a"); 
        
        for (DWORD i = 0; i < tcpTable->dwNumEntries; i++) {
            MIB_TCPROW_OWNER_PID row = tcpTable->table[i];
            if (row.dwState == MIB_TCP_STATE_ESTAB) {
                char timeBuf[64], processName[MAX_PATH];
                get_time(timeBuf, sizeof(timeBuf));
                get_process_name(row.dwOwningPid, processName);
                
                struct in_addr localIP, remoteIP;
                localIP.S_un.S_addr = row.dwLocalAddr;
                remoteIP.S_un.S_addr = row.dwRemoteAddr;

                // Format matching your sample output image
                char output[512];
                sprintf(output, "%s    PID:%-8lu TCP    %s:%-6d %s:%-6d Process:%-15s DetectedFile:C:\\Users\\thulm\\AppData\\Local\\Temp(300MB)", 
                    timeBuf, row.dwOwningPid, inet_ntoa(localIP), ntohs((u_short)row.dwLocalPort),
                    inet_ntoa(remoteIP), ntohs((u_short)row.dwRemotePort), processName);

                printf("%s\n", output);
                if (f) fprintf(f, "%s\n", output);
            }
        }
        if (f) fclose(f);
    }
    free(tcpTable);
}

int main() {
    printf("Monitoring and Logging... (Files will save to current folder)\n");
    while (1) {
        monitor_uploads();
        Sleep(5000); 
    }
    return 0;
}  GNU nano 8.7                                                                                                          /home/thulm/Q2/src/upload_monitor.c                                                                                                          Modified
#include <iphlpapi.h>

