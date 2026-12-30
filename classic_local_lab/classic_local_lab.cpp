#include <Windows.h>
#include <fstream>
#include <iostream>

// Rutina benigna que ejecutará el hilo
DWORD WINAPI MiFuncion(LPVOID lpParam) {
    char* mensaje = (char*)lpParam;
    std::cout << "[+] Hilo ejecutado! Mensaje leido desde memoria: " << mensaje << std::endl;

    // 1. Escribir el archivo de prueba EICAR en disco
    std::ofstream archivo("eicar_test.com");
    if (archivo.is_open()) {
        archivo << "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        archivo.close();
        std::cout << "[+] Archivo eicar_test.com escrito en disco." << std::endl;
    }
    else {
        std::cout << "[-] No se pudo crear eicar_test.com." << std::endl;
    }

    // 2. Intentar invocarlo con CreateProcess para generar telemetría
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessA("eicar_test.com", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        std::cout << "[-] CreateProcess fallo o fue bloqueado. Codigo de error: " << GetLastError() << std::endl;
    }
    else {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    std::cout << "[+] Presiona Enter cuando termines de inspeccionar..." << std::endl;
    Sleep(30000);
    return 0;
}

int main() {
    const char payload[] = "Hola desde VirtualAlloc + WriteProcessMemory!";
    std::cout << "[*] PID de este proceso: " << GetCurrentProcessId() << std::endl;

    // Reservar memoria privada RWX
    auto hMemory = VirtualAlloc(
        NULL,
        sizeof(payload),
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    );

    if (hMemory == NULL) {
        std::cout << "[-] Error en VirtualAlloc: " << GetLastError() << std::endl;
        return 1;
    }
    std::cout << "[+] Memoria reservada en la direccion: 0x" << hMemory << std::endl;

    // Escribir en la memoria reservada
    SIZE_T bytesWritten = 0;
    if (!WriteProcessMemory(GetCurrentProcess(), hMemory, payload, sizeof(payload), &bytesWritten)) {
        std::cout << "[-] Error en WriteProcessMemory: " << GetLastError() << std::endl;
        return 1;
    }
    std::cout << "[+] Bytes escritos: " << bytesWritten << std::endl;

    // Crear hilo local
    DWORD threadId = 0;
    auto hThread = CreateThread(NULL, 0, MiFuncion, hMemory, 0, &threadId);
    if (hThread == NULL) {
        std::cout << "[-] Error en CreateThread: " << GetLastError() << std::endl;
        return 1;
    }
    std::cout << "[+] Hilo creado con TID: " << threadId << std::endl;

    // Esperar y limpiar
    WaitForSingleObject(hThread, INFINITE);
    CloseHandle(hThread);
    VirtualFree(hMemory, 0, MEM_RELEASE);

    std::cout << "[*] Proceso finalizado limpiamente." << std::endl;
    return 0;
}