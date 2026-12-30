#include <Windows.h>
#include <iostream>
#include <cstdlib>

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "Uso: " << argv[0] << " <PID_objetivo>" << std::endl;
        std::cout << "Ejemplo: classic_remote_lab.exe 1234" << std::endl;
        return 1;
    }

    DWORD pid = (DWORD)atoi(argv[1]);
    const char payload[] = "Hola desde un proceso EXTERNO via VirtualAllocEx!";

    std::cout << "[*] Intentando abrir handle hacia PID: " << pid << std::endl;

    // 1. Obtener un handle al proceso remoto (pedimos los permisos necesarios)
    HANDLE hProcess = OpenProcess(
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION,
        FALSE,
        pid
    );

    if (hProcess == NULL) {
        std::cout << "[-] Error en OpenProcess: " << GetLastError() << std::endl;
        return 1;
    }
    std::cout << "[+] Handle obtenido correctamente: 0x" << hProcess << std::endl;

    // 2. Reservar una región de memoria RWX DENTRO del proceso remoto
    LPVOID hMemory = VirtualAllocEx(
        hProcess,
        NULL,
        sizeof(payload),
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    );

    if (hMemory == NULL) {
        std::cout << "[-] Error en VirtualAllocEx: " << GetLastError() << std::endl;
        CloseHandle(hProcess);
        return 1;
    }
    std::cout << "[+] Memoria remota reservada en: 0x" << hMemory << std::endl;

    // 3. Escribir los datos en la memoria del proceso remoto
    SIZE_T bytesWritten = 0;
    BOOL success = WriteProcessMemory(
        hProcess,
        hMemory,
        payload,
        sizeof(payload),
        &bytesWritten
    );

    if (!success) {
        std::cout << "[-] Error en WriteProcessMemory: " << GetLastError() << std::endl;
        VirtualFreeEx(hProcess, hMemory, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return 1;
    }
    std::cout << "[+] Bytes escritos en el proceso remoto: " << bytesWritten << std::endl;

    // Pausa para inspeccionar en System Informer antes de liberar/cerrar
    std::cout << "\n[!] Proceso pausado. Revisa el PID " << pid << " en System Informer." << std::endl;
    std::cout << "[!] Presiona Enter para limpiar y salir..." << std::endl;
    std::cin.get();

    // 4. Limpieza
    VirtualFreeEx(hProcess, hMemory, 0, MEM_RELEASE);
    CloseHandle(hProcess);
    std::cout << "[*] Memoria liberada y handle cerrado." << std::endl;
    return 0;
}