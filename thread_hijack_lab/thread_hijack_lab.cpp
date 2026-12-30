#include <Windows.h>
#include <iostream>

// Función inofensiva a la que el hilo apunta originalmente al nacer
DWORD WINAPI Dummy(LPVOID lpParam) {
    std::cout << "[!] ERROR: Si ves este mensaje, se ejecuto Dummy (no fue secuestrado)." << std::endl;
    return 0;
}

// Función benigna hacia la que vamos a redirigir el registro RIP del hilo
DWORD WINAPI FuncionSecuestrada(LPVOID lpParam) {
    std::cout << "\n[+] EXITO! El hilo fue redirigido antes de arrancar." << std::endl;
    std::cout << "[+] Ejecutando FuncionSecuestrada (RIP modificado)..." << std::endl;
    std::cout << "[!] Revisa la pestana Threads en System Informer si quieres ver su estado." << std::endl;
    std::cout << "[!] Presiona Enter para terminar..." << std::endl;
    std::cin.get();
    return 0;
}

int main() {
    std::cout << "[*] PID de este proceso: " << GetCurrentProcessId() << std::endl;
    std::cout << "[*] Direccion de Dummy:              0x" << (LPVOID)&Dummy << std::endl;
    std::cout << "[*] Direccion de FuncionSecuestrada: 0x" << (LPVOID)&FuncionSecuestrada << std::endl;

    // 1. Crear un hilo en estado SUSPENDIDO apuntando a Dummy
    DWORD threadId = 0;
    HANDLE hThread = CreateThread(
        NULL,
        0,
        (LPTHREAD_START_ROUTINE)&Dummy,
        NULL,
        CREATE_SUSPENDED,   // <--- Nace congelado
        &threadId
    );

    if (hThread == NULL) {
        std::cout << "[-] Error en CreateThread: " << GetLastError() << std::endl;
        return 1;
    }

    std::cout << "[+] Hilo creado en estado SUSPENDIDO con TID: " << threadId << std::endl;

    // 2. Leer el contexto actual del hilo (sus registros de CPU)
    CONTEXT ctx = { 0 };
    ctx.ContextFlags = CONTEXT_CONTROL; // Solo necesitamos registros de control (como RIP)

    if (!GetThreadContext(hThread, &ctx)) {
        std::cout << "[-] Error en GetThreadContext: " << GetLastError() << std::endl;
        CloseHandle(hThread);
        return 1;
    }

    std::cout << "[*] RIP original (antes de modificar): 0x" << std::hex << ctx.Rip << std::dec << std::endl;

    // 3. Modificar RIP para que apunte a FuncionSecuestrada
    // En x64, cuando un hilo recién creado arranca en Windows, RCX suele guardar
    // la dirección de la función inicial; aquí modificamos RIP directamente.
    ctx.Rip = (DWORD64)&FuncionSecuestrada;

    if (!SetThreadContext(hThread, &ctx)) {
        std::cout << "[-] Error en SetThreadContext: " << GetLastError() << std::endl;
        CloseHandle(hThread);
        return 1;
    }

    std::cout << "[+] RIP modificado a:                  0x" << std::hex << ctx.Rip << std::dec << std::endl;

    // 4. Reanudar el hilo
    std::cout << "[*] Reanudando el hilo..." << std::endl;
    ResumeThread(hThread);

    // Esperar a que termine y limpiar
    WaitForSingleObject(hThread, INFINITE);
    CloseHandle(hThread);
    std::cout << "[*] Proceso finalizado limpiamente." << std::endl;
    return 0;
}