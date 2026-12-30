# Windows Process Injection Research (MITRE T1055)

![Platform](https://img.shields.io/badge/Platform-Windows%2011%20x64-0078D6?style=flat-square&logo=windows)
![Language](https://img.shields.io/badge/Language-C%2B%2B-00599C?style=flat-square&logo=cplusplus)
![Framework](https://img.shields.io/badge/MITRE%20ATT%26CK-T1055-B22222?style=flat-square)
![Focus](https://img.shields.io/badge/Focus-CRTO%20%7C%20Red%20Team%20Tradecraft-1A1A1A?style=flat-square)

Repositorio de investigación ofensiva y análisis de telemetría enfocado en primitivas de inyección de procesos en **Windows x64**. Cada módulo aísla una técnica específica del ecosistema **Win32**, documentando los artefactos en memoria, el comportamiento de hilos y la superficie de detección desde una perspectiva **Red Team / Detection Engineering**.

Desarrollado en un entorno de laboratorio aislado como parte de la preparación práctica para **CRTO (Certified Red Team Operator)**.

> **Disclaimer:** Todo el código publicado emplea exclusivamente rutinas benignas (cadenas de texto, funciones *dummy* y el estándar de prueba EICAR) con fines de investigación de seguridad, análisis de internos de Windows y validación de controles EDR/AV.

---

## Lab Environment

| Componente | Especificación |
| :--- | :--- |
| **Target OS** | Windows 11 x64 (VMware aislado) |
| **Toolchain** | Microsoft Visual Studio (C++, `Release \| x64`) |
| **Introspection** | System Informer & Sysinternals Process Explorer |
| **AV / EDR Telemetry** | Bitdefender (*Advanced Threat Defense* + *Exploit Detection* activos) |

---

## 01. Classic Local Injection

**Primitiva:** `VirtualAlloc` → `WriteProcessMemory` → `CreateThread`

### Tradecraft Overview
Representa la línea base de asignación y ejecución de memoria dentro del propio espacio de direcciones. Reserva una región privada con permisos `RWX`, copia el *buffer* objetivo y despacha un nuevo hilo de ejecución.

### Win32 Call Chain
```text
VirtualAlloc(MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
  └── WriteProcessMemory(GetCurrentProcess(), ...)
        └── CreateThread(...) ──► WaitForSingleObject() ──► VirtualFree()
```

### Observaciones y Telemetría
* **Granularidad de paginación:** Aunque el *buffer* benigno ocupaba `46 bytes`, el gestor de memoria de Windows alineó la asignación a una página completa de **`4 kB`**.
* **Artefacto en RAM (*Unbacked Memory*):** En System Informer (`Memory`), la dirección asignada (`0x2334e140000`) resalta de inmediato frente a los módulos legítimos (`Image`) y los *stacks/heaps* (`Private RW`) al ser la única región **`Private` / `RWX` sin respaldo en disco**.
* **Respuesta AV/EDR (Bitdefender):**
  * La asignación `Private RWX` junto con la ejecución de un hilo benigno **no generó alertas** de forma aislada.
  * Al incorporar la escritura y ejecución del archivo de prueba estándar (`eicar_test.com`) vía `CreateProcessA`, Bitdefender interceptó la operación, envió el archivo a **cuarentena** y la API retornó **`GetLastError() == 5` (`ERROR_ACCESS_DENIED`)**.

---

## 02. Classic Remote Injection

**Primitiva:** `OpenProcess` → `VirtualAllocEx` → `WriteProcessMemory`

### Tradecraft Overview
Extiende el modelo clásico hacia un **proceso remoto en ejecución** (`Notepad.exe`). Requiere obtener un *handle* privilegiado sobre el PID objetivo antes de manipular su espacio de direcciones virtuales.

### Win32 Call Chain
```text
OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION)
  └── VirtualAllocEx(hProcess, ..., PAGE_EXECUTE_READWRITE)
        └── WriteProcessMemory(hProcess, ...) ──► VirtualFreeEx() ──► CloseHandle()
```

### Observaciones y Telemetría
* **Cross-Process Handle:** En System Informer (`Handles`), el binario inyector (`classic_remote_lab.exe`, PID `1668`) expuso un *handle* activo de tipo `Process` apuntando directamente a `Notepad.exe` (PID `31912`).
* **Inyección en memoria remota:** En `Notepad.exe`, el visor hexadecimal de `Memory` confirmó la creación del bloque `Private: Commit` (`0x1e8184c0000 - 0x1e8184c1000`, `4 kB`) conteniendo exactamente los **50 bytes** del *buffer* inyectado.
* **OPSEC / Detección:** La apertura de *handles* con máscaras de escritura (`PROCESS_VM_WRITE`) entre procesos no relacionados es uno de los indicadores más ruidosos en entornos monitoreados, disparando típicamente el evento **Sysmon ID 10 (`ProcessAccess`)**.

---

## 03. Thread Hijacking

**Primitiva:** `CREATE_SUSPENDED` → `GetThreadContext` → `SetThreadContext` → `ResumeThread`

### Tradecraft Overview
Diseñada para evitar la creación directa de hilos cuya dirección de inicio (*Start Address*) apunte a memoria sospechosa. El hilo nace en estado suspendido apuntando a una función legítima (`Dummy`) y, antes de su primer ciclo de ejecución, se sobrescribe su registro **`RIP`** (*Instruction Pointer*) para desviar el flujo hacia la rutina objetivo (`FuncionSecuestrada`).

### Win32 Call Chain
```text
CreateThread(&Dummy, CREATE_SUSPENDED)
  └── GetThreadContext(CONTEXT_CONTROL)
        └── ctx.Rip = (DWORD64)&FuncionSecuestrada
              └── SetThreadContext() ──► ResumeThread()
```

### Observaciones y Telemetría
* **Desvío de flujo (`RIP`):** El hilo (`TID 30912`) se inicializó apuntando al *stub* estándar `ntdll!RtlUserThreadStart` (`0x7ffc42639c40`) y fue redirigido a `0x7ff754e81070` (`FuncionSecuestrada`). La función `Dummy` (`0x7ff754e81040`) nunca se ejecutó.
* **Backed Execution:** A diferencia de las técnicas anteriores, el código corrió dentro de la sección `.text` (`Image: Commit`, `RX`, `8 kB`), evitando generar páginas `Private RWX`.
* **Anomalía `Start Address` vs. `Call Stack`:**
  * En System Informer (`Threads`), el metadato **`Start address (Win32)`** permaneció registrado como **`thread_hijack_lab.exe!Dummy`**.
  * Al inspeccionar el **Call Stack** del hilo `30912`, el *frame* base (`#11`) expuso la ejecución real: **`thread_hijack_lab.exe!FuncionSecuestrada+0x9d`**.

---

## OPSEC & Detection Matrix

| Técnica | Tipo de Memoria | Artefacto Principal | Vector de Detección |
| :--- | :--- | :--- | :--- |
| **Classic Local** | `Private RWX` (*unbacked*) | Página de `4 kB` ejecutable sin respaldo en disco | *Memory scanning* (Moneta / PE-Sieve) |
| **Classic Remote** | `Private RWX` (remota) | *Handle* `Process` (`VM_WRITE`) entre procesos | Sysmon ID 10 (`ProcessAccess`) / ID 8 (`CreateRemoteThread`) |
| **Thread Hijacking** | `Image RX` | Discrepancia entre `Start Address` y `Call Stack` | *Stack walking* + monitoreo de `SetThreadContext` |

---

## Roadmap

- [x] **01.** Classic Local Injection (`VirtualAlloc` + `CreateThread`)
- [x] **02.** Classic Remote Injection (`OpenProcess` + `VirtualAllocEx`)
- [x] **03.** Thread Hijacking (`GetThreadContext` / `SetThreadContext`)
- [ ] **04.** Asynchronous Procedure Calls (APC) — *Thread walking* & *alertable state*
- [ ] **05.** Early Bird APC Injection
- [ ] **06.** Process Hollowing — *PEB & Entry Point inspection*
