# Windows Process Injection Labs (MITRE T1055)

Repositorio de laboratorios prácticos y análisis defensivo desarrollados en un entorno aislado (VMware Windows 11 + Visual Studio C++ x64) como parte de la preparación para **CRTO (Certified Red Team Operator)**.

> **Aviso:** Todo el código en este repositorio utiliza exclusivamente rutinas benignas (cadenas de texto, funciones dummy y el archivo estándar de prueba EICAR) con fines estrictamente educativos, de investigación de memoria en Windows y validación de detecciones EDR/AV.

---

## 🛠️ Entorno de Laboratorio

* **OS:** Windows 11 (VMware aislado)
* **Compilación:** Microsoft Visual Studio (C++, `Release | x64`)
* **Inspección de Memoria y Hilos:** System Informer (Process Hacker) y Sysinternals Process Explorer
* **Validación AV/EDR:** Bitdefender (con *Advanced Threat Defense* y *Detección exploit* activos)

---

## 1. Classic Local Injection (`VirtualAlloc` + `WriteProcessMemory` + `CreateThread`)

### Concepto
Es la forma más directa de asignación y ejecución en memoria dentro del propio proceso: reserva una región privada con permisos `RWX`, copia datos en ella y crea un nuevo hilo para interactuar con esa región.

### APIs utilizadas
* `VirtualAlloc` (`MEM_COMMIT | MEM_RESERVE`, `PAGE_EXECUTE_READWRITE`)
* `WriteProcessMemory` (`GetCurrentProcess()`)
* `CreateThread` → `WaitForSingleObject` → `CloseHandle` → `VirtualFree`

### Evidencia y Hallazgos en Laboratorio
* **Alineación de memoria:** Aunque el payload benigno medía `46 bytes`, Windows asignó una página completa de **`4 kB`**.
* **Indicador en RAM (System Informer):** En la pestaña *Memory*, el bloque reservado (`0x2334e140000`) resalta de inmediato frente a las DLLs legítimas (`Image`) y los stacks/heaps (`Private RW`) por ser la única región **`Private` / `RWX` sin respaldo en disco (*unbacked memory*)**.
* **Validación con Bitdefender:**
  * La reserva `Private RWX` y el hilo benigno **no** dispararon alertas por sí solos.
  * Al agregar la escritura y ejecución del archivo de prueba estándar (`eicar_test.com`) vía `CreateProcessA`, Bitdefender interceptó el archivo, lo movió a **cuarentena** y Windows devolvió el código **`5` (`ERROR_ACCESS_DENIED`)**.

---

## 2. Classic Remote Injection (`OpenProcess` + `VirtualAllocEx` + `WriteProcessMemory`)

### Concepto
Extiende el patrón clásico hacia un **proceso externo en ejecución** (`Notepad.exe`), requiriendo obtener previamente un *handle* con los permisos necesarios mediante su PID.

### APIs utilizadas
* `OpenProcess` (`PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION`)
* `VirtualAllocEx` (`MEM_COMMIT | MEM_RESERVE`, `PAGE_EXECUTE_READWRITE`)
* `WriteProcessMemory` → `VirtualFreeEx` → `CloseHandle`

### Evidencia y Hallazgos en Laboratorio
* **Handle entre procesos (System Informer → `Handles`):** Se verificó en el proceso inyector (`classic_remote_lab.exe`, PID `1668`) la existencia de un *handle* abierto de tipo `Process` apuntando hacia `Notepad.exe` (PID `31912`).
* **Memoria remota (`Memory` / Hex Viewer):** En `Notepad.exe`, se localizó el bloque `Private: Commit` (`0x1e8184c0000` - `0x1e8184c1000`, `4 kB`), confirmando la escritura exacta de los **50 bytes** del mensaje benigno dentro del espacio de direcciones del Bloc de notas.
* **Telemetría Blue Team:** A diferencia de la inyección local, abrir *handles* con permisos de escritura (`VM_WRITE`) sobre procesos no relacionados genera un **Evento Sysmon ID 10 (`ProcessAccess`)**.

---

## 3. Thread Hijacking (`CREATE_SUSPENDED` + `GetThreadContext` / `SetThreadContext`)

### Concepto
Para evadir inspecciones iniciales que evalúan hacia dónde apunta un hilo al nacer, se crea un hilo **congelado (`CREATE_SUSPENDED`)** apuntando a una función inofensiva (`Dummy`). Antes de reanudarlo, se altera su registro **`RIP`** (*Instruction Pointer*) para redirigir el flujo hacia la función objetivo (`FuncionSecuestrada`).

### APIs utilizadas
* `CreateThread` (`CREATE_SUSPENDED` apuntando a `&Dummy`)
* `GetThreadContext` (`CONTEXT_CONTROL`)
* `SetThreadContext` (`ctx.Rip = (DWORD64)&FuncionSecuestrada`)
* `ResumeThread` → `WaitForSingleObject` → `CloseHandle`

### Evidencia y Hallazgos en Laboratorio
* **Redirección de `RIP`:** El hilo (`TID 30912`) nació apuntando al arranque estándar en `ntdll!RtlUserThreadStart` (`0x7ffc42639c40`) y se modificó a `0x7ff754e81070` (`FuncionSecuestrada`). La función `Dummy` (`0x7ff754e81040`) nunca se ejecutó.
* **Memoria respaldada:** A diferencia de los dos laboratorios anteriores, la ejecución ocurrió dentro de la sección `.text` (`Image: Commit`, `RX`, `8 kB`), sin crear regiones `Private RWX`.
* **Contradicción clave (`Start Address` vs. `Call Stack`):**
  * En System Informer → `Threads`, el campo **`Start address (Win32)`** siguió reportando **`thread_hijack_lab.exe!Dummy`** (el metadato inicial guardado al crear el hilo).
  * Al inspeccionar el **Call Stack** del hilo `30912`, el *frame* base (`#11`) reveló la ejecución real: **`thread_hijack_lab.exe!FuncionSecuestrada+0x9d`**.

---

## 📊 Resumen Comparativo (Red Team / Blue Team)

| Técnica | Región de Memoria | Artefacto / Telemetría Principal | Detección / Mitigación Clave |
| :--- | :--- | :--- | :--- |
| **Classic Local** | `Private RWX` (unbacked) | Página de 4 KB `RWX` sin respaldo en disco | Memory scanning (Moneta / PE-Sieve) |
| **Classic Remote** | `Private RWX` en proceso ajeno | Handle abierto (`Process`) hacia otro PID | Sysmon ID 10 (`ProcessAccess`) / ID 8 (`CreateRemoteThread`) |
| **Thread Hijacking** | `Image RX` (o memoria remota) | Discrepancia entre `Start Address` y `Call Stack` | Inspección de `Call Stack` + monitoreo de `SetThreadContext` |

---

## ⏭️ Próximos Laboratorios
* **#4:** Asynchronous Procedure Calls (APC) — *Thread walking* y estado *alertable*
* **#5:** Early Bird APC Injection
* **#6:** Process Hollowing (inspección de PEB y *Entry Point*)
