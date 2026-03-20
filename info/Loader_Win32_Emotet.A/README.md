# Loader_Win64_Emotet.A

## 1. Clasificación
* **Tipo:** Loader / Trojan (Malware-as-a-Service)
* **Plataforma:** Windows (Empaquetado en 32-bit .NET, catalogado en campaña x64)
* **Familia:** Emotet (alias: Geodo, Heodo) / Módulo GodPotato
* **Actor:** Mummy Spider
* **MITRE ATT&CK:** [S0367](https://attack.mitre.org/software/S0367/)

## 2. Información del Artefacto
* **SHA1:** `bb1d29629b0b36fd9f5003c1542293ef1351244b`
* **SHA256:** `089b1081440a30970c863894845ae91e0dcbd8d91d73ac98c731ff3f1606caf6`
* **Imphash:** `dae02f32a21e03ce65412f6e56942daa`
* **Tipo de fichero:** PE32 executable (DLL) (console) Intel 80386 Mono/.Net assembly
* **Tamaño:** 81,408 bytes (~80 KB)
* **Fuente:** [MalwareBazaar](https://bazaar.abuse.ch/sample/089b1081440a30970c863894845ae91e0dcbd8d91d73ac98c731ff3f1606caf6/)
* **Fecha de obtención:** 2026-03-19

## 3. Resumen Técnico
Emotet es un troyano modular avanzado que opera bajo el modelo de **Malware-as-a-Service (MaaS)**. Su función estratégica es establecer una presencia inicial en la red comprometida para desplegar malware de segunda etapa.
**Análisis específico de la muestra:** El análisis estático revela que este artefacto en concreto utiliza un *wrapper* compilado en .NET y basado en la herramienta ofensiva **GodPotato** (internamente denominado `godClr.dll`). Su objetivo principal es manipular tokens de seguridad para escalar privilegios e inyectar *shellcode* en memoria de forma evasiva.

## 4. Comportamiento y Persistencia
* **Infección:** Distribuido mediante campañas masivas de Malspam y Phishing.
* **Ejecución y Evasión:** Abusa de binarios legítimos (técnica LOLBAS) invocando `powershell.exe`. Inyecta el código en procesos en ejecución (`InjectShellcodeProc`) para evadir defensas perimetrales y AV.
* **Persistencia (Artefacto):** Genera persistencia local en el sistema mediante la creación de tareas programadas (`schtasks /create /tn "RunFile"`).
* **C2 (Comando y Control):** Utiliza conexiones HTTP para la descarga y ejecución de *payloads* adicionales.

## 5. Indicadores de Compromiso (IoCs)
### Red (Específicos del artefacto analizado)
* **URL de descarga del Payload:** `http://103.79.78.162/upsupx3.txt`
* *(C2 genéricos de la campaña Emotet: `103.75.201.2:8080`, `178.62.209.105:443`)*

### Host (Específicos del artefacto analizado)
* **Tareas Programadas:** Creación de tarea maliciosa nombrada `"RunFile"`.
* **Procesos:** Ejecución anómala de `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`.
* **Artefacto OPSEC (Ruta PDB del atacante):** `D:\work\BaiduSyncdisk\code\godClr\godClr\obj\Release\godClr.pdb`

## 6. Referencias
* [CISA: AA20-280A Emotet Malware](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-280a)
* [MITRE ATT&CK: Emotet](https://attack.mitre.org/software/S0367/)
