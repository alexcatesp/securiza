# Securiza

**Analiza y blinda los puertos de tu PC frente a Internet.**
Aplicación de escritorio para Windows (Linux y macOS en fase experimental). Te muestra qué programas de tu equipo
aceptan conexiones desde fuera, qué riesgo supone cada uno y te permite cerrarlos uno a uno o blindar el equipo con
un solo botón, usando el firewall que ya trae tu sistema.

> Securiza **no sustituye** al antivirus ni a las actualizaciones. Cierra las puertas de entrada por la red; no te
> protege del phishing, de descargas maliciosas ni del malware que ya esté dentro. Lee [Qué protege y qué no](#qué-protege-y-qué-no).

## Funciones

| | |
|---|---|
| **Panel** | Puntuación de 0 a 100, hallazgos ordenados por gravedad, estado del firewall por perfil y configuración del sistema (Escritorio remoto, SMBv1, Asistencia remota, LLMNR). |
| **Puertos** | Todos los puertos en escucha con el proceso responsable, el servicio, su riesgo y su alcance (solo este PC / red local / Internet). Bloqueo y desbloqueo individual o de todos los de riesgo alto. |
| **Conexiones** | Conexiones activas entrantes y salientes en tiempo real, con el programa y si el destino es Internet o la red local. Permite **cortar el tráfico saliente de una app**. |
| **Reputación de conexiones** | Opcional. Cruza las IP remotas con listas públicas de servidores de botnets y redes de atacantes ([abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) y [FireHOL level 1](https://iplists.firehol.org/?ipset=firehol_level1)). Si una conexión coincide, aparece como hallazgo crítico y puedes **bloquear esa IP** en ambos sentidos con un clic. Las listas se descargan cada 12 h y se guardan en caché; no se envía ningún dato del equipo. |
| **Programas en MalwareBazaar** | Opcional, con tu [Auth-Key gratuita de abuse.ch](https://auth.abuse.ch/). Calcula el SHA-256 de cada programa con conexiones o puertos abiertos y lo consulta en [MalwareBazaar](https://bazaar.abuse.ch/). Si coincide con una muestra de malware catalogada, lo marca con su familia (p. ej. AgentTesla), lo añade como hallazgo crítico y te deja **cortarle la red**. Solo se envía la huella, nunca el archivo; los resultados se guardan en caché (los limpios se reconsultan a las 24 h). |
| **Router** | Detecta, mediante UPnP, los puertos que el router ha abierto hacia tu PC sin preguntarte (exposición real a Internet) y permite eliminarlos. |
| **Securizar todo** | Bloquea toda conexión entrante (incluidas las excepciones), cierra SMB, RDP, NetBIOS, WinRM, VNC, LLMNR y SSDP, y desactiva Escritorio remoto, Asistencia remota, SMBv1 y LLMNR. **Internet sigue funcionando.** |
| **Ventana de seguridad** | Tras «Securizar todo» tienes 60 s para confirmar que todo funciona; si no confirmas, se deshace solo. Así nunca te quedas sin acceso. |
| **Aislamiento total** | Interruptor de emergencia: corta también todo el tráfico saliente. |
| **Copias y restauración** | Antes de cada protección se guarda la configuración completa del firewall y del sistema; puedes volver a ella en cualquier momento. |

Interfaz en español e inglés.

## Descarga e instalación

Descarga el instalador de tu sistema en [Releases](https://github.com/alexcatesp/securiza/releases):

- **Windows 10/11**: `Securiza_x.y.z_x64-setup.exe` o `.msi`.
- **Linux** (experimental): `.deb` (instala `ufw` como dependencia) o `.AppImage`.
- **macOS** (experimental): `.dmg` para Apple Silicon (`aarch64`) o Intel (`x64`).

Los binarios todavía no están firmados, así que Windows SmartScreen («Más información → Ejecutar de todas formas»)
y macOS Gatekeeper mostrarán un aviso la primera vez.

La app se ejecuta como usuario normal y **solo pide permiso de administrador cuando aplicas un cambio** (UAC en
Windows, pkexec en Linux, el diálogo de contraseña en macOS).

## Qué protege y qué no

**Te protege de**
- Ataques que entran por servicios expuestos (SMB, Escritorio remoto, bases de datos…).
- Gusanos y ransomware que se propagan por la red local.
- Puertos abiertos en el router por UPnP sin tu permiso.
- Programas que se conectan a Internet sin que lo sepas (bloqueo por app).
- Conexiones con servidores de control de botnets y redes de atacantes conocidas, si activas la reputación de conexiones.
- Muestras de malware ya catalogadas que estén usando la red, si configuras MalwareBazaar.

**No te protege de**
- Correos o webs fraudulentas (phishing) y descargas maliciosas.
- Malware que ya está dentro y usa conexiones salientes permitidas hacia destinos que no están en las listas
  públicas. La reputación y MalwareBazaar solo detectan infraestructura y muestras ya conocidas (basta recompilar un
  malware para que su hash cambie); **no es un antivirus**: no analiza el contenido de los archivos ni su
  comportamiento. Mantén Windows Defender (u otro antivirus) activo.
- Contraseñas débiles o reutilizadas, ni software sin actualizar.

## Cómo funciona

Securiza no instala controladores ni un firewall propio: usa el del sistema.

| Sistema | Lectura | Cambios |
|---|---|---|
| Windows | `Get-NetFirewallProfile`, `Get-NetFirewallRule`, registro | Cmdlets `NetSecurity` de PowerShell, `netsh advfirewall export/import` para copias |
| Linux | `/etc/ufw/*`, registro propio en `/var/lib/securiza` | `ufw` |
| macOS | `socketfilterfw` | Firewall de aplicaciones + ancla de `pf` `com.apple/securiza` |

Todas las reglas que crea se agrupan como **Securiza** (Windows: grupo `Securiza`, nombres `Securiza-Block-TCP-445`,
`Securiza-App-…`, `Securiza-Ip-…-Out/-In`), así que también puedes verlas o borrarlas desde las herramientas del sistema.

### Separación de privilegios

1. La ventana corre sin privilegios: escanea sockets (`netstat2`), procesos (`sysinfo`) y el router (UPnP).
2. Para aplicar un cambio, la app se relanza a sí misma con `--securiza-helper` y permisos elevados. Las acciones
   viajan codificadas en los argumentos (no en un fichero que otro proceso pueda alterar) y el ayudante las valida
   antes de ejecutarlas.
3. Las copias se guardan en `C:\ProgramData\Securiza\backups` con permisos de solo lectura para usuarios, para que un
   proceso sin privilegios no pueda manipular lo que después se restaura con privilegios.
4. PowerShell, `netsh` e `icacls` se invocan por ruta absoluta obtenida del sistema, nunca a través de `PATH`.

## Desarrollo

Requisitos: [Rust](https://rustup.rs) estable, Node.js 22, y los
[prerrequisitos de Tauri](https://tauri.app/start/prerequisites/) (en Windows: Build Tools de Visual Studio con MSVC y WebView2).

```bash
npm install
npm run tauri dev        # app de escritorio en modo desarrollo
npm run dev              # solo la interfaz en el navegador, con datos de demostración
npm run tauri build      # instaladores en target/release/bundle
```

Pruebas:

```bash
cargo test --workspace   # núcleo: escáner, riesgo, puntuación, validación, sintaxis de los scripts de PowerShell
npm run test:e2e         # interfaz completa con Playwright (modo demostración)
cargo run -p securiza-core --example scan -- --upnp   # escaneo por consola sin privilegios
cargo run -p securiza-core --example scan -- --threats  # incluye la reputación de conexiones
SECURIZA_ABUSECH_KEY=… cargo run -p securiza-core --example scan -- --malware  # hashes en MalwareBazaar
```

Publicar una versión: sube una etiqueta `vX.Y.Z` y el flujo `release.yml` genera un borrador de release con los
instaladores de los tres sistemas.

### Estructura

```
crates/securiza-core/    Núcleo Rust independiente de la interfaz
  src/scanner.rs         Puertos en escucha y conexiones + proceso
  src/known_ports.rs     Catálogo de servicios y su riesgo
  src/assess.rs          Puntuación y hallazgos
  src/upnp.rs            Reenvíos del router (UPnP IGD)
  src/threatintel.rs     Listas públicas de IP maliciosas: descarga, caché y búsqueda
  src/malwarehash.rs     SHA-256 de ejecutables y consulta en MalwareBazaar, con caché
  src/elevation.rs       Ayudante elevado y ventana de seguridad
  src/firewall/          Adaptadores: windows.rs, linux.rs (ufw), macos.rs (ALF + pf)
src-tauri/               App Tauri: comandos expuestos a la interfaz
src/                     Interfaz (TypeScript sin framework)
  views/                 Panel, Puertos, Conexiones, Router, Copias, Ayuda
  mock.ts                Backend simulado para el navegador y las pruebas
tests/e2e/               Pruebas Playwright
```

## Hoja de ruta

- Firma de código de los instaladores.
- Comprobación opcional de exposición desde fuera (sondeo externo con consentimiento).
- Bloqueo por programa y por IP remota en Linux (nftables + cgroups) y macOS.
- Avisar del software con vulnerabilidades explotadas activamente (catálogo CISA KEV).
- Avisos en tiempo real cuando aparece un puerto nuevo en escucha.

## Licencia

[MIT](LICENSE)
