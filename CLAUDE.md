# CLAUDE.md — Securiza

App de escritorio (Tauri 2 + Rust + TypeScript sin framework) que analiza puertos y conexiones y endurece el
firewall del sistema. Prioridad: **Windows**; Linux (ufw) y macOS (ALF + pf) son experimentales y no se han
probado en máquinas reales (solo compilan y pasan tests en CI).

## Comandos

- `npm run tauri dev` — app de escritorio (Rust en `~/.cargo/bin`; en PowerShell añadirlo al PATH si hace falta).
- `npm run dev` — interfaz en el navegador con backend simulado (`src/mock.ts`), en http://localhost:1420.
- `cargo test --workspace` — tests del núcleo (incluye lectura real del firewall y parseo de scripts PowerShell).
- `npm run test:e2e` — Playwright sobre el modo demostración (usa Chrome local; en CI, Chromium).
- `npx tauri build` — instaladores en `target/release/bundle/{msi,nsis}`.
- `cargo run -p securiza-core --example scan -- --upnp` — diagnóstico por consola.

## Arquitectura

- `crates/securiza-core`: toda la lógica. Sin dependencia de Tauri para poder probarla sola.
  - `model.rs`: tipos serializados en camelCase; **espejados a mano** en `src/types.ts` (mantener sincronizados).
  - `firewall/mod.rs`: API común (`state`, `execute`, `list_backups`, `capabilities`) + validación de acciones.
    Cada plataforma en `windows.rs` / `linux.rs` / `macos.rs`.
  - `elevation.rs`: la app se relanza con `--securiza-helper <base64url(JSON)>`. Windows: `ShellExecuteExW` verbo
    `runas`, resultado en `%TEMP%\securiza-result-*.json`. Unix: pkexec / osascript, resultado por stdout.
    Ventana de seguridad (solo Windows): el ayudante elevado sigue vivo N s y restaura si no aparece
    `<base>.confirm`; escribe `<base>.final.json`.
  - `assess.rs`: puntuación. En modo `shield`/`isolate` los puertos expuestos no penalizan ni cuentan como accesibles.
    Conexiones en listas de reputación: hallazgo `threatConnection` (crítico, 25 por IP, máx. 50).
  - `threatintel.rs`: listas públicas de IP (Feodo, FireHOL level1), solo IPv4, rangos fusionados + búsqueda binaria.
    Opcional (el usuario lo activa; se recuerda en `localStorage`). Caché en `app_cache_dir` de Tauri, vigencia 12 h.
    HTTP con `ureq` + **certificados del sistema** (`native-certs`): antivirus como Avast interceptan HTTPS con su raíz.
  - `malwarehash.rs`: SHA-256 (`sha2`) de los ejecutables de `program_paths()` y consulta `get_info` a
    `mb-api.abuse.ch` con cabecera `Auth-Key`. Desde el 21-10-2026 abuse.ch exige Auth-Key (gratuita) para la API y
    los exports de MalwareBazaar; las listas de Feodo en texto siguen libres. Caché `malwarebazaar-cache.json`
    (ruta+tamaño+fecha → hash; hash → veredicto; limpios caducan a las 24 h, maliciosos no). La clave se guarda en
    `app_config_dir/abusech-auth-key` (nunca en la webview) y se valida (`valid_key`) antes de ir en una cabecera.
  - `Snapshot.programs`: veredictos de los programas activos; hallazgo `malwareProgram` (crítico, 30, máx. 60).
- `src-tauri/src/main.rs`: comprueba el modo ayudante **antes** de crear la ventana.
- `src/`: `store.ts` (estado + acciones), `views/*`, `i18n.ts` (ES/EN; claves de servicio/hallazgo vienen del núcleo).

## Reglas

- Nunca insertar datos externos (nombres de proceso, descripciones UPnP) como HTML: usar `h()` / textContent.
- Los scripts de PowerShell se generan en Rust con `q()` para entrecomillar; añadir cualquier script nuevo al test
  `generated_scripts_parse`.
- Rutas de sistema por API (`GetSystemDirectoryW`, `SHGetKnownFolderPath`), nunca por variables de entorno.
- Identificadores de regla: `Securiza-Block-{TCP|UDP}-{puerto}`, `Securiza-App-{fnv64}`, `Securiza-Ip-{fnv64}-{Out|In}`;
  grupo `Securiza`. `BlockRemote` solo acepta IP públicas (`scanner::is_public`).
- Securiza no es un antivirus ni debe intentar serlo: la reputación complementa a Defender, no lo sustituye.
- Las acciones privilegiadas deben pasar por `firewall::validate`.
- Probar los cambios de interfaz con Playwright (modo demostración) y actualizar `src/mock.ts` si cambia el modelo.
- Actualizar README.md y este fichero con cada cambio importante; tras compilar bien, commit y push.

## Estado

- v0.1.0: MVP completo en Windows. Pendiente: firma de código, sondeo externo opcional, bloqueo por app en Linux/macOS.
- Reputación de conexiones (Windows; en Linux/macOS detecta pero no bloquea la IP).
- MalwareBazaar con la Auth-Key del usuario (todas las plataformas; cortar la app solo en Windows).
- Siguiente paso posible: catálogo CISA KEV (software vulnerable).
