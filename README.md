<p align="center">
  <img src="assets/banner.svg" alt="RigWarden: el guardián de tu PC" width="100%">
</p>

<p align="center">
  <img alt="Versión" src="https://img.shields.io/badge/versión-0.7.1-27D3A2">
  <img alt="Windows 10 y 11" src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4">
  <img alt="PowerShell 5.1+" src="https://img.shields.io/badge/PowerShell-5.1%2B-5391FE">
  <img alt="Licencia MIT" src="https://img.shields.io/badge/licencia-MIT-green">
  <a href="https://github.com/Jvillado29/rigwarden/actions/workflows/pruebas.yml"><img alt="Pruebas" src="https://github.com/Jvillado29/rigwarden/actions/workflows/pruebas.yml/badge.svg"></a>
</p>

**RigWarden** es el guardián de tu PC: una herramienta gratuita para Windows que te enseña **todo lo que se pone en marcha en tu PC**, te explica en lenguaje sencillo **qué es cada cosa y por qué podría ser peligrosa**, y te deja decidir qué mantener, qué desactivar y qué eliminar. Todo lo que cambies se puede deshacer.

Hoy vigila, protege, **optimiza Windows para jugar** e **instala los programas que necesitas**; la **limpieza (debloat)** llega en la próxima versión (ver la hoja de ruta).

Nació después de limpiar un PC de juegos infectado con un minero de criptomonedas que se escondía cada vez que se abría el Administrador de tareas. RigWarden está pensada para que cualquiera pueda detectar algo así sin ser experto.

## Empezar

Abre **PowerShell** (clic derecho en el botón de Inicio → *Terminal* o *Windows PowerShell*), pega esto y pulsa Enter:

```powershell
irm https://raw.githubusercontent.com/Jvillado29/rigwarden/estable/RigWarden.ps1 | iex
```

Acepta el aviso de Windows para darle permisos de administrador y se abrirá la ventana. No se instala nada: al cerrarla, no queda nada en marcha.

> ¿Prefieres un archivo? Descarga `RigWarden.ps1` de la [última versión publicada](https://github.com/Jvillado29/rigwarden/releases/latest), haz clic derecho sobre él → **Ejecutar con PowerShell**.
>
> El comando descarga siempre la última versión publicada, que ha pasado las pruebas automáticas en Windows. Las versiones anteriores están en [Releases](https://github.com/Jvillado29/rigwarden/releases) y en las [etiquetas](https://github.com/Jvillado29/rigwarden/tags) del repositorio.

## Qué hace

| Pestaña | Para qué sirve |
| --- | --- |
| **Inicio automático** | Lista lo que arranca solo: registro, carpeta Inicio, tareas programadas, servicios, drivers y suscripciones WMI. Comprueba la **firma digital** de cada archivo, marca en colores lo sospechoso y explica el motivo. Para cada elemento eliges **Mantener**, **Desactivar** o **Eliminar**. |
| **Procesos** | Mide durante 5 segundos qué programas consumen CPU, sin abrir el Administrador de tareas, para pillar a los mineros que se esconden. |
| **Seguridad** | Revisa el antivirus y sus **exclusiones**, bloqueos del sistema, programas sustituidos, Winlogon, firewall, control de cuentas, archivo hosts, proxy, Secure Boot y TPM. Si algo falla, un botón lo soluciona. |
| **Limpieza** | Quita las apps preinstaladas que casi nadie usa (solo te enseña las que tienes, explicando cada una), desactiva anuncios, sugerencias, Bing en el menú Inicio, Widgets y la recopilación de datos, y libera espacio borrando archivos temporales. Botón de limpieza recomendada. Todo se puede deshacer. |
| **Gaming** | Activa con un clic (o uno a uno) los ajustes de Windows que mejoran de verdad los juegos: modo de juego, programación de GPU por hardware, frecuencia variable, juegos en ventana optimizados, plan de alto rendimiento, sin grabación en segundo plano, sin aceleración del ratón y sin el aviso de Teclas especiales. Además revisa si la RAM, el driver de la gráfica, la frecuencia del monitor y el disco están al máximo. Todo se puede deshacer. |
| **Programas** | Instala de una vez lo que necesita un PC recién estrenado: navegadores, tiendas de juegos (Steam, Epic, EA, Ubisoft, Battle.net, Riot, Xbox...), Discord y utilidades. Cada programa explica para qué sirve. Detecta cuáles tienes ya y actualiza todos con un clic. |
| **Deshacer** | Historial de todos los cambios con su copia de seguridad, para revertirlos uno a uno. También crea puntos de restauración de Windows. |
| **Informe** | Crea una página con el resumen del PC (componentes, seguridad, lo que arranca solo, procesos, estado para jugar y ajustes aplicados) para guardarla o mandársela a quien te ayude. Oculta tu nombre de usuario y el del equipo si no dices lo contrario. |
| **Ayuda** | Qué significan los colores, qué es la firma digital y qué hace cada botón. |

### Cómo se marca el riesgo

| Color | Significa | Ejemplos de lo que lo provoca |
| --- | --- | --- |
| 🔴 **Sospechoso** | Varias señales típicas de malware | Sin firma en `AppData` o `Temp`; dentro de `C:\Windows` sin ser de Microsoft; comandos ocultos o codificados; scripts en carpetas raras; nombres que imitan a Windows |
| 🟡 **Revisar** | Algo no cuadra del todo | Sin firma digital; se lanza con `cmd`, `powershell` o `python`; tarea marcada como oculta |
| ⚪ **Resto** | Apunta a algo que ya no existe | Restos de programas desinstalados |
| **Normal** | Firmado por un fabricante identificado | Steam, Discord, drivers de NVIDIA… |

## Seguridad

- **Nada cambia sin que pulses un botón y lo confirmes.**
- Antes del primer cambio, RigWarden ofrece crear un **punto de restauración**.
- **Desactivar** no borra nada: usa los mismos mecanismos que el Administrador de tareas y el Programador de tareas de Windows.
- **Eliminar** guarda antes una copia: el valor del registro, el archivo, el XML de la tarea o la exportación `.reg` del servicio.
- El historial y las copias se guardan en `C:\ProgramData\RigWarden`.
- **No envía nada a internet.** Solo abre el navegador si pulsas *Buscar en internet* o *Comprobar en VirusTotal*. En ese caso, se envía únicamente la huella SHA-256 del archivo, no el archivo.
- Ejecuta RigWarden **solo desde este repositorio**. Cualquier copia en otra web puede estar modificada.

## Requisitos

- Windows 10 o Windows 11.
- Windows PowerShell 5.1, que viene incluido en Windows, o PowerShell 7.
- Permisos de administrador.
- Para la pestaña Programas: **winget** (el *Instalador de aplicación* de Microsoft), que ya viene en Windows 10 y 11 actualizados. Si falta, RigWarden te lleva a la Microsoft Store para instalarlo.

## Limitaciones de la versión 0.3

- La ventana se queda congelada unos segundos mientras analiza. Es normal.
- Los servicios y drivers dentro de `C:\Windows` cuyo fabricante dice ser Microsoft se omiten sin comprobar la firma completa, para que el análisis sea rápido.
- Las suscripciones WMI eliminadas no se pueden restaurar de forma automática; se guarda una copia en texto.
- RigWarden no aplica "trucos" sin mejora demostrada o peligrosos (desactivar el antivirus o las actualizaciones, cambios de `bcdedit`, ajustes de red del registro...). Desactivar la Integridad de memoria se ofrece como opción, con aviso, pero no se marca como recomendado.
- Los programas se instalan para la cuenta que ejecuta RigWarden. Algunos (Discord, Spotify...) se instalan solo para ese usuario de Windows.
- Xbox, WhatsApp y Spotify se instalan desde la Microsoft Store.
- Las instalaciones no aparecen en *Deshacer*: los programas se desinstalan desde *Configuración > Aplicaciones*.
- RigWarden ayuda a revisar, pero **no es un antivirus**: complementa a Microsoft Defender, no lo sustituye.

## Hoja de ruta

- [x] Inicio automático, procesos, seguridad y deshacer
- [x] Instalador de programas (navegadores, launchers, Discord, utilidades)
- [x] **Gaming**: ajustes de Windows para jugar con botón automático y revisión de RAM, driver, monitor y disco
- [x] **Limpieza (debloat)**: quitar aplicaciones preinstaladas, telemetría y anuncios, explicando cada opción
- [ ] Análisis en segundo plano, sin congelar la ventana
- [ ] Exportar un informe del equipo

## Créditos

- Logotipos de los programas del catálogo: [Simple Icons](https://simpleicons.org) (CC0). Iconos de Playnite, PowerToys y CrystalDiskInfo: sacados de su código fuente (MIT); los de Everything, GPU-Z y HWiNFO, de los propios programas. Cada marca pertenece a su dueño y solo se usa para identificar el programa.

## Licencia

[MIT](LICENSE). Úsala, modifícala y compártela libremente.
