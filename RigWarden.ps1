#Requires -Version 5.1
<#
    RigWarden - el guardián de tu PC
    Herramienta para revisar qué arranca con Windows, comprobar la seguridad del equipo
    y deshacer cualquier cambio. Pensada para usuarios sin conocimientos técnicos.

    Uso (PowerShell):
        irm https://raw.githubusercontent.com/Jvillado29/rigwarden/main/RigWarden.ps1 | iex

    Versión 0.3: Inicio automático · Procesos · Seguridad · Gaming · Programas · Deshacer
#>

# ----------------------------------------------------------------------------------------------
#  Configuración
# ----------------------------------------------------------------------------------------------
$AppName    = 'RigWarden'
$AppVersion = '0.4.1'
# Repositorio oficial:
$RepoRawUrl = 'https://raw.githubusercontent.com/Jvillado29/rigwarden/main/RigWarden.ps1'

# ----------------------------------------------------------------------------------------------
#  Si se ejecuta como archivo en Windows PowerShell 5.1, se vuelve a cargar leyendo el archivo
#  como UTF-8 para que las tildes se vean bien.
# ----------------------------------------------------------------------------------------------
if ($PSCommandPath -and -not $env:RIGWARDEN_UTF8 -and $PSVersionTable.PSVersion.Major -lt 6) {
    $env:RIGWARDEN_UTF8 = '1'
    try { Invoke-Expression ([IO.File]::ReadAllText($PSCommandPath, [Text.Encoding]::UTF8)) }
    finally { Remove-Item Env:RIGWARDEN_UTF8 -ErrorAction SilentlyContinue }
    return
}

# ----------------------------------------------------------------------------------------------
#  Rutas de datos
# ----------------------------------------------------------------------------------------------
$script:DataDir    = Join-Path $env:ProgramData 'RigWarden'
$script:BackupDir  = Join-Path $script:DataDir 'Copias'
$script:LogFile    = Join-Path $script:DataDir 'cambios.json'
$script:ReviewFile = Join-Path $script:DataDir 'revisados.json'

$script:SigCache       = @{}
$script:UndoNote       = ''
$script:BloatChecks    = @{}
$script:BloatFound     = @{}
$script:PrivChecks     = @{}
$script:PrivStatus     = @{}
$script:InstalledProgs = $null
$script:AutoList       = @()
$script:AutoById       = @{}
$script:ProcList       = @()
$script:ProcById       = @{}
$script:SecList        = @()
$script:SecById        = @{}
$script:Reviewed       = New-Object 'System.Collections.Generic.HashSet[string]'
$script:RestoreChecked = $false
$script:UI             = @{}

$script:Interpreters = @('powershell.exe','pwsh.exe','cmd.exe','wscript.exe','cscript.exe','mshta.exe',
    'python.exe','pythonw.exe','py.exe','pyw.exe','rundll32.exe','regsvr32.exe','conhost.exe','node.exe',
    'java.exe','javaw.exe','msiexec.exe','bash.exe','wsl.exe')
$script:QuietInterpretersForProcesses = @('cmd.exe','conhost.exe','rundll32.exe','powershell.exe','pwsh.exe',
    'regsvr32.exe','msiexec.exe','node.exe','java.exe','javaw.exe')
$script:SystemNames = @('svchost.exe','lsass.exe','csrss.exe','winlogon.exe','services.exe','explorer.exe',
    'smss.exe','dllhost.exe','taskhostw.exe','runtimebroker.exe','spoolsv.exe','wininit.exe','sihost.exe',
    'ctfmon.exe','lsm.exe','audiodg.exe','dwm.exe','fontdrvhost.exe','searchindexer.exe')
$script:StrongPatterns = @(
    @{ P = '\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}'; N = 'Alto';  T = 'Usa un comando de PowerShell codificado (escondido). Es una técnica muy típica del malware.' },
    @{ P = 'frombase64string';                            N = 'Alto';  T = 'Descodifica datos escondidos (Base64) al ejecutarse.' },
    @{ P = 'downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|\birm\b|net\.webclient|bitsadmin|certutil.+urlcache|start-bitstransfer'; N = 'Alto'; T = 'Descarga cosas de internet cada vez que se ejecuta.' },
    @{ P = '\biex\b|invoke-expression';                   N = 'Alto';  T = 'Ejecuta código que no está guardado en ningún archivo (Invoke-Expression).' },
    @{ P = '-w(indowstyle)?\s+h(id|idden)\b|--headless';  N = 'Alto';  T = 'Se abre en una ventana oculta para que no lo veas.' },
    @{ P = 'add-mppreference|set-mppreference';           N = 'Alto';  T = 'Modifica la configuración del antivirus (Microsoft Defender).' },
    @{ P = 'https?://';                                   N = 'Medio'; T = 'Contiene una dirección de internet y el programa no tiene firma digital.'; SoloSinFirma = $true }
)

# ----------------------------------------------------------------------------------------------
#  Utilidades generales
# ----------------------------------------------------------------------------------------------
function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Initialize-DataDir {
    foreach ($d in @($script:DataDir, $script:BackupDir)) {
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    }
}

function Read-JsonList([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    try {
        $raw = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
        if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
        return @($raw | ConvertFrom-Json)
    } catch { return @() }
}

function Save-JsonList([string]$Path, $Items) {
    $json = ConvertTo-Json -InputObject @($Items) -Depth 8
    [IO.File]::WriteAllText($Path, $json, (New-Object Text.UTF8Encoding($false)))
}

function Get-ShortHash([string]$Text) {
    $sha = [Security.Cryptography.SHA1]::Create()
    $bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))
    return (([BitConverter]::ToString($bytes)) -replace '-', '').Substring(0, 16)
}

function Test-FileQuiet([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try { return [IO.File]::Exists($Path) } catch { return $false }
}

function Get-Timestamp { return (Get-Date).ToString('yyyyMMdd-HHmmss') }

function Load-Reviewed {
    $script:Reviewed.Clear()
    foreach ($id in (Read-JsonList $script:ReviewFile)) { if ($id) { [void]$script:Reviewed.Add([string]$id) } }
}

function Save-Reviewed {
    Save-JsonList $script:ReviewFile @($script:Reviewed)
}

# ----------------------------------------------------------------------------------------------
#  Registro de cambios (para poder deshacer)
# ----------------------------------------------------------------------------------------------
function Add-ChangeLog([string]$Modulo, [string]$Descripcion, [string]$Tipo, $Datos) {
    $log = @(Read-JsonList $script:LogFile)
    $entry = [pscustomobject]@{
        Id          = [guid]::NewGuid().ToString()
        Fecha       = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Modulo      = $Modulo
        Descripcion = $Descripcion
        Tipo        = $Tipo
        Datos       = $Datos
        Deshecho    = $false
    }
    $log += $entry
    Save-JsonList $script:LogFile $log
}

function Get-RegValueBackup([string]$KeyPath, [string]$Name) {
    $result = [ordered]@{ Existe = $false; Tipo = ''; Datos = $null }
    try {
        if (-not (Test-Path -LiteralPath $KeyPath)) { return $result }
        $key = Get-Item -LiteralPath $KeyPath -ErrorAction Stop
        if (-not ($key.GetValueNames() -contains $Name)) { return $result }
        $kind = $key.GetValueKind($Name).ToString()
        $val  = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
        if ($kind -eq 'Binary') { $val = [Convert]::ToBase64String([byte[]]$val) }
        $result.Existe = $true; $result.Tipo = $kind; $result.Datos = $val
    } catch { }
    return $result
}

function Restore-RegValue([string]$KeyPath, [string]$Name, $Backup) {
    if (-not $Backup.Existe) {
        Remove-ItemProperty -LiteralPath $KeyPath -Name $Name -ErrorAction SilentlyContinue
        return
    }
    if (-not (Test-Path -LiteralPath $KeyPath)) { New-Item -Path $KeyPath -Force | Out-Null }
    switch ($Backup.Tipo) {
        'Binary'      { $v = [Convert]::FromBase64String([string]$Backup.Datos) }
        'MultiString' { $v = [string[]]@($Backup.Datos) }
        'DWord'       { $v = [int]$Backup.Datos }
        'QWord'       { $v = [long]$Backup.Datos }
        default       { $v = [string]$Backup.Datos }
    }
    New-ItemProperty -LiteralPath $KeyPath -Name $Name -Value $v -PropertyType $Backup.Tipo -Force | Out-Null
}

function Set-RegValueLogged([string]$Modulo, [string]$Descripcion, [string]$KeyPath, [string]$Name, $Value, [string]$Kind) {
    $bk = Get-RegValueBackup $KeyPath $Name
    if (-not (Test-Path -LiteralPath $KeyPath)) { New-Item -Path $KeyPath -Force | Out-Null }
    New-ItemProperty -LiteralPath $KeyPath -Name $Name -Value $Value -PropertyType $Kind -Force | Out-Null
    Add-ChangeLog $Modulo $Descripcion 'RegValor' @{ Key = $KeyPath; Name = $Name; Backup = $bk }
}

function Remove-RegValueLogged([string]$Modulo, [string]$Descripcion, [string]$KeyPath, [string]$Name) {
    $bk = Get-RegValueBackup $KeyPath $Name
    Remove-ItemProperty -LiteralPath $KeyPath -Name $Name -ErrorAction Stop
    Add-ChangeLog $Modulo $Descripcion 'RegValor' @{ Key = $KeyPath; Name = $Name; Backup = $bk }
}

$script:ReversibleTypes = @('AppxEliminada','PlanEnergia','RegValor','Archivo','TareaEstado','TareaEliminada','ServicioEliminado','Exclusion','Firewall')

function Undo-Change($Change) {
    $d = $Change.Datos
    switch ($Change.Tipo) {
        'RegValor'          { Restore-RegValue $d.Key $d.Name $d.Backup }
        'Archivo'           { Move-Item -LiteralPath $d.Copia -Destination $d.Origen -Force -ErrorAction Stop }
        'TareaEstado'       {
            if ($d.EstabaActiva) { Enable-ScheduledTask -TaskName $d.TaskName -TaskPath $d.TaskPath -ErrorAction Stop | Out-Null }
            else                 { Disable-ScheduledTask -TaskName $d.TaskName -TaskPath $d.TaskPath -ErrorAction Stop | Out-Null }
        }
        'TareaEliminada'    {
            $xml = [IO.File]::ReadAllText($d.Xml)
            Register-ScheduledTask -Xml $xml -TaskName $d.TaskName -TaskPath $d.TaskPath -Force -ErrorAction Stop | Out-Null
        }
        'ServicioEliminado' { & reg.exe import $d.RegFile 2>&1 | Out-Null }
        'Exclusion'         {
            switch ($d.Clase) {
                'Path'      { Add-MpPreference -ExclusionPath $d.Valor -ErrorAction Stop }
                'Process'   { Add-MpPreference -ExclusionProcess $d.Valor -ErrorAction Stop }
                'Extension' { Add-MpPreference -ExclusionExtension $d.Valor -ErrorAction Stop }
            }
        }
        'Firewall'          { Set-NetFirewallProfile -Name $d.Perfil -Enabled False -ErrorAction Stop }
        'AppxEliminada'     {
            if (-not (Restore-AppxPackage $d)) { $script:UndoNote = "No se ha podido reinstalar '$($d.Nombre)' automáticamente, así que se ha abierto su página en la Microsoft Store: pulsa Obtener para instalarla." }
        }
        'PlanEnergia'       {
            if (-not $d.Anterior) { throw 'No se guardó cuál era el plan de energía anterior.' }
            & powercfg.exe /setactive $d.Anterior | Out-Null
        }
        default             { throw 'Este cambio no se puede deshacer automáticamente.' }
    }
    $log = @(Read-JsonList $script:LogFile)
    foreach ($c in $log) { if ($c.Id -eq $Change.Id) { $c.Deshecho = $true } }
    Save-JsonList $script:LogFile $log
}

function New-RestorePoint {
    try { Enable-ComputerRestore -Drive ($env:SystemDrive + '\') -ErrorAction Stop } catch { }
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    try { New-ItemProperty -Path $k -Name 'SystemRestorePointCreationFrequency' -Value 0 -PropertyType DWord -Force | Out-Null } catch { }
    Checkpoint-Computer -Description "$AppName - antes de cambios" -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
    Add-ChangeLog 'Deshacer' 'Punto de restauración de Windows creado' 'Info' @{}
}

# ----------------------------------------------------------------------------------------------
#  Firma digital y análisis de riesgo
# ----------------------------------------------------------------------------------------------
function Resolve-CommandPath([string]$Command) {
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    $c = $c -replace '^\\\?\?\\', ''
    $c = $c -replace '(?i)^\\systemroot\\', ($env:SystemRoot + '\')
    if ($c -match '(?i)^system32\\') { $c = $env:SystemRoot + '\' + $c }
    $p = $null
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { $p = $c.Substring(1, $end - 1) } else { $p = $c.Trim('"') }
    } else {
        $parts = $c -split ' '
        for ($i = $parts.Count; $i -ge 1; $i--) {
            $cand = ($parts[0..($i - 1)] -join ' ').TrimEnd(',')
            if (Test-FileQuiet $cand) { $p = $cand; break }
            if (Test-FileQuiet ($cand + '.exe')) { $p = $cand + '.exe'; break }
        }
        if (-not $p) { $p = $parts[0].TrimEnd(',') }
    }
    $rooted = $true
    try { $rooted = [IO.Path]::IsPathRooted($p) } catch { $rooted = $true }
    if ($p -and -not $rooted) {
        $sys = $env:SystemRoot + '\System32'
        $gc = Get-Command $p -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($gc) { $p = $gc.Source }
        elseif (Test-FileQuiet ($sys + '\' + $p)) { $p = $sys + '\' + $p }
        elseif (Test-FileQuiet ($sys + '\' + $p + '.exe')) { $p = $sys + '\' + $p + '.exe' }
    }
    return $p
}

function Get-ScriptTargets([string]$Command) {
    $out = New-Object 'System.Collections.Generic.List[string]'
    if ([string]::IsNullOrWhiteSpace($Command)) { return }
    $c = [Environment]::ExpandEnvironmentVariables($Command)
    $ext = 'py|pyw|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|dll|ocx|cpl'
    foreach ($m in [regex]::Matches($c, "(?i)[a-z]:\\[^""<>|*?\r\n,&]*?\.($ext)(?![a-z0-9])")) {
        if (-not $out.Contains($m.Value)) { $out.Add($m.Value) }
    }
    $cd = [regex]::Match($c, '(?i)\bcd\s+(/d\s+)?"?([a-z]:\\[^"&]+?)"?\s*&')
    if ($cd.Success) {
        $dir = $cd.Groups[2].Value.Trim()
        foreach ($m in [regex]::Matches($c, "(?i)(?<![\\:\w.])([\w\-.]+\.($ext))(?![a-z0-9])")) {
            $full = [IO.Path]::Combine($dir, $m.Groups[1].Value)
            if (-not $out.Contains($full)) { $out.Add($full) }
        }
    }
    return $out.ToArray()
}

function Get-FileSignatureInfo([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [pscustomobject]@{ Estado = 'Sin ruta'; Editor = ''; EsMicrosoft = $false; Existe = $false }
    }
    if ($script:SigCache.ContainsKey($Path)) { return $script:SigCache[$Path] }
    if (-not (Test-FileQuiet $Path)) {
        $r = [pscustomobject]@{ Estado = 'Archivo no encontrado'; Editor = ''; EsMicrosoft = $false; Existe = $false }
    } else {
        $estado = 'Sin firma'; $editor = ''
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            if ($s.SignerCertificate) {
                $subj = $s.SignerCertificate.Subject
                if ($subj -match 'CN="([^"]+)"') { $editor = $Matches[1] }
                elseif ($subj -match 'CN=([^,]+)') { $editor = $Matches[1].Trim() }
            }
            switch ($s.Status.ToString()) {
                'Valid'        { $estado = 'Firmado' }
                'NotSigned'    { $estado = 'Sin firma' }
                'HashMismatch' { $estado = 'Firma alterada' }
                default        { $estado = 'Firma no válida' }
            }
        } catch { $estado = 'No se pudo comprobar' }
        # Las apps de la Microsoft Store llevan la firma en el paquete, no en el .exe, y viven en WindowsApps,
        # una carpeta protegida en la que solo Windows puede escribir.
        if ($estado -ne 'Firmado' -and $Path -match '(?i)\\Program Files\\WindowsApps\\([^\\]+)\\') {
            $pkg = $Matches[1]
            $estado = 'Firmado'
            if ($pkg -match '^(?i)Microsoft\.') { $editor = 'Microsoft (app de la Microsoft Store)' } else { $editor = 'App de la Microsoft Store' }
        }
        $isMs = ($estado -eq 'Firmado' -and $editor -match '^Microsoft')
        $r = [pscustomobject]@{ Estado = $estado; Editor = $editor; EsMicrosoft = $isMs; Existe = $true }
    }
    $script:SigCache[$Path] = $r
    return $r
}

function Get-InstalledProgramList {
    # Programas instalados (Panel de control > Programas), con la carpeta donde están.
    if ($null -ne $script:InstalledProgs) { return $script:InstalledProgs }
    $list = New-Object 'System.Collections.Generic.List[object]'
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
              'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
              'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $roots = @()
    foreach ($r in @($env:SystemDrive, [Environment]::GetFolderPath('ProgramFiles'), [Environment]::GetFolderPath('ProgramFilesX86'), $env:ProgramData, $env:SystemRoot)) {
        if ($r) { $roots += $r.TrimEnd('\').ToLowerInvariant() }
    }
    foreach ($k in $keys) {
        foreach ($e in @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)) {
            if (-not $e.DisplayName) { continue }
            $dirs = @()
            if ($e.InstallLocation) { $dirs += ("$($e.InstallLocation)").Trim('"', ' ') }
            if ($e.UninstallString -and "$($e.UninstallString)" -notmatch '(?i)msiexec') {
                $u = Resolve-CommandPath "$($e.UninstallString)"
                if ($u) { $dirs += [IO.Path]::GetDirectoryName($u) }
            }
            foreach ($d in $dirs) {
                if (-not $d) { continue }
                $dl = $d.TrimEnd('\').ToLowerInvariant()
                # Una carpeta demasiado general (C:\, Archivos de programa...) no identifica a nadie.
                if ($dl.Length -lt 4 -or $roots -contains $dl) { continue }
                $list.Add([pscustomobject]@{ Dir = $dl + '\'; Nombre = "$($e.DisplayName)"; Editor = "$($e.Publisher)"; Version = "$($e.DisplayVersion)" })
            }
        }
    }
    $script:InstalledProgs = $list.ToArray()
    return $script:InstalledProgs
}

function Get-OwningProgram([string]$Path) {
    if (-not $Path) { return $null }
    $pl = $Path.ToLowerInvariant()
    $best = $null
    foreach ($e in (Get-InstalledProgramList)) {
        if ($pl.StartsWith($e.Dir) -and (-not $best -or $e.Dir.Length -gt $best.Dir.Length)) { $best = $e }
    }
    return $best
}

function Get-ServiceWrapperInfo([string]$Path) {
    # Detecta "envoltorios de servicio" como WinSW (Windows Service Wrapper), que convierten otro programa
    # (a menudo Java o Node.js) en un servicio de Windows. Devuelve qué programa arrancan, según su .xml.
    try {
        $vi = (Get-Item -LiteralPath $Path -ErrorAction Stop).VersionInfo
        $txt = "$($vi.FileDescription) $($vi.ProductName) $($vi.OriginalFilename) $($vi.InternalName)"
        $xmlPath = [IO.Path]::ChangeExtension($Path, '.xml')
        $isWrapper = $txt -match '(?i)Windows Service Wrapper|\bWinSW\b|WindowsService_dotNET|WindowsService\.exe'
        $exe = ''; $wargs = ''
        if (Test-FileQuiet $xmlPath) {
            try {
                [xml]$x = [IO.File]::ReadAllText($xmlPath)
                if ($x.service) {
                    $isWrapper = $true
                    $exe  = "$($x.service.executable)".Trim()
                    $wargs = "$($x.service.arguments)".Trim()
                    $base = [IO.Path]::GetDirectoryName($Path)
                    $exe  = $exe.Replace('%BASE%', $base)
                    $wargs = $wargs.Replace('%BASE%', $base)
                }
            } catch { }
        }
        if (-not $isWrapper) { return $null }
        return [pscustomobject]@{ Executable = $exe; Arguments = $wargs }
    } catch { return $null }
}

function Test-QuickMicrosoft([string]$Path) {
    # Comprobación rápida para archivos dentro de C:\Windows (servicios y drivers del sistema).
    if (-not $Path) { return $false }
    $pl = $Path.ToLowerInvariant()
    $win = $env:SystemRoot.ToLowerInvariant()
    if (-not $pl.StartsWith($win + '\')) { return $false }
    try {
        $vi = (Get-Item -LiteralPath $Path -ErrorAction Stop).VersionInfo
        return ("$($vi.CompanyName)" -match 'Microsoft')
    } catch { return $false }
}

function Get-RiskAssessment {
    param([string]$Path, [string]$Command, $Sig, [object[]]$Extra = @(), [switch]$IsProcess)
    $m = New-Object 'System.Collections.Generic.List[object]'
    foreach ($x in $Extra) { if ($x) { $m.Add($x) } }
    $p = ("$Path").ToLowerInvariant()
    $c = ("$Command").ToLowerInvariant()
    $leaf = ''
    if ($p) { $leaf = ($p -split '\\')[-1] }
    $win = ("$env:SystemRoot").ToLowerInvariant()
    $inWin        = $p.StartsWith($win + '\')
    $inSysDirs    = $p.StartsWith($win + '\system32\') -or $p.StartsWith($win + '\syswow64\')
    $inDriverDirs = $p.StartsWith($win + '\system32\driverstore\') -or $p.StartsWith($win + '\system32\drivers\')
    $tempLike     = $p -match '\\appdata\\local\\temp\\|\\windows\\temp\\|\\users\\public\\|\\perflogs\\|\\\$recycle\.bin\\'
    $dataLike     = $p -match '\\appdata\\|\\programdata\\'

    if (-not $Sig.Existe) {
        if ($p -and -not $IsProcess) { $m.Add(@{ Nivel = 'Resto'; Texto = 'El archivo ya no existe: suele ser un resto de un programa desinstalado.' }) }
    } else {
        if ($Sig.Estado -eq 'Firma alterada') { $m.Add(@{ Nivel = 'Alto'; Texto = 'El archivo se ha modificado después de firmarse.' }) }
        if ($Sig.Estado -ne 'Firmado') {
            if ($tempLike -or $dataLike) { $m.Add(@{ Nivel = 'Alto'; Texto = 'No tiene firma digital y está en una carpeta de datos o temporal (AppData, Temp, ProgramData...). Es lo típico del malware.' }) }
            elseif ($inWin)              { $m.Add(@{ Nivel = 'Alto'; Texto = 'Está dentro de la carpeta de Windows pero no tiene firma de Microsoft.' }) }
            else                         { $m.Add(@{ Nivel = 'Medio'; Texto = 'No tiene firma digital: no se puede comprobar quién lo ha hecho.' }) }
        } else {
            if ($tempLike) { $m.Add(@{ Nivel = 'Medio'; Texto = 'Se ejecuta desde una carpeta temporal, algo poco habitual en un programa legítimo.' }) }
            if ($inWin -and -not $Sig.EsMicrosoft -and -not $inDriverDirs) {
                $m.Add(@{ Nivel = 'Medio'; Texto = "Está dentro de la carpeta de Windows aunque lo firma '$($Sig.Editor)', no Microsoft." })
            }
        }
        if ($Sig.Estado -ne 'Firmado') {
            $owner = Get-OwningProgram $Path
            if ($owner) {
                $who = $owner.Nombre
                if ($owner.Editor) { $who += " (de $($owner.Editor))" }
                $m.Add(@{ Nivel = 'Info'; Texto = "Pertenece al programa instalado '$who'. Si lo reconoces, es buena señal; si no, puedes buscar ese nombre en internet o desinstalarlo desde Configuración > Aplicaciones." })
            }
            $wrap = Get-ServiceWrapperInfo $Path
            if ($wrap) {
                $t = "Es un 'envoltorio de servicio' (Windows Service Wrapper, de código abierto): su único trabajo es arrancar otro programa como servicio, y suele venir sin firma. Algunos antivirus poco conocidos lo marcan por error porque ciertos mineros lo reutilizan; lo importante es qué programa arranca."
                if ($wrap.Executable) { $t += " Arranca: $($wrap.Executable) $($wrap.Arguments)".TrimEnd() }
                $m.Add(@{ Nivel = 'Info'; Texto = $t })
                $we = ("$($wrap.Executable) $($wrap.Arguments)").ToLowerInvariant()
                if ($we -match '\\appdata\\|\\temp\\|\\users\\public\\|\\programdata\\') {
                    $m.Add(@{ Nivel = 'Alto'; Texto = 'El envoltorio arranca un programa guardado en una carpeta de datos o temporal, algo típico del malware.' })
                }
            }
        }
        if (($script:SystemNames -contains $leaf) -and -not $inSysDirs -and $p -ne ($win + '\explorer.exe')) {
            $m.Add(@{ Nivel = 'Alto'; Texto = "Se llama igual que un archivo de Windows ($leaf) pero no está en su carpeta original. Es un truco habitual del malware." })
        }
    }

    $targets = @(Get-ScriptTargets $Command | Where-Object { -not ($_.ToLowerInvariant().StartsWith($win + '\system32\') -and $_.ToLowerInvariant().EndsWith('.dll')) })
    $pf   = ([Environment]::GetFolderPath('ProgramFiles')).ToLowerInvariant()
    $pf86 = ([Environment]::GetFolderPath('ProgramFilesX86')).ToLowerInvariant()
    $targetReasons = @()
    foreach ($t in $targets) {
        $tl = $t.ToLowerInvariant()
        $inSystemFolder = $tl.StartsWith($win + '\system32\') -or $tl.StartsWith($win + '\syswow64\')
        $inProgramFiles = ($pf -and $tl.StartsWith($pf + '\')) -or ($pf86 -and $tl.StartsWith($pf86 + '\'))
        if ($inSystemFolder) {
            # Scripts de la propia Windows (por ejemplo, los de Hotpatch): si los firma Microsoft, son legítimos.
            $ts = Get-FileSignatureInfo $t
            if ($ts.EsMicrosoft) { continue }
            $targetReasons += @{ Nivel = 'Medio'; Texto = "Ejecuta '$t', que está en la carpeta del sistema pero no tiene firma de Microsoft." }
        } elseif ($inProgramFiles) {
            # Scripts dentro de Archivos de programa: solo se instalan ahí con permisos de administrador. Es lo normal.
            continue
        } elseif ($tl -match '\\node_modules\\|\\npm-cache\\') {
            $targetReasons += @{ Nivel = 'Medio'; Texto = "Ejecuta un paquete de Node.js ('$t'). Es habitual en herramientas de programación y asistentes de IA; si no usas nada de eso, revísalo." }
        } elseif ($tl -match '\\appdata\\|\\programdata\\|\\temp\\|\\users\\public\\' -or $tl.StartsWith($win + '\')) {
            $targetReasons += @{ Nivel = 'Alto'; Texto = "Ejecuta '$t', guardado en una carpeta poco habitual para eso." }
        } else {
            $targetReasons += @{ Nivel = 'Medio'; Texto = "Ejecuta el archivo '$t'." }
        }
    }

    $isInterp = $script:Interpreters -contains $leaf
    if ($IsProcess -and ($script:QuietInterpretersForProcesses -contains $leaf) -and $targetReasons.Count -eq 0) { $isInterp = $false }
    if ($isInterp) { $m.Add(@{ Nivel = 'Medio'; Texto = "Se ejecuta a través de $leaf, un programa que lanza scripts o comandos. Hay que mirar qué ejecuta." }) }

    $signed = ($Sig.Existe -and $Sig.Estado -eq 'Firmado')
    foreach ($sp in $script:StrongPatterns) {
        # Las direcciones de internet solo cuentan en programas sin firma: los firmados las usan constantemente.
        if ($sp.SoloSinFirma -and $signed) { continue }
        if ($c -match $sp.P) { $m.Add(@{ Nivel = $sp.N; Texto = $sp.T }) }
    }
    foreach ($x in $targetReasons) { $m.Add($x) }

    $nivel = 'Normal'
    foreach ($x in $m) { if ($x.Nivel -eq 'Resto' -and $nivel -eq 'Normal') { $nivel = 'Resto' } }
    foreach ($x in $m) { if ($x.Nivel -eq 'Medio' -and $nivel -ne 'Sospechoso') { $nivel = 'Revisar' } }
    foreach ($x in $m) { if ($x.Nivel -eq 'Alto') { $nivel = 'Sospechoso' } }
    $textos = @()
    foreach ($x in $m) { if ($textos -notcontains $x.Texto) { $textos += $x.Texto } }
    return [pscustomobject]@{ Nivel = $nivel; Motivos = $textos }
}

function Get-RiskOrder([string]$Riesgo) {
    switch ($Riesgo) { 'Sospechoso' { 0 } 'Revisar' { 1 } 'Resto' { 2 } default { 3 } }
}

# ----------------------------------------------------------------------------------------------
#  Módulo: Inicio automático
# ----------------------------------------------------------------------------------------------
function New-AutoEntry {
    param($Tipo, $Nombre, $Comando, $Ruta, $Origen, $Estado, $Data, [string[]]$Acciones, [object[]]$ExtraMotivos = @(), [switch]$SkipIfMicrosoftNormal)
    $sig  = Get-FileSignatureInfo $Ruta
    $risk = Get-RiskAssessment -Path $Ruta -Command $Comando -Sig $sig -Extra $ExtraMotivos
    if ($SkipIfMicrosoftNormal -and $sig.EsMicrosoft -and $risk.Nivel -eq 'Normal') { return }
    $id = Get-ShortHash "$Tipo|$Nombre|$Comando"
    return [pscustomobject]@{
        Id = $id; Tipo = $Tipo; Nombre = "$Nombre"; Comando = "$Comando"; Ruta = "$Ruta"; Origen = $Origen
        Estado = $Estado; Firma = $sig.Estado; Editor = $sig.Editor; EsMicrosoft = $sig.EsMicrosoft; Existe = $sig.Existe
        Riesgo = $risk.Nivel; Motivos = $risk.Motivos; Data = $Data; Acciones = $Acciones
    }
}

function Get-ApprovedBytes([string]$Key, [string]$Name) {
    if (-not $Key -or -not (Test-Path -LiteralPath $Key)) { return $null }
    try { return [byte[]]((Get-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction Stop).$Name) } catch { return $null }
}

function ConvertTo-StartText($Start) {
    switch ("$Start") { '0' { 'al arrancar (boot)' } '1' { 'sistema' } '2' { 'automático' } '3' { 'manual' } '4' { 'desactivado' } default { 'desconocido' } }
}

function Get-RunKeyEntries {
    $defs = @(
        @{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run';              Approved = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run';   Origen = 'Registro · usuario actual · Run' },
        @{ Key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';              Approved = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run';   Origen = 'Registro · todos los usuarios · Run' },
        @{ Key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run';  Approved = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32'; Origen = 'Registro · todos los usuarios · Run (32 bits)' },
        @{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce';          Approved = $null; Origen = 'Registro · usuario actual · RunOnce (se ejecuta una sola vez)' },
        @{ Key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce';          Approved = $null; Origen = 'Registro · todos los usuarios · RunOnce (se ejecuta una sola vez)' }
    )
    foreach ($d in $defs) {
        if (-not (Test-Path -LiteralPath $d.Key)) { continue }
        $k = Get-Item -LiteralPath $d.Key
        foreach ($n in $k.GetValueNames()) {
            if ([string]::IsNullOrEmpty($n)) { continue }
            $cmd = [string]$k.GetValue($n, '', 'DoNotExpandEnvironmentNames')
            $estado = 'Activo'
            $acciones = @('Eliminar')
            if ($d.Approved) {
                $acciones = @('Desactivar', 'Eliminar')
                $ab = Get-ApprovedBytes $d.Approved $n
                if ($ab -and $ab.Length -gt 0 -and ($ab[0] % 2) -eq 1) { $estado = 'Desactivado' }
            }
            New-AutoEntry -Tipo 'Registro (Run)' -Nombre $n -Comando $cmd -Ruta (Resolve-CommandPath $cmd) -Origen $d.Origen -Estado $estado `
                -Data @{ Kind = 'Run'; Key = $d.Key; ValueName = $n; Approved = $d.Approved } -Acciones $acciones
        }
    }
}

function Get-StartupFolderEntries {
    $defs = @(
        @{ Dir = [Environment]::GetFolderPath('Startup');       Approved = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder'; Origen = 'Carpeta Inicio · usuario actual' },
        @{ Dir = [Environment]::GetFolderPath('CommonStartup'); Approved = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder'; Origen = 'Carpeta Inicio · todos los usuarios' }
    )
    $sh = $null
    try { $sh = New-Object -ComObject WScript.Shell } catch { }
    foreach ($d in $defs) {
        if (-not $d.Dir -or -not (Test-Path -LiteralPath $d.Dir)) { continue }
        foreach ($f in (Get-ChildItem -LiteralPath $d.Dir -File -Force -ErrorAction SilentlyContinue)) {
            if ($f.Name -ieq 'desktop.ini') { continue }
            $cmd = $f.FullName; $path = $f.FullName
            if ($f.Extension -ieq '.lnk' -and $sh) {
                try {
                    $lnk = $sh.CreateShortcut($f.FullName)
                    if ($lnk.TargetPath) { $path = $lnk.TargetPath; $cmd = ('"' + $lnk.TargetPath + '" ' + $lnk.Arguments).Trim() }
                } catch { }
            }
            $estado = 'Activo'
            $ab = Get-ApprovedBytes $d.Approved $f.Name
            if ($ab -and $ab.Length -gt 0 -and ($ab[0] % 2) -eq 1) { $estado = 'Desactivado' }
            New-AutoEntry -Tipo 'Carpeta Inicio' -Nombre $f.Name -Comando $cmd -Ruta $path -Origen ($d.Origen + ' (' + $f.FullName + ')') -Estado $estado `
                -Data @{ Kind = 'Startup'; File = $f.FullName; Approved = $d.Approved; ValueName = $f.Name } -Acciones @('Desactivar', 'Eliminar')
        }
    }
}

function Get-TaskEntries {
    $win = $env:SystemRoot.ToLowerInvariant()
    $msSig = [pscustomobject]@{ Estado = 'Firmado'; Editor = 'Microsoft'; EsMicrosoft = $true; Existe = $true }
    foreach ($t in (Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $execs = @($t.Actions | Where-Object { $_.Execute })
        if ($execs.Count -eq 0) { continue }
        $cmds = @(); $first = $null
        foreach ($a in $execs) {
            $exe = [Environment]::ExpandEnvironmentVariables(([string]$a.Execute).Trim().Trim('"'))
            $resolved = $exe
            $rooted = $true
            try { $rooted = [IO.Path]::IsPathRooted($exe) } catch { }
            if (-not $rooted) {
                $gc = Get-Command $exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($gc) { $resolved = $gc.Source }
                elseif ($a.WorkingDirectory) { $resolved = Join-Path ([Environment]::ExpandEnvironmentVariables($a.WorkingDirectory)) $exe }
            }
            if (-not $first) { $first = $resolved }
            $cmds += ('"' + $resolved + '" ' + $a.Arguments).Trim()
        }
        $cmd = $cmds -join '   ;   '
        $isMsFolder = $t.TaskPath -like '\Microsoft\*'
        if ($isMsFolder) {
            # Tareas de la carpeta de Microsoft: solo se muestran si algo no cuadra.
            $fl = "$first".ToLowerInvariant()
            $sysExe = $fl.StartsWith($win + '\') -or $fl -like '*\program files*\windows*' -or $fl -like '*\program files*\microsoft*'
            $pre = Get-RiskAssessment -Path $first -Command $cmd -Sig $msSig
            if ($sysExe -and $pre.Nivel -ne 'Sospechoso') { continue }
        }
        $extra = @()
        if ($t.Settings -and $t.Settings.Hidden) { $extra += @{ Nivel = 'Medio'; Texto = 'La tarea está marcada como oculta, para que no se vea fácilmente.' } }
        $estado = 'Activo'
        if ("$($t.State)" -eq 'Disabled') { $estado = 'Desactivado' }
        $user = ''
        if ($t.Principal) { $user = $t.Principal.UserId }
        if (-not $user) { $user = 'usuario que inicia sesión' }
        New-AutoEntry -Tipo 'Tarea programada' -Nombre ($t.TaskPath + $t.TaskName) -Comando $cmd -Ruta $first `
            -Origen ('Programador de tareas · se ejecuta como: ' + $user) -Estado $estado `
            -Data @{ Kind = 'Task'; TaskName = $t.TaskName; TaskPath = $t.TaskPath } -Acciones @('Desactivar', 'Eliminar') -ExtraMotivos $extra
    }
}

function Get-ServicePathInfo($Name, $PathName) {
    $path = Resolve-CommandPath $PathName
    if ($path -and $path.ToLowerInvariant().EndsWith('\svchost.exe')) {
        $dll = (Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $Name + '\Parameters') -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
        if ($dll) { $path = [Environment]::ExpandEnvironmentVariables($dll) }
    }
    return $path
}

function Get-ServiceEntries {
    foreach ($s in (Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)) {
        $path = Get-ServicePathInfo $s.Name $s.PathName
        if (Test-QuickMicrosoft $path) { continue }
        $start = (Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $s.Name) -Name Start -ErrorAction SilentlyContinue).Start
        $estado = 'Activo'
        if ($start -eq 4) { $estado = 'Desactivado' } elseif ($s.State -eq 'Running') { $estado = 'Activo (en marcha)' }
        New-AutoEntry -Tipo 'Servicio' -Nombre ("$($s.DisplayName) [$($s.Name)]") -Comando $s.PathName -Ruta $path `
            -Origen ('Servicio de Windows · inicio: ' + (ConvertTo-StartText $start) + ' · cuenta: ' + $s.StartName) -Estado $estado `
            -Data @{ Kind = 'Service'; ServiceName = $s.Name } -Acciones @('Desactivar', 'Eliminar') -SkipIfMicrosoftNormal
    }
}

function Get-DriverEntries {
    foreach ($d in (Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction SilentlyContinue)) {
        $path = Resolve-CommandPath $d.PathName
        if (Test-QuickMicrosoft $path) { continue }
        $start = (Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $d.Name) -Name Start -ErrorAction SilentlyContinue).Start
        $estado = 'Activo'
        if ($start -eq 4) { $estado = 'Desactivado' } elseif ($d.State -eq 'Running') { $estado = 'Activo (en marcha)' }
        New-AutoEntry -Tipo 'Driver' -Nombre ("$($d.DisplayName) [$($d.Name)]") -Comando $d.PathName -Ruta $path `
            -Origen ('Controlador (driver) · inicio: ' + (ConvertTo-StartText $start)) -Estado $estado `
            -Data @{ Kind = 'Driver'; ServiceName = $d.Name } -Acciones @('Desactivar') -SkipIfMicrosoftNormal
    }
}

function Get-WmiEntries {
    foreach ($cls in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer')) {
        foreach ($w in (Get-CimInstance -Namespace 'root/subscription' -ClassName $cls -ErrorAction SilentlyContinue)) {
            if ($cls -eq 'CommandLineEventConsumer') {
                $cmd = "$($w.CommandLineTemplate)"
                if (-not $cmd) { $cmd = "$($w.ExecutablePath)" }
                $path = Resolve-CommandPath $cmd
            } else {
                $cmd = "[$($w.ScriptingEngine)] $($w.ScriptText)"
                $path = $null
            }
            New-AutoEntry -Tipo 'WMI' -Nombre $w.Name -Comando $cmd -Ruta $path -Origen ('Suscripción WMI (' + $cls + ')') -Estado 'Activo' `
                -Data @{ Kind = 'Wmi'; Name = $w.Name; Class = $cls } -Acciones @('Eliminar') `
                -ExtraMotivos @(@{ Nivel = 'Medio'; Texto = 'Usa una suscripción WMI para ejecutarse. Casi ningún programa doméstico lo hace; es una técnica de malware avanzado.' })
        }
    }
}

function Get-AutostartEntries([scriptblock]$Progress) {
    $all = @()
    & $Progress 'Leyendo el registro (Run)...'
    $all += @(Get-RunKeyEntries)
    & $Progress 'Leyendo la carpeta Inicio...'
    $all += @(Get-StartupFolderEntries)
    & $Progress 'Leyendo las tareas programadas (puede tardar un poco)...'
    $all += @(Get-TaskEntries)
    & $Progress 'Leyendo los servicios...'
    $all += @(Get-ServiceEntries)
    & $Progress 'Leyendo los drivers...'
    $all += @(Get-DriverEntries)
    & $Progress 'Buscando suscripciones WMI...'
    $all += @(Get-WmiEntries)
    return @($all | Where-Object { $_ })
}

function Set-ApprovedState([string]$ApprovedKey, [string]$Name, [bool]$Enable, [string]$Descripcion) {
    if ($Enable) { $bytes = [byte[]](2,0,0,0,0,0,0,0,0,0,0,0) }
    else         { $bytes = [byte[]](@(3,0,0,0) + [BitConverter]::GetBytes([DateTime]::Now.ToFileTime())) }
    Set-RegValueLogged 'Inicio automático' $Descripcion $ApprovedKey $Name $bytes 'Binary'
}

function Invoke-AutoAction($Entry, [string]$Action) {
    $d = $Entry.Data
    $name = $Entry.Nombre
    switch ($d.Kind) {
        'Run' {
            if ($Action -eq 'Eliminar') { Remove-RegValueLogged 'Inicio automático' "Eliminado del inicio (registro): $name" $d.Key $d.ValueName }
            else { Set-ApprovedState $d.Approved $d.ValueName ($Action -eq 'Activar') ("$Action (registro): $name") }
        }
        'Startup' {
            if ($Action -eq 'Eliminar') {
                $dest = Join-Path $script:BackupDir ('Inicio-' + (Get-Timestamp))
                New-Item -ItemType Directory -Path $dest -Force | Out-Null
                $copia = Join-Path $dest ([IO.Path]::GetFileName($d.File))
                Move-Item -LiteralPath $d.File -Destination $copia -Force -ErrorAction Stop
                Add-ChangeLog 'Inicio automático' "Eliminado de la carpeta Inicio: $name" 'Archivo' @{ Origen = $d.File; Copia = $copia }
            } else { Set-ApprovedState $d.Approved $d.ValueName ($Action -eq 'Activar') ("$Action (carpeta Inicio): $name") }
        }
        'Task' {
            if ($Action -eq 'Eliminar') {
                $xml = Export-ScheduledTask -TaskName $d.TaskName -TaskPath $d.TaskPath -ErrorAction Stop
                $file = Join-Path $script:BackupDir ('Tarea-' + (Get-Timestamp) + '-' + ($d.TaskName -replace '[^\w\-]', '_') + '.xml')
                [IO.File]::WriteAllText($file, $xml, [Text.Encoding]::Unicode)
                Unregister-ScheduledTask -TaskName $d.TaskName -TaskPath $d.TaskPath -Confirm:$false -ErrorAction Stop
                Add-ChangeLog 'Inicio automático' "Tarea programada eliminada: $name" 'TareaEliminada' @{ TaskName = $d.TaskName; TaskPath = $d.TaskPath; Xml = $file }
            } elseif ($Action -eq 'Desactivar') {
                Disable-ScheduledTask -TaskName $d.TaskName -TaskPath $d.TaskPath -ErrorAction Stop | Out-Null
                Add-ChangeLog 'Inicio automático' "Tarea programada desactivada: $name" 'TareaEstado' @{ TaskName = $d.TaskName; TaskPath = $d.TaskPath; EstabaActiva = $true }
            } else {
                Enable-ScheduledTask -TaskName $d.TaskName -TaskPath $d.TaskPath -ErrorAction Stop | Out-Null
                Add-ChangeLog 'Inicio automático' "Tarea programada reactivada: $name" 'TareaEstado' @{ TaskName = $d.TaskName; TaskPath = $d.TaskPath; EstabaActiva = $false }
            }
        }
        { $_ -eq 'Service' -or $_ -eq 'Driver' } {
            $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $d.ServiceName
            if ($Action -eq 'Eliminar') {
                $file = Join-Path $script:BackupDir ('Servicio-' + (Get-Timestamp) + '-' + ($d.ServiceName -replace '[^\w\-]', '_') + '.reg')
                & reg.exe export ('HKLM\SYSTEM\CurrentControlSet\Services\' + $d.ServiceName) $file /y 2>&1 | Out-Null
                Stop-Service -Name $d.ServiceName -Force -ErrorAction SilentlyContinue
                $out = & sc.exe delete $d.ServiceName 2>&1
                if ($LASTEXITCODE -ne 0) { throw "No se pudo eliminar el servicio: $out" }
                Add-ChangeLog 'Inicio automático' "Servicio eliminado: $name (se restaura del todo al reiniciar)" 'ServicioEliminado' @{ Name = $d.ServiceName; RegFile = $file }
            } elseif ($Action -eq 'Desactivar') {
                Set-RegValueLogged 'Inicio automático' "Desactivado ($($Entry.Tipo)): $name" $key 'Start' 4 'DWord'
                if ($d.Kind -eq 'Service') { Stop-Service -Name $d.ServiceName -Force -ErrorAction SilentlyContinue }
            } else {
                Set-RegValueLogged 'Inicio automático' "Reactivado en modo manual ($($Entry.Tipo)): $name" $key 'Start' 3 'DWord'
            }
        }
        'Wmi' {
            $file = Join-Path $script:BackupDir ('WMI-' + (Get-Timestamp) + '.txt')
            $consumer = Get-CimInstance -Namespace 'root/subscription' -ClassName $d.Class -ErrorAction Stop | Where-Object { $_.Name -eq $d.Name }
            ($consumer | Format-List * | Out-String) | Set-Content -LiteralPath $file -Encoding UTF8
            Get-CimInstance -Namespace 'root/subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue |
                Where-Object { $_.Consumer -and $_.Consumer.Name -eq $d.Name } | Remove-CimInstance -ErrorAction SilentlyContinue
            $consumer | Remove-CimInstance -ErrorAction Stop
            Add-ChangeLog 'Inicio automático' "Suscripción WMI eliminada: $name (copia en texto: $file)" 'NoReversible' @{ Copia = $file }
        }
    }
}

# ----------------------------------------------------------------------------------------------
#  Módulo: Procesos
# ----------------------------------------------------------------------------------------------
function Get-ProcessScan([int]$Seconds = 5) {
    $t0 = @{}
    foreach ($p in (Get-Process)) { try { $t0[$p.Id] = $p.TotalProcessorTime.TotalMilliseconds } catch { } }
    Start-Sleep -Seconds $Seconds
    $cpuCount = [Environment]::ProcessorCount
    $cim = @{}
    foreach ($w in (Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)) { $cim[[int]$w.ProcessId] = $w }
    $list = @()
    foreach ($p in (Get-Process)) {
        if ($p.Id -le 4 -or $p.Id -eq $PID) { continue }
        $cpu = 0.0
        try { if ($t0.ContainsKey($p.Id)) { $cpu = [math]::Round(($p.TotalProcessorTime.TotalMilliseconds - $t0[$p.Id]) / ($Seconds * 1000) / $cpuCount * 100, 1) } } catch { }
        $path = $null; $cmd = ''
        if ($cim.ContainsKey($p.Id)) { $path = $cim[$p.Id].ExecutablePath; $cmd = "$($cim[$p.Id].CommandLine)" }
        if (-not $path) { try { $path = $p.Path } catch { } }
        if ($path) {
            if (Test-QuickMicrosoft $path) { $sig = [pscustomobject]@{ Estado = 'Firmado'; Editor = 'Microsoft'; EsMicrosoft = $true; Existe = $true } }
            else { $sig = Get-FileSignatureInfo $path }
            $risk = Get-RiskAssessment -Path $path -Command $cmd -Sig $sig -IsProcess
        } else {
            $sig  = [pscustomobject]@{ Estado = 'Protegido por Windows'; Editor = ''; EsMicrosoft = $false; Existe = $false }
            $risk = [pscustomobject]@{ Nivel = 'Normal'; Motivos = @() }
        }
        $ram = 0
        try { $ram = [math]::Round($p.WorkingSet64 / 1MB) } catch { }
        $list += [pscustomobject]@{
            Id = [string]$p.Id; Proceso = $p.ProcessName; ProcId = $p.Id; CPU = $cpu; RAM = $ram
            Firma = $sig.Estado; Editor = $sig.Editor; Ruta = "$path"; Comando = $cmd; Existe = $sig.Existe
            Riesgo = $risk.Nivel; Motivos = $risk.Motivos
        }
    }
    return $list
}

# ----------------------------------------------------------------------------------------------
#  Módulo: Seguridad
# ----------------------------------------------------------------------------------------------
function Get-HostsAnalysis([string[]]$Lines) {
    # Clasifica las líneas del archivo hosts: bloqueos (inofensivos), redirecciones a la red local y
    # redirecciones a otros servidores o bloqueos de webs de seguridad (peligrosos).
    $secPattern = '(?i)(windowsupdate\.|update\.microsoft\.com|wdcp|smartscreen|definitionupdates|\.malwarebytes\.|kaspersky|\.eset\.|avast|\.avg\.com|bitdefender|norton|mcafee|sophos|virustotal|trendmicro|f-secure|emsisoft|hitmanpro|avira)'
    $r = [pscustomobject]@{ Total = 0; Bloqueos = 0; Adobe = 0; RedirLocal = @(); RedirExterna = @(); Seguridad = @() }
    foreach ($raw in $Lines) {
        $l = "$raw"
        $i = $l.IndexOf('#'); if ($i -ge 0) { $l = $l.Substring(0, $i) }
        $l = $l.Trim()
        if (-not $l) { continue }
        $tok = @($l -split '\s+' | Where-Object { $_ })
        if ($tok.Count -lt 2) { continue }
        $ip = $tok[0].ToLowerInvariant()
        $names = @($tok[1..($tok.Count - 1)])
        if ($names.Count -eq 1 -and $names[0] -eq 'localhost' -and $ip -match '^(127\.0\.0\.1|::1)$') { continue }
        $r.Total++
        $isBlock = $ip -match '^(0\.0\.0\.0|127\.\d+\.\d+\.\d+|::1?|0:0:0:0:0:0:0:[01])$'
        if ($isBlock) {
            $r.Bloqueos++
            if (($names -join ' ') -match '(?i)adobe') { $r.Adobe++ }
            foreach ($n in $names) { if ($n -match $secPattern) { $r.Seguridad += "$n bloqueada" } }
        } elseif ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|fd)') {
            $r.RedirLocal += "$($names -join ' ') -> $ip"
        } else {
            $r.RedirExterna += "$($names -join ' ') -> $ip"
        }
    }
    return $r
}

function New-Check($Id, $Nombre, $Estado, $Detalle, $Explicacion, $AccionTexto = '', $Datos = $null) {
    return [pscustomobject]@{ Id = $Id; Nombre = $Nombre; Estado = $Estado; Detalle = $Detalle; Explicacion = $Explicacion; AccionTexto = $AccionTexto; Datos = $Datos }
}

function Get-SecurityChecks {
    $list = @()
    $mp = $null;   try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
    $pref = $null; try { $pref = Get-MpPreference -ErrorAction Stop } catch { }
    $avs = @()
    try { $avs = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { $_.displayName }) } catch { }
    $others = @($avs | Where-Object { $_ -and $_ -notmatch 'Defender' })

    # 1. Antivirus
    $exp = 'El antivirus vigila en tiempo real lo que se descarga y ejecuta. Windows trae Microsoft Defender, que es suficiente para un uso doméstico. Si instalas otro antivirus, Defender se apaga solo para no chocar con él.'
    if ($mp -and $mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled) {
        $list += New-Check 'av' 'Antivirus' 'Correcto' 'Microsoft Defender está activo, con protección en tiempo real.' $exp 'Abrir Seguridad de Windows'
    } elseif ($others.Count -gt 0) {
        $list += New-Check 'av' 'Antivirus' 'Info' ('El antivirus activo es: ' + ($others -join ', ') + '. Defender está en pausa porque hay otro antivirus.') ($exp + ' Si ya no quieres ese antivirus, desinstálalo y Defender volverá a activarse solo.') 'Abrir Seguridad de Windows'
    } else {
        $list += New-Check 'av' 'Antivirus' 'Problema' 'No hay ningún antivirus activo con protección en tiempo real.' ($exp + ' Algunos malware lo apagan para que no los detecte. Revisa también la comprobación de "Bloqueos del sistema".') 'Abrir Seguridad de Windows'
    }

    # 2. Exclusiones
    $items = @()
    if ($pref) {
        foreach ($v in @($pref.ExclusionPath))      { if ($v -and $v -notlike 'N/A*') { $items += [pscustomobject]@{ Clase = 'Path';      Valor = $v; Texto = "Carpeta o archivo: $v" } } }
        foreach ($v in @($pref.ExclusionProcess))   { if ($v -and $v -notlike 'N/A*') { $items += [pscustomobject]@{ Clase = 'Process';   Valor = $v; Texto = "Programa: $v" } } }
        foreach ($v in @($pref.ExclusionExtension)) { if ($v -and $v -notlike 'N/A*') { $items += [pscustomobject]@{ Clase = 'Extension'; Valor = $v; Texto = "Tipo de archivo: $v" } } }
    }
    $exp = 'Una exclusión es algo que el antivirus tiene prohibido revisar. Se usan a veces para que un juego cargue más rápido, pero el malware las añade para que el antivirus no lo vea. Un caso típico: algunos mineros de criptomonedas excluyen la carpeta C:\Windows entera para esconderse dentro.'
    if ($items.Count -eq 0) {
        $list += New-Check 'excl' 'Exclusiones del antivirus' 'Correcto' 'No hay ninguna exclusión.' $exp
    } else {
        $broad = @($items | Where-Object { $_.Valor -match '^(?i)[a-z]:\\?$|^(?i)[a-z]:\\windows\\?$|^(?i)[a-z]:\\users\\?$|(?i)\\temp\\?$|^(?i)\.?(exe|dll|ps1|bat|cmd|vbs|js|scr)$|(?i)xmrig|(?i)\\appdata\\?$|(?i)\\programdata\\?$' })
        $estado = 'Atención'
        if ($broad.Count -gt 0) { $estado = 'Problema' }
        $list += New-Check 'excl' 'Exclusiones del antivirus' $estado ("Hay $($items.Count) exclusión(es): " + (($items | ForEach-Object { $_.Texto }) -join ' | ')) ($exp + ' Si no las has puesto tú a propósito, quítalas.') 'Revisar y quitar exclusiones' $items
    }

    # 3. Bloqueos del sistema (políticas)
    $polDefs = @(
        @{ K = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender';                         N = 'DisableAntiSpyware';         T = 'Defender desactivado por política' },
        @{ K = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender';                         N = 'DisableAntiVirus';           T = 'Antivirus desactivado por política' },
        @{ K = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection';    N = 'DisableRealtimeMonitoring';  T = 'Protección en tiempo real desactivada por política' },
        @{ K = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection';    N = 'DisableBehaviorMonitoring';  T = 'Vigilancia de comportamiento desactivada por política' },
        @{ K = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection';    N = 'DisableOnAccessProtection';  T = 'Análisis al abrir archivos desactivado por política' },
        @{ K = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection';    N = 'DisableIOAVProtection';      T = 'Análisis de descargas desactivado por política' },
        @{ K = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System';            N = 'DisableTaskMgr';             T = 'Administrador de tareas bloqueado (usuario)' },
        @{ K = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';            N = 'DisableTaskMgr';             T = 'Administrador de tareas bloqueado (equipo)' },
        @{ K = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System';            N = 'DisableRegistryTools';       T = 'Editor del registro bloqueado' },
        @{ K = 'HKCU:\Software\Policies\Microsoft\Windows\System';                           N = 'DisableCMD';                 T = 'Símbolo del sistema bloqueado' }
    )
    $found = @()
    foreach ($p in $polDefs) {
        $v = $null
        try { $v = (Get-ItemProperty -LiteralPath $p.K -Name $p.N -ErrorAction Stop).($p.N) } catch { }
        if ($null -ne $v -and "$v" -ne '0') { $found += [pscustomobject]@{ Key = $p.K; Name = $p.N; Texto = $p.T } }
    }
    $ifeoKeys = @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
                  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')
    foreach ($ik in $ifeoKeys) {
        foreach ($sk in (Get-ChildItem -LiteralPath $ik -ErrorAction SilentlyContinue)) {
            $dbg = $sk.GetValue('Debugger')
            if ($dbg) { $found += [pscustomobject]@{ Key = $sk.PSPath; Name = 'Debugger'; Texto = "Al abrir $($sk.PSChildName) se ejecuta en su lugar: $dbg" } }
        }
    }
    $exp = 'Son ajustes que impiden usar herramientas de Windows (antivirus, Administrador de tareas, editor del registro...) o que cambian un programa por otro al abrirlo. El malware los usa para que no puedas detectarlo ni quitarlo. Excepción: si instalaste Process Explorer como sustituto del Administrador de tareas, aparecerá aquí y es normal.'
    if ($found.Count -eq 0) {
        $list += New-Check 'pol' 'Bloqueos del sistema' 'Correcto' 'No hay bloqueos ni programas sustituidos.' $exp
    } else {
        $list += New-Check 'pol' 'Bloqueos del sistema' 'Problema' (($found | ForEach-Object { $_.Texto }) -join ' | ') $exp 'Quitar estos bloqueos' $found
    }

    # 4. Winlogon (lo que se carga al iniciar sesión)
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $shell = $null; $userinit = $null
    try { $wlp = Get-ItemProperty -LiteralPath $wl -ErrorAction Stop; $shell = "$($wlp.Shell)"; $userinit = "$($wlp.Userinit)" } catch { }
    $exp = 'Al iniciar sesión, Windows abre el escritorio (explorer.exe) y el programa userinit.exe. Algunos malware añaden aquí su propio programa para arrancar antes que nada.'
    $okShell = ($shell -match '^\s*explorer\.exe\s*$')
    $okUserinit = ($userinit -match '^(?i)\s*[a-z]:\\windows\\system32\\userinit\.exe\s*,?\s*$')
    if ($okShell -and $okUserinit) {
        $list += New-Check 'winlogon' 'Inicio de sesión (Winlogon)' 'Correcto' 'Los valores son los originales de Windows.' $exp
    } else {
        $list += New-Check 'winlogon' 'Inicio de sesión (Winlogon)' 'Problema' "Shell = '$shell' · Userinit = '$userinit'" ($exp + ' Los valores correctos son "explorer.exe" y "C:\Windows\system32\userinit.exe,".') 'Restaurar los valores de Windows'
    }

    # 5. Firmas del antivirus
    $exp = 'Las firmas son la lista de amenazas conocidas que usa el antivirus. Se actualizan solas varias veces al día; si llevan días sin actualizarse, el antivirus no reconoce el malware nuevo.'
    if ($mp) {
        $age = $mp.AntivirusSignatureAge
        if ($age -le 2) { $list += New-Check 'firmas' 'Firmas del antivirus' 'Correcto' "Actualizadas (hace $age día(s))." $exp 'Actualizar ahora' }
        else { $list += New-Check 'firmas' 'Firmas del antivirus' 'Atención' "Llevan $age días sin actualizarse." $exp 'Actualizar ahora' }

        # 6. Análisis
        $exp = 'Un análisis revisa los archivos del disco en busca de amenazas. El rápido tarda unos minutos y revisa las zonas donde suele esconderse el malware.'
        $q = $mp.QuickScanAge; $f = $mp.FullScanAge
        $qt = 'nunca'; if ($q -lt 10000) { $qt = "hace $q día(s)" }
        $ft = 'nunca'; if ($f -lt 10000) { $ft = "hace $f día(s)" }
        $st = 'Correcto'; if ($q -gt 14 -and $f -gt 14) { $st = 'Atención' }
        $list += New-Check 'scan' 'Análisis del antivirus' $st "Último análisis rápido: $qt · último análisis completo: $ft." $exp 'Lanzar análisis rápido'

        # 7. Protección contra alteraciones
        $exp = 'Impide que otros programas (incluido el malware) cambien la configuración de Defender. Debería estar activada.'
        if ($mp.IsTamperProtected) { $list += New-Check 'tamper' 'Protección contra alteraciones' 'Correcto' 'Activada.' $exp }
        else { $list += New-Check 'tamper' 'Protección contra alteraciones' 'Atención' 'Desactivada.' ($exp + ' Se activa a mano en Seguridad de Windows > Protección antivirus > Administrar la configuración.') 'Abrir ese ajuste' }
    }

    # 8. Control de cuentas (UAC)
    $lua = $null
    try { $lua = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction Stop).EnableLUA } catch { }
    $exp = 'El Control de cuentas de usuario es la ventana que pregunta "¿Quieres permitir que esta aplicación haga cambios?". Evita que un programa obtenga permisos de administrador sin que lo sepas.'
    if ($lua -eq 0) { $list += New-Check 'uac' 'Control de cuentas (UAC)' 'Problema' 'Está desactivado.' $exp 'Activarlo (requiere reiniciar)' }
    else { $list += New-Check 'uac' 'Control de cuentas (UAC)' 'Correcto' 'Activado.' $exp }

    # 9. Firewall
    $exp = 'El firewall bloquea conexiones no deseadas desde internet. Debe estar activado en todos los perfiles (dominio, privado y público).'
    try {
        $off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { "$($_.Enabled)" -ne 'True' } | ForEach-Object { $_.Name })
        if ($off.Count -eq 0) { $list += New-Check 'fw' 'Firewall de Windows' 'Correcto' 'Activado en todos los perfiles.' $exp }
        else { $list += New-Check 'fw' 'Firewall de Windows' 'Problema' ('Desactivado en: ' + ($off -join ', ')) $exp 'Activarlo' $off }
    } catch { }

    # 10. Archivo hosts
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $exp = 'El archivo hosts decide a qué servidor va cada dirección web antes de preguntar a internet. Una línea puede hacer dos cosas: BLOQUEAR una web (la manda a 0.0.0.0 o 127.0.0.1, es decir, a ninguna parte) o REDIRIGIRLA a otro servidor. Bloquear lo usan programas legítimos (contra publicidad o telemetría). Redirigir es lo peligroso: el malware lo usa para mandarte a páginas falsas de tu banco o de tus cuentas, o para impedir que el antivirus se actualice.'
    try {
        $lines = @(Get-Content -LiteralPath $hostsPath -ErrorAction Stop)
        $h = Get-HostsAnalysis $lines
        if ($h.Total -eq 0) {
            $list += New-Check 'hosts' 'Archivo hosts' 'Correcto' 'Sin modificaciones.' $exp
        } else {
            $parts = @()
            if ($h.Bloqueos -gt 0) {
                $b = "$($h.Bloqueos) web(s) bloqueada(s)"
                if ($h.Adobe -gt 0) { $b += " ($($h.Adobe) de Adobe)" }
                $parts += $b
            }
            if ($h.RedirLocal.Count -gt 0) { $parts += "$($h.RedirLocal.Count) dirigida(s) a equipos de tu red local" }
            if ($h.RedirExterna.Count -gt 0) { $parts += "$($h.RedirExterna.Count) REDIRIGIDA(S) a otro servidor" }
            if ($h.Seguridad.Count -gt 0) { $parts += "$($h.Seguridad.Count) web(s) de seguridad o actualizaciones bloqueada(s)" }
            $detalle = $parts -join ' · '
            $extra = ''
            if ($h.RedirExterna.Count -gt 0 -or $h.Seguridad.Count -gt 0) {
                $estado = 'Problema'
                $ej = @($h.RedirExterna + $h.Seguridad | Select-Object -First 4)
                $detalle += ': ' + ($ej -join ' | ')
                $extra = ' Aquí hay líneas que redirigen webs a otro servidor o que bloquean webs de antivirus o de Windows Update. Si no las has puesto tú (o un programa que reconozcas), bórralas: abre el archivo con el botón de la derecha, borra esas líneas y guarda.'
            } else {
                $estado = 'Atención'
                if ($h.RedirLocal.Count -gt 0) { $detalle += ': ' + ((@($h.RedirLocal) | Select-Object -First 3) -join ' | ') }
                $extra = ' Aquí solo hay bloqueos (y, si acaso, nombres de equipos de tu propia red), así que no te redirige a ninguna web falsa.'
                if ($h.Adobe -gt 0) { $extra += ' Los bloqueos de Adobe suelen venir de herramientas para usar Adobe sin licencia, que cortan su comprobación de activación. El bloqueo en sí no es dañino, pero ese tipo de herramientas son una vía habitual de entrada de malware: si no te suena, revisa el PC con un análisis completo.' }
            }
            $list += New-Check 'hosts' 'Archivo hosts' $estado $detalle ($exp + $extra) 'Abrir el archivo'
        }
    } catch { }

    # 11. Proxy
    $is = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $exp = 'Un proxy hace que tu conexión a internet pase por otro ordenador. En casa no suele hacer falta; el malware lo configura para espiar o redirigir tu navegación.'
    try {
        $ip = Get-ItemProperty -LiteralPath $is -ErrorAction Stop
        $pe = ($ip.ProxyEnable -eq 1)
        $pac = "$($ip.AutoConfigURL)"
        if (-not $pe -and -not $pac) { $list += New-Check 'proxy' 'Proxy de internet' 'Correcto' 'No hay proxy configurado.' $exp }
        else {
            $det = @(); if ($pe) { $det += "Proxy: $($ip.ProxyServer)" }; if ($pac) { $det += "Script de configuración: $pac" }
            $list += New-Check 'proxy' 'Proxy de internet' 'Atención' ($det -join ' | ') $exp 'Desactivar el proxy'
        }
    } catch { }

    # 12. Secure Boot
    $exp = 'El arranque seguro impide que se cargue software no autorizado antes que Windows. Lo exigen varios juegos con antitrampas (Battlefield 6, Call of Duty, Valorant en Windows 11). Se activa en la BIOS.'
    $sb = $null; try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop } catch { $sb = $null }
    if ($sb -eq $true) { $list += New-Check 'sb' 'Arranque seguro (Secure Boot)' 'Correcto' 'Activado.' $exp }
    elseif ($sb -eq $false) { $list += New-Check 'sb' 'Arranque seguro (Secure Boot)' 'Atención' 'El PC arranca en modo UEFI, pero el arranque seguro está desactivado.' $exp 'Cómo activarlo' }
    else { $list += New-Check 'sb' 'Arranque seguro (Secure Boot)' 'Atención' 'El PC arranca en modo antiguo (BIOS/CSM) o no se pudo comprobar.' $exp 'Cómo activarlo' }

    # 13. TPM
    $exp = 'El TPM es un chip de seguridad (en los Ryzen va dentro del procesador y se llama fTPM). Lo necesitan Windows 11 y algunos antitrampas. Se activa en la BIOS.'
    try {
        $tpm = Get-Tpm -ErrorAction Stop
        if ($tpm.TpmPresent -and $tpm.TpmReady) { $list += New-Check 'tpm' 'Chip de seguridad (TPM)' 'Correcto' 'Presente y listo.' $exp }
        else { $list += New-Check 'tpm' 'Chip de seguridad (TPM)' 'Atención' 'No está activado o no está listo.' $exp 'Cómo activarlo' }
    } catch { $list += New-Check 'tpm' 'Chip de seguridad (TPM)' 'Atención' 'No se pudo comprobar.' $exp 'Cómo activarlo' }

    return $list
}

function Get-StateOrder([string]$Estado) {
    switch ($Estado) { 'Problema' { 0 } 'Atención' { 1 } 'Info' { 2 } default { 3 } }
}

# ----------------------------------------------------------------------------------------------
#  Interfaz gráfica
# ----------------------------------------------------------------------------------------------
$script:Xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="RigWarden" Height="800" Width="1220" MinHeight="620" MinWidth="980"
        WindowStartupLocation="CenterScreen" Background="#F4F6F9" FontFamily="Segoe UI" FontSize="13">
  <Window.Resources>
    <Style TargetType="Button">
      <Setter Property="Padding" Value="12,6"/>
      <Setter Property="Margin" Value="0,0,8,8"/>
      <Setter Property="Background" Value="#FFFFFF"/>
      <Setter Property="BorderBrush" Value="#B8C4D0"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="ToolTipService.ShowOnDisabled" Value="True"/>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="#1F4E79"/>
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="BorderBrush" Value="#1F4E79"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
    </Style>
    <Style x:Key="Danger" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Foreground" Value="#A4262C"/>
      <Setter Property="BorderBrush" Value="#D9A0A3"/>
    </Style>
    <Style TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/>
      <Setter Property="IsReadOnly" Value="True"/>
      <Setter Property="SelectionMode" Value="Single"/>
      <Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/>
      <Setter Property="HorizontalGridLinesBrush" Value="#E3E8ED"/>
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#C9D3DD"/>
      <Setter Property="RowHeaderWidth" Value="0"/>
    </Style>
    <Style x:Key="RiskRow" TargetType="DataGridRow">
      <Style.Triggers>
        <DataTrigger Binding="{Binding Riesgo}" Value="Sospechoso"><Setter Property="Background" Value="#FFE3E3"/></DataTrigger>
        <DataTrigger Binding="{Binding Riesgo}" Value="Revisar"><Setter Property="Background" Value="#FFF4D6"/></DataTrigger>
        <DataTrigger Binding="{Binding Riesgo}" Value="Resto"><Setter Property="Background" Value="#EFEFEF"/></DataTrigger>
        <DataTrigger Binding="{Binding Estado}" Value="Desactivado"><Setter Property="Foreground" Value="#888888"/></DataTrigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="StateRow" TargetType="DataGridRow">
      <Style.Triggers>
        <DataTrigger Binding="{Binding Estado}" Value="Problema"><Setter Property="Background" Value="#FFE3E3"/></DataTrigger>
        <DataTrigger Binding="{Binding Estado}" Value="Atención"><Setter Property="Background" Value="#FFF4D6"/></DataTrigger>
        <DataTrigger Binding="{Binding Estado}" Value="Correcto"><Setter Property="Background" Value="#E8F5EC"/></DataTrigger>
        <DataTrigger Binding="{Binding Estado}" Value="Info"><Setter Property="Background" Value="#EAF1FB"/></DataTrigger>
        <DataTrigger Binding="{Binding Estado}" Value="Deshecho"><Setter Property="Foreground" Value="#888888"/></DataTrigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="Detail" TargetType="Border">
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#C9D3DD"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="12"/>
      <Setter Property="Margin" Value="0,10,0,0"/>
    </Style>
    <Style x:Key="Intro" TargetType="TextBlock">
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="Margin" Value="0,0,0,10"/>
      <Setter Property="Foreground" Value="#333333"/>
    </Style>
  </Window.Resources>

  <DockPanel>
    <Border DockPanel.Dock="Top" Background="#1F4E79" Padding="18,12">
      <StackPanel>
        <TextBlock x:Name="TxtTitle" Foreground="White" FontSize="20" FontWeight="SemiBold"/>
        <TextBlock x:Name="TxtSubtitle" Foreground="#D6E4F0"/>
      </StackPanel>
    </Border>
    <Border DockPanel.Dock="Bottom" Background="#E9EEF3" Padding="12,6">
      <TextBlock x:Name="TxtStatus"/>
    </Border>

    <TabControl x:Name="Tabs" Margin="10">

      <TabItem Header="  Inicio automático  ">
        <Grid Margin="12">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <TextBlock x:Name="TxtAutoIntro" Grid.Row="0" Style="{StaticResource Intro}"/>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnAutoScan" Style="{StaticResource Primary}" Content="Analizar"/>
            <CheckBox x:Name="ChkAutoRisk" Content="Mostrar solo lo que conviene revisar" Margin="8,6,16,8" IsChecked="True"/>
            <CheckBox x:Name="ChkAutoHideReviewed" Content="Ocultar lo que ya he revisado" Margin="0,6,16,8"/>
            <TextBlock Text="Buscar:" Margin="0,6,6,8"/>
            <TextBox x:Name="TxtAutoSearch" Width="220" Margin="0,3,0,8" Padding="3"/>
          </WrapPanel>
          <DataGrid x:Name="GridAuto" Grid.Row="2" RowStyle="{StaticResource RiskRow}">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Riesgo" Binding="{Binding Riesgo}" Width="95"/>
              <DataGridTextColumn Header="Tipo" Binding="{Binding Tipo}" Width="125"/>
              <DataGridTextColumn Header="Nombre" Binding="{Binding Nombre}" Width="250"/>
              <DataGridTextColumn Header="Estado" Binding="{Binding Estado}" Width="120"/>
              <DataGridTextColumn Header="Fabricante (firma)" Binding="{Binding Editor}" Width="170"/>
              <DataGridTextColumn Header="Firma" Binding="{Binding Firma}" Width="110"/>
              <DataGridTextColumn Header="Revisado" Binding="{Binding Revisado}" Width="70"/>
              <DataGridTextColumn Header="Archivo" Binding="{Binding Ruta}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
          <Border Grid.Row="3" Style="{StaticResource Detail}">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="300"/></Grid.ColumnDefinitions>
              <ScrollViewer Grid.Column="0" MaxHeight="210" VerticalScrollBarVisibility="Auto" Margin="0,0,12,0">
                <TextBlock x:Name="TxtAutoDetail" TextWrapping="Wrap"/>
              </ScrollViewer>
              <WrapPanel Grid.Column="1" VerticalAlignment="Top">
                <Button x:Name="BtnAutoKeep" Content="Mantener (lo reconozco)" ToolTip="Lo marca como revisado. No cambia nada en el PC."/>
                <Button x:Name="BtnAutoDisable" Content="Desactivar" ToolTip="Deja de arrancar solo, pero no se borra nada. Se puede deshacer."/>
                <Button x:Name="BtnAutoEnable" Content="Reactivar" ToolTip="Vuelve a activarlo."/>
                <Button x:Name="BtnAutoDelete" Style="{StaticResource Danger}" Content="Eliminar" ToolTip="Lo borra, guardando una copia para poder restaurarlo."/>
                <Button x:Name="BtnAutoOpen" Content="Abrir ubicación" ToolTip="Abre la carpeta donde está el archivo."/>
                <Button x:Name="BtnAutoSearch" Content="Buscar en internet" ToolTip="Busca qué es este programa."/>
                <Button x:Name="BtnAutoVT" Content="Comprobar en VirusTotal" ToolTip="Abre VirusTotal con la huella del archivo (no se sube el archivo)."/>
              </WrapPanel>
            </Grid>
          </Border>
        </Grid>
      </TabItem>

      <TabItem Header="  Procesos  ">
        <Grid Margin="12">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <TextBlock x:Name="TxtProcIntro" Grid.Row="0" Style="{StaticResource Intro}"/>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnProcScan" Style="{StaticResource Primary}" Content="Analizar procesos (5 segundos)"/>
            <CheckBox x:Name="ChkProcRisk" Content="Mostrar solo lo que conviene revisar" Margin="8,6,16,8"/>
          </WrapPanel>
          <DataGrid x:Name="GridProc" Grid.Row="2" RowStyle="{StaticResource RiskRow}">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Riesgo" Binding="{Binding Riesgo}" Width="95"/>
              <DataGridTextColumn Header="Proceso" Binding="{Binding Proceso}" Width="180"/>
              <DataGridTextColumn Header="PID" Binding="{Binding ProcId}" Width="65"/>
              <DataGridTextColumn Header="CPU %" Binding="{Binding CPU}" Width="70"/>
              <DataGridTextColumn Header="RAM (MB)" Binding="{Binding RAM}" Width="80"/>
              <DataGridTextColumn Header="Fabricante (firma)" Binding="{Binding Editor}" Width="190"/>
              <DataGridTextColumn Header="Firma" Binding="{Binding Firma}" Width="130"/>
              <DataGridTextColumn Header="Archivo" Binding="{Binding Ruta}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
          <Border Grid.Row="3" Style="{StaticResource Detail}">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="300"/></Grid.ColumnDefinitions>
              <ScrollViewer Grid.Column="0" MaxHeight="200" VerticalScrollBarVisibility="Auto" Margin="0,0,12,0">
                <TextBlock x:Name="TxtProcDetail" TextWrapping="Wrap"/>
              </ScrollViewer>
              <WrapPanel Grid.Column="1" VerticalAlignment="Top">
                <Button x:Name="BtnProcKill" Style="{StaticResource Danger}" Content="Finalizar proceso" ToolTip="Cierra el programa a la fuerza. Si vuelve a aparecer, revisa la pestaña Inicio automático."/>
                <Button x:Name="BtnProcOpen" Content="Abrir ubicación"/>
                <Button x:Name="BtnProcSearch" Content="Buscar en internet"/>
                <Button x:Name="BtnProcVT" Content="Comprobar en VirusTotal" ToolTip="Abre VirusTotal con la huella del archivo (no se sube el archivo)."/>
              </WrapPanel>
            </Grid>
          </Border>
        </Grid>
      </TabItem>

      <TabItem Header="  Seguridad  ">
        <Grid Margin="12">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <TextBlock x:Name="TxtSecIntro" Grid.Row="0" Style="{StaticResource Intro}"/>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnSecScan" Style="{StaticResource Primary}" Content="Comprobar"/>
            <Button x:Name="BtnSecDefender" Content="Abrir Seguridad de Windows"/>
            <TextBlock x:Name="TxtSecSummary" Margin="8,6,0,8" FontWeight="SemiBold"/>
          </WrapPanel>
          <DataGrid x:Name="GridSec" Grid.Row="2" RowStyle="{StaticResource StateRow}">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Estado" Binding="{Binding Estado}" Width="95"/>
              <DataGridTextColumn Header="Comprobación" Binding="{Binding Nombre}" Width="230"/>
              <DataGridTextColumn Header="Resultado" Binding="{Binding Detalle}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
          <Border Grid.Row="3" Style="{StaticResource Detail}">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="300"/></Grid.ColumnDefinitions>
              <ScrollViewer Grid.Column="0" MaxHeight="200" VerticalScrollBarVisibility="Auto" Margin="0,0,12,0">
                <TextBlock x:Name="TxtSecDetail" TextWrapping="Wrap"/>
              </ScrollViewer>
              <WrapPanel Grid.Column="1" VerticalAlignment="Top">
                <Button x:Name="BtnSecFix" Style="{StaticResource Primary}" Content="Solucionar"/>
              </WrapPanel>
            </Grid>
          </Border>
        </Grid>
      </TabItem>

      <TabItem Header="  Limpieza  ">
        <Grid Margin="12">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <TextBlock x:Name="TxtCleanIntro" Grid.Row="0" Style="{StaticResource Intro}"/>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnCleanAuto" Style="{StaticResource Primary}" Content="Limpieza recomendada" ToolTip="Quita las apps preinstaladas recomendadas y aplica todos los ajustes recomendados de privacidad y anuncios."/>
            <Button x:Name="BtnCleanApply" Content="Aplicar seleccionados"/>
            <Button x:Name="BtnCleanRec" Content="Marcar los recomendados"/>
            <Button x:Name="BtnCleanRefresh" Content="Comprobar estado"/>
            <TextBlock x:Name="TxtCleanCount" Margin="8,6,0,8" FontWeight="SemiBold"/>
          </WrapPanel>
          <ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto">
            <StackPanel Margin="0,0,8,0">
              <TextBlock Text="Apps preinstaladas" FontSize="16" FontWeight="SemiBold" Foreground="#1F4E79" Margin="0,4,0,2"/>
              <TextBlock Text="Solo aparecen las que tienes instaladas. Las apps importantes (Microsoft Store, Xbox, Calculadora, Fotos, Seguridad de Windows...) nunca se tocan." TextWrapping="Wrap" Foreground="#555555" Margin="0,0,0,8"/>
              <StackPanel x:Name="PanelBloat"/>
              <TextBlock Text="Privacidad y anuncios" FontSize="16" FontWeight="SemiBold" Foreground="#1F4E79" Margin="0,10,0,2"/>
              <TextBlock Text="Ajustes de Windows para quitar publicidad y reducir los datos que se envían a Microsoft. No afectan a la seguridad ni a las actualizaciones." TextWrapping="Wrap" Foreground="#555555" Margin="0,0,0,8"/>
              <StackPanel x:Name="PanelPriv"/>
              <TextBlock Text="Liberar espacio" FontSize="16" FontWeight="SemiBold" Foreground="#1F4E79" Margin="0,10,0,6"/>
              <Border Style="{StaticResource Detail}" Margin="0,0,10,10">
                <StackPanel>
                  <TextBlock x:Name="TxtTempInfo" TextWrapping="Wrap" Text="Pulsa &quot;Calcular espacio&quot; para ver cuánto ocupan los archivos temporales que ya no hacen falta."/>
                  <WrapPanel Margin="0,8,0,0">
                    <Button x:Name="BtnTempScan" Content="Calcular espacio"/>
                    <Button x:Name="BtnTempClean" Content="Borrar archivos temporales" IsEnabled="False"/>
                  </WrapPanel>
                </StackPanel>
              </Border>
            </StackPanel>
          </ScrollViewer>
        </Grid>
      </TabItem>

      <TabItem Header="  Gaming  ">
        <Grid Margin="12">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <TextBlock x:Name="TxtGameIntro" Grid.Row="0" Style="{StaticResource Intro}"/>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnGameAuto" Style="{StaticResource Primary}" Content="Optimizar automáticamente" ToolTip="Activa de una vez todos los ajustes recomendados que todavía no tienes."/>
            <Button x:Name="BtnGameApply" Content="Aplicar seleccionados"/>
            <Button x:Name="BtnGameRec" Content="Marcar los recomendados"/>
            <Button x:Name="BtnGameRefresh" Content="Comprobar estado"/>
            <TextBlock x:Name="TxtGameCount" Margin="8,6,0,8" FontWeight="SemiBold"/>
          </WrapPanel>
          <ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto">
            <StackPanel Margin="0,0,8,0">
              <TextBlock Text="Estado del equipo" FontSize="16" FontWeight="SemiBold" Foreground="#1F4E79" Margin="0,4,0,6"/>
              <Border Style="{StaticResource Detail}" Margin="0,0,10,10">
                <TextBlock x:Name="TxtGameChecks" TextWrapping="Wrap"/>
              </Border>
              <TextBlock Text="Ajustes de Windows para jugar" FontSize="16" FontWeight="SemiBold" Foreground="#1F4E79" Margin="0,10,0,6"/>
              <StackPanel x:Name="PanelGame"/>
            </StackPanel>
          </ScrollViewer>
        </Grid>
      </TabItem>

      <TabItem Header="  Programas  ">
        <Grid Margin="12">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <TextBlock x:Name="TxtAppsIntro" Grid.Row="0" Style="{StaticResource Intro}"/>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnAppsInstall" Style="{StaticResource Primary}" Content="Instalar seleccionados"/>
            <Button x:Name="BtnAppsRecommended" Content="Marcar la selección recomendada" ToolTip="Marca una selección básica para un PC de juegos: Firefox, Steam, Epic, Discord, HWiNFO, VLC, 7-Zip y Bitwarden."/>
            <Button x:Name="BtnAppsClear" Content="Desmarcar todo"/>
            <Button x:Name="BtnAppsCheck" Content="Comprobar qué tengo instalado"/>
            <Button x:Name="BtnAppsUpgrade" Content="Actualizar todos mis programas"/>
            <TextBlock x:Name="TxtAppsCount" Margin="8,6,0,8" FontWeight="SemiBold"/>
          </WrapPanel>
          <ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto">
            <StackPanel x:Name="PanelApps" Margin="0,0,8,0"/>
          </ScrollViewer>
        </Grid>
      </TabItem>

      <TabItem Header="  Deshacer  ">
        <Grid Margin="12">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <TextBlock x:Name="TxtUndoIntro" Grid.Row="0" Style="{StaticResource Intro}"/>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnRestorePoint" Style="{StaticResource Primary}" Content="Crear punto de restauración"/>
            <Button x:Name="BtnOpenRstrui" Content="Abrir Restaurar sistema de Windows"/>
            <Button x:Name="BtnOpenBackups" Content="Abrir carpeta de copias"/>
          </WrapPanel>
          <DataGrid x:Name="GridUndo" Grid.Row="2" RowStyle="{StaticResource StateRow}">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Fecha" Binding="{Binding Fecha}" Width="145"/>
              <DataGridTextColumn Header="Módulo" Binding="{Binding Modulo}" Width="140"/>
              <DataGridTextColumn Header="Cambio" Binding="{Binding Descripcion}" Width="*"/>
              <DataGridTextColumn Header="Estado" Binding="{Binding Estado}" Width="120"/>
            </DataGrid.Columns>
          </DataGrid>
          <Border Grid.Row="3" Style="{StaticResource Detail}">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="300"/></Grid.ColumnDefinitions>
              <TextBlock x:Name="TxtUndoDetail" Grid.Column="0" TextWrapping="Wrap" Margin="0,0,12,0"/>
              <WrapPanel Grid.Column="1" VerticalAlignment="Top">
                <Button x:Name="BtnUndo" Style="{StaticResource Primary}" Content="Deshacer este cambio"/>
              </WrapPanel>
            </Grid>
          </Border>
        </Grid>
      </TabItem>

      <TabItem Header="  Ayuda  ">
        <ScrollViewer Margin="12" VerticalScrollBarVisibility="Auto">
          <TextBlock x:Name="TxtHelp" TextWrapping="Wrap" MaxWidth="900" HorizontalAlignment="Left"/>
        </ScrollViewer>
      </TabItem>

    </TabControl>
  </DockPanel>
</Window>
'@

# --- Textos de ayuda --------------------------------------------------------------------------
$script:TypeHelp = @{
    'Registro (Run)'   = 'Es una entrada del registro de Windows que abre un programa automáticamente al iniciar sesión. Es el sitio más habitual tanto para programas normales (Steam, Discord, el software del ratón...) como para malware.'
    'Carpeta Inicio'   = 'Es un archivo o acceso directo dentro de la carpeta Inicio de Windows. Todo lo que hay en esa carpeta se abre al iniciar sesión.'
    'Tarea programada' = 'Es una tarea del Programador de tareas: algo que Windows ejecuta solo al arrancar, al iniciar sesión o cada cierto tiempo. Los programas la usan para buscar actualizaciones; el malware, para volver a arrancar aunque cierres sus procesos, a menudo con nombres que imitan a Windows (por ejemplo, "SysCheck" o "SystemUpdate").'
    'Servicio'         = 'Es un servicio: un programa que funciona en segundo plano, sin ventana, normalmente con los máximos permisos. Muchos programas legítimos instalan uno (antitrampas de juegos, software de la placa base, actualizadores...).'
    'Driver'           = 'Es un controlador (driver): software de muy bajo nivel que permite a Windows comunicarse con el hardware. Desactivar el equivocado puede dejarte sin sonido, red o teclado, o incluso impedir que Windows arranque.'
    'WMI'              = 'Es una suscripción WMI: un mecanismo avanzado de Windows que ejecuta algo cuando ocurre un evento. En un PC doméstico casi nunca es legítimo.'
}
$script:RiskHelp = @{
    'Sospechoso' = 'Si no reconoces este programa, desactívalo (se puede deshacer) y compruébalo con "Buscar en internet" o "Comprobar en VirusTotal". Si se confirma que es malware, elimínalo y haz un análisis completo del antivirus.'
    'Revisar'    = 'Probablemente sea legítimo, pero comprueba que reconoces el programa. Si lo reconoces, pulsa "Mantener" para que deje de salir marcado.'
    'Resto'      = 'El programa al que apunta ya no existe. Es un resto inofensivo de algo desinstalado y se puede eliminar sin problema.'
    'Normal'     = 'Está firmado por un fabricante identificado. Si no necesitas que se abra al encender el PC, puedes desactivarlo para que arranque más rápido.'
}
$script:SigHelp = @{
    'Firmado'               = 'Tiene una firma digital válida: el fabricante indicado es quien lo creó y nadie lo ha modificado.'
    'Sin firma'             = 'No tiene firma digital: no hay forma de saber quién lo creó. Muchos programas pequeños no la tienen, pero el malware casi nunca la tiene.'
    'Firma alterada'        = 'El archivo se ha modificado después de firmarlo. Es muy mala señal.'
    'Firma no válida'       = 'Tiene una firma, pero no es válida (caducada, revocada o de origen no reconocido).'
    'Archivo no encontrado' = 'El archivo ya no existe.'
    'Sin ruta'              = 'No apunta a ningún archivo concreto.'
    'No se pudo comprobar'  = 'No se ha podido leer el archivo para comprobar su firma.'
}

function Get-IntroTexts {
    return @{
        Auto  = 'Aquí aparece todo lo que se pone en marcha solo al encender el PC o iniciar sesión: programas, tareas programadas, servicios y drivers que no son de Windows. Pulsa "Analizar", haz clic en una fila y lee la explicación de abajo antes de decidir. Colores: rojo = sospechoso, amarillo = conviene revisarlo, gris = restos de programas desinstalados, blanco = normal.'
        Proc  = 'Muestra los programas que se están ejecutando ahora, cuánta CPU consumen y si tienen firma digital. Algunos mineros se esconden cuando abres el Administrador de tareas; esta herramienta no se llama así, por lo que no la detectan. Ten el PC unos minutos sin tocar antes de analizar para pillarlos.'
        Sec   = 'Revisa los puntos que suele atacar el malware: el antivirus y sus exclusiones, bloqueos del sistema, el firewall, el archivo hosts... Haz clic en una comprobación para ver qué significa y, si hay un problema, pulsa el botón de la derecha para solucionarlo.'
        Clean = 'Quita lo que Windows trae y casi nadie usa: apps preinstaladas, anuncios del menú Inicio y de la pantalla de bloqueo, y la recopilación de datos. Pulsa "Limpieza recomendada" para hacerlo de una vez, o marca solo lo que quieras. Cada opción explica qué hace, y todo se puede deshacer desde la pestaña Deshacer.'
        Game  = 'Ajustes de Windows que mejoran la experiencia de juego. Pulsa "Optimizar automáticamente" para activar de una vez todos los recomendados, o marca solo los que quieras. Cada tarjeta explica qué hace y cuánto mejora, y todo se puede deshacer desde la pestaña Deshacer. Arriba verás si la RAM, el driver de la gráfica o la pantalla están rindiendo al máximo: eso no se cambia desde Windows, pero te explicamos cómo hacerlo.'
        Apps  = 'Instala de una vez los programas que suele necesitar un PC recién estrenado: navegadores, tiendas de juegos, Discord... Marca los que quieras (cada uno explica para qué sirve) y pulsa "Instalar seleccionados". Se descargan de su fuente oficial a través de winget, el instalador de programas de Microsoft. Pulsa "Comprobar qué tengo instalado" para ver cuáles tienes ya.'
        Undo  = 'Cada cambio que haces con esta herramienta queda apuntado aquí junto con una copia de seguridad, para poder deshacerlo. Además, puedes crear un punto de restauración de Windows: una "foto" del sistema a la que volver si algo sale mal.'
    }
}

function Get-HelpText {
    return @"
== Qué hace esta herramienta ==

$AppName te ayuda a revisar qué se ejecuta en tu PC sin necesidad de conocimientos técnicos. Nada se cambia sin que pulses un botón y confirmes, y todo lo que cambies queda guardado en la pestaña Deshacer.

== Cómo leer los colores ==

  Rojo (Sospechoso): tiene varias características típicas del malware. No significa que lo sea seguro, pero hay que mirarlo.
  Amarillo (Revisar): algo no cuadra del todo (por ejemplo, no tiene firma digital). Suele ser legítimo, pero conviene comprobarlo.
  Gris (Resto): apunta a un programa que ya no existe. Es inofensivo y se puede eliminar.
  Blanco (Normal): firmado por un fabricante conocido.

== Qué es la firma digital ==

Los programas serios llevan una firma digital, como un sello, que demuestra quién los ha hecho y que nadie los ha modificado. El malware casi nunca tiene una firma válida. Que algo no tenga firma no lo convierte en malware, pero es un motivo para revisarlo.

== Qué hace cada botón ==

  Mantener: lo marcas como revisado. No cambia nada. Si algún día el programa cambia, volverá a salir sin revisar.
  Desactivar: deja de arrancar solo, pero no se borra. Es la opción segura si tienes dudas.
  Reactivar: deshace una desactivación.
  Eliminar: lo borra, guardando antes una copia. Úsalo solo si estás seguro de que es malware o un resto.
  Buscar en internet / VirusTotal: para averiguar qué es. VirusTotal analiza el archivo con más de 70 antivirus; esta herramienta solo envía su huella (un código que lo identifica), no el archivo.

== Limpieza ==

La pestaña Limpieza quita lo que Windows trae y casi nadie usa:

  Apps preinstaladas: Noticias, Consejos, Solitario, Clipchamp, Candy Crush... Solo aparecen las que tienes. Se quitan para tu usuario y se pueden volver a instalar desde la pestaña Deshacer o desde la Microsoft Store. Las apps importantes (Microsoft Store, Xbox, Calculadora, Fotos, Seguridad de Windows, Edge...) nunca se tocan.
  Privacidad y anuncios: quita las sugerencias del menú Inicio, los anuncios de la pantalla de bloqueo, los resultados de Bing al buscar, los Widgets, y reduce los datos que se envían a Microsoft. Son ajustes del registro que se deshacen con un clic.
  Liberar espacio: borra archivos temporales que ya no hacen falta. No toca tus archivos.

Hay cosas que RigWarden no hace a propósito, aunque otros "debloaters" sí: desactivar Windows Update o Defender, borrar Edge o la Microsoft Store, o apagar servicios del sistema en bloque. Ahorran muy poco y suelen romper cosas (actualizaciones, juegos de Xbox, la Store) de formas difíciles de arreglar.

== Gaming ==

La pestaña Gaming activa los ajustes de Windows que mejoran de verdad la experiencia de juego: modo de juego, programación de GPU por hardware, frecuencia variable, optimizaciones para juegos en ventana, plan de energía de alto rendimiento, quitar la grabación en segundo plano, la aceleración del ratón y el aviso de Teclas especiales. Todos se pueden deshacer.

Hay cosas que RigWarden no hace a propósito, aunque circulen por internet como "trucos": desactivar el antivirus o las actualizaciones, cambiar ajustes ocultos del arranque (bcdedit), tocar la red o el registro sin una mejora demostrada. Casi nunca dan más FPS y pueden dejar el PC inestable o inseguro.

Las mayores mejoras están fuera de Windows: activar EXPO/XMP para la RAM y Resizable BAR en la BIOS, tener el driver de la gráfica al día y usar la frecuencia máxima del monitor. El apartado "Estado del equipo" te avisa si falta alguna.

== Programas ==

La pestaña Programas instala con un clic los programas más habituales (navegadores, tiendas de juegos, Discord...). Usa winget, el instalador oficial de Microsoft, que descarga cada programa de su fuente original y comprueba que el archivo no se ha modificado. Los programas instalados así se desinstalan como cualquier otro, desde Configuración > Aplicaciones.

== Consejos de seguridad ==

  Descarga los programas solo desde su web oficial o desde Steam, Epic, EA, etc.
  No instales cracks, cheats, trainers ni "optimizadores" de webs desconocidas: son la forma más común de meter malware.
  Si dudas, desactiva en vez de eliminar.
  Si algo deja de funcionar después de un cambio, ve a la pestaña Deshacer.

== Si algo sale mal ==

  1. Pestaña Deshacer: selecciona el cambio y pulsa "Deshacer este cambio".
  2. Si Windows no arranca bien: reinicia y usa "Restaurar sistema" para volver al punto de restauración creado por esta herramienta.

== Privacidad ==

La herramienta no envía nada a internet por su cuenta. Solo abre el navegador cuando pulsas "Buscar en internet" o "Comprobar en VirusTotal". Los registros y copias se guardan en $($script:DataDir).

Versión $AppVersion
"@
}

# --- Utilidades de interfaz -------------------------------------------------------------------
function Update-UI {
    try { $script:UI.Window.Dispatcher.Invoke([Action] {}, [System.Windows.Threading.DispatcherPriority]::Background) } catch { }
}

function Set-Busy([string]$Message) {
    $script:UI.TxtStatus.Text = $Message
    $script:UI.Window.Cursor = [System.Windows.Input.Cursors]::Wait
    Update-UI
}

function Clear-Busy([string]$Message = 'Listo.') {
    $script:UI.TxtStatus.Text = $Message
    $script:UI.Window.Cursor = $null
}

function Show-Info([string]$Text) {
    [void][System.Windows.MessageBox]::Show($Text, $AppName, [System.Windows.MessageBoxButton]::OK, [System.Windows.MessageBoxImage]::Information)
}

function Show-Error([string]$Text) {
    [void][System.Windows.MessageBox]::Show($Text, $AppName, [System.Windows.MessageBoxButton]::OK, [System.Windows.MessageBoxImage]::Error)
}

function Ask-YesNo([string]$Text, [string]$Icon = 'Question') {
    $r = [System.Windows.MessageBox]::Show($Text, $AppName, [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]$Icon)
    return ($r -eq [System.Windows.MessageBoxResult]::Yes)
}

function Invoke-Safe([scriptblock]$Action) {
    try { & $Action }
    catch { Clear-Busy 'Se produjo un error.'; Show-Error ("Se produjo un error:`n`n" + $_.Exception.Message) }
}

function Set-Detail($TextBlock, [object[]]$Segments) {
    $TextBlock.Inlines.Clear()
    foreach ($s in $Segments) {
        $run = New-Object System.Windows.Documents.Run ([string]$s.T)
        if ($s.B) { $run.FontWeight = [System.Windows.FontWeights]::SemiBold }
        $TextBlock.Inlines.Add($run)
    }
}
function S-B([string]$t) { return [pscustomobject]@{ T = $t; B = $true } }
function S-N([string]$t) { return [pscustomobject]@{ T = $t; B = $false } }

function New-Table([string[]]$Columns) {
    $t = New-Object System.Data.DataTable
    foreach ($c in $Columns) {
        $parts = $c.Split(':')
        if ($parts.Count -gt 1) {
            switch ($parts[1]) { 'int' { [void]$t.Columns.Add($parts[0], [int]) } 'double' { [void]$t.Columns.Add($parts[0], [double]) } default { [void]$t.Columns.Add($parts[0]) } }
        } else { [void]$t.Columns.Add($c) }
    }
    return , $t
}

function ConvertTo-LikeSafe([string]$Text) {
    $Text = $Text -replace "'", "''"
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        if ('[]*%'.IndexOf($ch) -ge 0) { [void]$sb.Append('[').Append($ch).Append(']') } else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}

function Open-Location([string]$Path) {
    if (Test-FileQuiet $Path) { Start-Process explorer.exe ('/select,"' + $Path + '"') }
    else { Show-Info 'El archivo no existe, así que no se puede abrir su ubicación.' }
}

function Search-Web([string]$Name, [string]$Path) {
    $leaf = ''
    if ($Path) { try { $leaf = [IO.Path]::GetFileName($Path) } catch { } }
    $q = ("$leaf $Name").Trim() + ' qué es'
    Start-Process ('https://www.google.com/search?q=' + [uri]::EscapeDataString($q))
}

function Open-VirusTotal([string]$Path) {
    if (-not (Test-FileQuiet $Path)) { Show-Info 'El archivo no existe, así que no se puede comprobar.'; return }
    $h = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    Start-Process ('https://www.virustotal.com/gui/file/' + $h)
}

function Confirm-FirstChange {
    if ($script:RestoreChecked) { return }
    $script:RestoreChecked = $true
    $msg = "Antes del primer cambio es recomendable crear un punto de restauración de Windows: una copia del estado del sistema a la que volver si algo sale mal.`n`n¿Quieres crearlo ahora? Tarda menos de un minuto."
    if (Ask-YesNo $msg) {
        Set-Busy 'Creando punto de restauración...'
        try { New-RestorePoint; Clear-Busy 'Punto de restauración creado.' }
        catch { Clear-Busy; Show-Error ("No se pudo crear el punto de restauración: " + $_.Exception.Message + "`n`nPuedes seguir igualmente: los cambios de esta herramienta se pueden deshacer desde la pestaña Deshacer.") }
    }
}

# --- Pestaña: Inicio automático ---------------------------------------------------------------
function Update-AutoGrid {
    $t = New-Table @('Id', 'Orden:int', 'Riesgo', 'Tipo', 'Nombre', 'Estado', 'Editor', 'Firma', 'Revisado', 'Ruta')
    $script:AutoById = @{}
    foreach ($e in $script:AutoList) {
        $script:AutoById[$e.Id] = $e
        $r = $t.NewRow()
        $r['Id'] = $e.Id; $r['Orden'] = (Get-RiskOrder $e.Riesgo); $r['Riesgo'] = $e.Riesgo; $r['Tipo'] = $e.Tipo
        $r['Nombre'] = $e.Nombre; $r['Estado'] = $e.Estado; $r['Editor'] = "$($e.Editor)"; $r['Firma'] = $e.Firma
        $rev = ''; if ($script:Reviewed.Contains($e.Id)) { $rev = 'Sí' }
        $r['Revisado'] = $rev; $r['Ruta'] = "$($e.Ruta)"
        $t.Rows.Add($r)
    }
    $t.DefaultView.Sort = 'Orden ASC, Tipo ASC, Nombre ASC'
    $script:AutoTable = $t
    $script:UI.GridAuto.ItemsSource = $t.DefaultView
    Set-AutoFilter
}

function Set-AutoFilter {
    if (-not $script:AutoTable) { return }
    $parts = @()
    if ($script:UI.ChkAutoRisk.IsChecked) { $parts += "Riesgo <> 'Normal'" }
    if ($script:UI.ChkAutoHideReviewed.IsChecked) { $parts += "Revisado <> 'Sí'" }
    $q = $script:UI.TxtAutoSearch.Text
    if ($q) {
        $s = ConvertTo-LikeSafe $q
        $parts += "(Nombre LIKE '%$s%' OR Ruta LIKE '%$s%' OR Editor LIKE '%$s%' OR Tipo LIKE '%$s%')"
    }
    $script:AutoTable.DefaultView.RowFilter = ($parts -join ' AND ')
    $total = $script:AutoList.Count
    $sus = @($script:AutoList | Where-Object { $_.Riesgo -eq 'Sospechoso' }).Count
    $rev = @($script:AutoList | Where-Object { $_.Riesgo -eq 'Revisar' }).Count
    $res = @($script:AutoList | Where-Object { $_.Riesgo -eq 'Resto' }).Count
    $script:UI.TxtStatus.Text = "Inicio automático: $total elementos · $sus sospechosos · $rev para revisar · $res restos. Mostrando $($script:AutoTable.DefaultView.Count)."
}

function Get-SelectedAuto {
    $sel = $script:UI.GridAuto.SelectedItem
    if (-not $sel) { return $null }
    $id = [string]$sel.Row['Id']
    if ($script:AutoById.ContainsKey($id)) { return $script:AutoById[$id] }
    return $null
}

function Show-AutoDetail {
    $e = Get-SelectedAuto
    foreach ($b in @('BtnAutoKeep', 'BtnAutoDisable', 'BtnAutoEnable', 'BtnAutoDelete', 'BtnAutoOpen', 'BtnAutoSearch', 'BtnAutoVT')) { $script:UI[$b].IsEnabled = $false }
    if (-not $e) {
        Set-Detail $script:UI.TxtAutoDetail @((S-N 'Selecciona una fila de la tabla para ver aquí qué es, por qué está marcada y qué te recomendamos hacer.'))
        return
    }
    $seg = @()
    $seg += S-B ($e.Nombre + "`n")
    $seg += S-N ($e.Tipo + ' · ' + $e.Origen + "`n`n")
    $seg += S-B 'Qué es: '; $seg += S-N ($script:TypeHelp[$e.Tipo] + "`n`n")
    $seg += S-B 'Comando: '; $seg += S-N ($e.Comando + "`n")
    $seg += S-B 'Archivo: '; $seg += S-N ($e.Ruta + "`n")
    $sigText = $e.Firma
    if ($e.Editor) { $sigText += ' (' + $e.Editor + ')' }
    $seg += S-B 'Firma digital: '; $seg += S-N ($sigText + '. ' + $script:SigHelp[$e.Firma] + "`n`n")
    if ($e.Motivos -and @($e.Motivos).Count -gt 0) {
        $seg += S-B "Por qué está marcado:`n"
        foreach ($mo in $e.Motivos) { $seg += S-N ('  - ' + $mo + "`n") }
        $seg += S-N "`n"
    }
    $seg += S-B 'Recomendación: '; $seg += S-N $script:RiskHelp[$e.Riesgo]
    if ($e.EsMicrosoft) { $seg += S-N "`n`nAviso: está firmado por Microsoft. Tocarlo puede hacer que Windows funcione mal." }
    Set-Detail $script:UI.TxtAutoDetail $seg

    $acc = @($e.Acciones)
    $script:UI.BtnAutoKeep.IsEnabled    = $true
    $script:UI.BtnAutoDisable.IsEnabled = ($acc -contains 'Desactivar') -and ($e.Estado -like 'Activo*')
    $script:UI.BtnAutoEnable.IsEnabled  = ($acc -contains 'Desactivar') -and ($e.Estado -eq 'Desactivado')
    $script:UI.BtnAutoDelete.IsEnabled  = ($acc -contains 'Eliminar')
    $script:UI.BtnAutoOpen.IsEnabled    = [bool]$e.Existe
    $script:UI.BtnAutoSearch.IsEnabled  = $true
    $script:UI.BtnAutoVT.IsEnabled      = [bool]$e.Existe
}

function Start-AutoScan {
    $script:SigCache = @{}
    $script:InstalledProgs = $null
    Set-Busy 'Analizando...'
    $script:AutoList = @(Get-AutostartEntries { param($m) Set-Busy $m })
    Update-AutoGrid
    Clear-Busy $script:UI.TxtStatus.Text
    $script:UI.Window.Cursor = $null
    Show-AutoDetail
}

function Invoke-AutoUserAction([string]$Action) {
    $e = Get-SelectedAuto
    if (-not $e) { return }
    switch ($Action) {
        'Desactivar' { $msg = "Vas a DESACTIVAR:`n`n$($e.Nombre)`n`nDejará de arrancar solo, pero no se borra nada. Puedes deshacerlo en cualquier momento desde la pestaña Deshacer.`n`n¿Continuar?" }
        'Activar'    { $msg = "Vas a REACTIVAR:`n`n$($e.Nombre)`n`n¿Continuar?" }
        'Eliminar'   { $msg = "Vas a ELIMINAR:`n`n$($e.Nombre)`n`nSe guardará una copia para poder restaurarlo, pero úsalo solo si estás seguro de que es malware o un resto. Si tienes dudas, mejor usa Desactivar.`n`n¿Continuar?" }
    }
    if ($e.EsMicrosoft) { $msg += "`n`nAtención: este elemento está firmado por Microsoft. Tocarlo puede hacer que Windows funcione mal." }
    if ($e.Tipo -eq 'Driver') { $msg += "`n`nAtención: es un driver. Si desactivas uno necesario (sonido, red, almacenamiento...), ese hardware dejará de funcionar o Windows podría no arrancar." }
    if ($e.Tipo -eq 'WMI') { $msg += "`n`nLas suscripciones WMI no se pueden restaurar automáticamente; se guardará una copia en texto." }
    $icon = 'Question'; if ($Action -eq 'Eliminar' -or $e.EsMicrosoft -or $e.Tipo -eq 'Driver') { $icon = 'Warning' }
    if (-not (Ask-YesNo $msg $icon)) { return }
    Confirm-FirstChange
    Set-Busy "$Action..."
    Invoke-AutoAction $e $Action
    if ($Action -eq 'Eliminar') { $script:AutoList = @($script:AutoList | Where-Object { $_.Id -ne $e.Id }) }
    elseif ($Action -eq 'Desactivar') { $e.Estado = 'Desactivado' }
    else { $e.Estado = 'Activo' }
    Update-AutoGrid
    Update-UndoGrid
    Clear-Busy "Hecho: $Action · $($e.Nombre)"
    Show-AutoDetail
}

function Invoke-AutoKeep {
    $e = Get-SelectedAuto
    if (-not $e) { return }
    [void]$script:Reviewed.Add($e.Id)
    Save-Reviewed
    Update-AutoGrid
    $script:UI.TxtStatus.Text = "Marcado como revisado: $($e.Nombre)"
}

# --- Pestaña: Procesos ------------------------------------------------------------------------
function Update-ProcGrid {
    $t = New-Table @('Id', 'Orden:int', 'Riesgo', 'Proceso', 'ProcId:int', 'CPU:double', 'RAM:int', 'Editor', 'Firma', 'Ruta')
    $script:ProcById = @{}
    foreach ($p in $script:ProcList) {
        $script:ProcById[$p.Id] = $p
        $r = $t.NewRow()
        $r['Id'] = $p.Id; $r['Orden'] = (Get-RiskOrder $p.Riesgo); $r['Riesgo'] = $p.Riesgo; $r['Proceso'] = $p.Proceso
        $r['ProcId'] = [int]$p.ProcId; $r['CPU'] = [double]$p.CPU; $r['RAM'] = [int]$p.RAM
        $r['Editor'] = "$($p.Editor)"; $r['Firma'] = $p.Firma; $r['Ruta'] = $p.Ruta
        $t.Rows.Add($r)
    }
    $t.DefaultView.Sort = 'Orden ASC, CPU DESC'
    $script:ProcTable = $t
    $script:UI.GridProc.ItemsSource = $t.DefaultView
    Set-ProcFilter
}

function Set-ProcFilter {
    if (-not $script:ProcTable) { return }
    if ($script:UI.ChkProcRisk.IsChecked) { $script:ProcTable.DefaultView.RowFilter = "Riesgo <> 'Normal'" }
    else { $script:ProcTable.DefaultView.RowFilter = '' }
}

function Get-SelectedProc {
    $sel = $script:UI.GridProc.SelectedItem
    if (-not $sel) { return $null }
    $id = [string]$sel.Row['Id']
    if ($script:ProcById.ContainsKey($id)) { return $script:ProcById[$id] }
    return $null
}

function Show-ProcDetail {
    $p = Get-SelectedProc
    foreach ($b in @('BtnProcKill', 'BtnProcOpen', 'BtnProcSearch', 'BtnProcVT')) { $script:UI[$b].IsEnabled = $false }
    if (-not $p) {
        Set-Detail $script:UI.TxtProcDetail @((S-N 'Selecciona un proceso para ver aquí qué es y por qué está marcado.'))
        return
    }
    $seg = @()
    $seg += S-B ($p.Proceso + ' (PID ' + $p.ProcId + ")`n")
    $seg += S-N ("CPU: $($p.CPU) % · RAM: $($p.RAM) MB`n`n")
    $seg += S-B 'Archivo: '; $seg += S-N ($p.Ruta + "`n")
    $seg += S-B 'Comando: '; $seg += S-N ($p.Comando + "`n")
    $sigText = $p.Firma; if ($p.Editor) { $sigText += ' (' + $p.Editor + ')' }
    $help = $script:SigHelp[$p.Firma]; if (-not $help) { $help = 'Windows protege este proceso y no deja leer sus datos; suele ser parte del sistema.' }
    $seg += S-B 'Firma digital: '; $seg += S-N ($sigText + '. ' + $help + "`n`n")
    if ($p.Motivos -and @($p.Motivos).Count -gt 0) {
        $seg += S-B "Por qué está marcado:`n"
        foreach ($mo in $p.Motivos) { $seg += S-N ('  - ' + $mo + "`n") }
        $seg += S-N "`n"
    }
    $seg += S-B 'Recomendación: '
    switch ($p.Riesgo) {
        'Sospechoso' { $seg += S-N 'Compruébalo con "Buscar en internet" o "VirusTotal". Si es malware, finalízalo y busca en la pestaña Inicio automático qué lo arranca; si no, volverá al reiniciar.' }
        'Revisar'    { $seg += S-N 'Probablemente sea legítimo. Comprueba que reconoces el programa.' }
        default      { $seg += S-N 'No hay nada raro en este proceso.' }
    }
    Set-Detail $script:UI.TxtProcDetail $seg
    $script:UI.BtnProcKill.IsEnabled   = $true
    $script:UI.BtnProcOpen.IsEnabled   = [bool]$p.Existe
    $script:UI.BtnProcSearch.IsEnabled = $true
    $script:UI.BtnProcVT.IsEnabled     = [bool]$p.Existe
}

function Start-ProcScan {
    $script:SigCache = @{}
    $script:InstalledProgs = $null
    Set-Busy 'Midiendo el uso de CPU durante 5 segundos... (no toques el PC)'
    $script:ProcList = @(Get-ProcessScan 5)
    Update-ProcGrid
    $sus = @($script:ProcList | Where-Object { $_.Riesgo -eq 'Sospechoso' }).Count
    $rev = @($script:ProcList | Where-Object { $_.Riesgo -eq 'Revisar' }).Count
    $cpu = 0; foreach ($p in $script:ProcList) { $cpu += $p.CPU }
    Clear-Busy ("Procesos: $($script:ProcList.Count) · $sus sospechosos · $rev para revisar · CPU total aproximada: " + [math]::Round($cpu, 1) + ' %')
    Show-ProcDetail
}

function Invoke-ProcKill {
    $p = Get-SelectedProc
    if (-not $p) { return }
    if (-not (Ask-YesNo "¿Finalizar el proceso $($p.Proceso) (PID $($p.ProcId))?`n`nSe cerrará a la fuerza y se perderá lo que no esté guardado en ese programa. Si es parte de Windows, el PC podría volverse inestable hasta reiniciar." 'Warning')) { return }
    Stop-Process -Id $p.ProcId -Force -ErrorAction Stop
    Add-ChangeLog 'Procesos' "Proceso finalizado: $($p.Proceso) ($($p.Ruta))" 'NoReversible' @{}
    $script:ProcList = @($script:ProcList | Where-Object { $_.Id -ne $p.Id })
    Update-ProcGrid
    Update-UndoGrid
    $script:UI.TxtStatus.Text = "Proceso finalizado: $($p.Proceso)"
}

# --- Pestaña: Seguridad -----------------------------------------------------------------------
function Update-SecGrid {
    $t = New-Table @('Id', 'Orden:int', 'Estado', 'Nombre', 'Detalle')
    $script:SecById = @{}
    foreach ($c in $script:SecList) {
        $script:SecById[$c.Id] = $c
        $r = $t.NewRow()
        $r['Id'] = $c.Id; $r['Orden'] = (Get-StateOrder $c.Estado); $r['Estado'] = $c.Estado; $r['Nombre'] = $c.Nombre; $r['Detalle'] = $c.Detalle
        $t.Rows.Add($r)
    }
    $t.DefaultView.Sort = 'Orden ASC'
    $script:SecTable = $t
    $script:UI.GridSec.ItemsSource = $t.DefaultView
    $pr = @($script:SecList | Where-Object { $_.Estado -eq 'Problema' }).Count
    $at = @($script:SecList | Where-Object { $_.Estado -eq 'Atención' }).Count
    if ($pr -eq 0 -and $at -eq 0) { $script:UI.TxtSecSummary.Text = 'Todo correcto.' }
    else { $script:UI.TxtSecSummary.Text = "$pr problema(s) y $at aviso(s)." }
}

function Get-SelectedSec {
    $sel = $script:UI.GridSec.SelectedItem
    if (-not $sel) { return $null }
    $id = [string]$sel.Row['Id']
    if ($script:SecById.ContainsKey($id)) { return $script:SecById[$id] }
    return $null
}

function Show-SecDetail {
    $c = Get-SelectedSec
    $script:UI.BtnSecFix.IsEnabled = $false
    $script:UI.BtnSecFix.Content = 'Solucionar'
    if (-not $c) {
        Set-Detail $script:UI.TxtSecDetail @((S-N 'Selecciona una comprobación para ver qué significa.'))
        return
    }
    $seg = @()
    $seg += S-B ($c.Nombre + ': ' + $c.Estado + "`n`n")
    $seg += S-B 'Resultado: '; $seg += S-N ($c.Detalle + "`n`n")
    $seg += S-B 'Qué es: '; $seg += S-N $c.Explicacion
    Set-Detail $script:UI.TxtSecDetail $seg
    if ($c.AccionTexto) {
        $script:UI.BtnSecFix.Content = $c.AccionTexto
        $script:UI.BtnSecFix.IsEnabled = $true
    }
}

function Start-SecScan {
    Set-Busy 'Comprobando la seguridad del equipo...'
    $script:SecList = @(Get-SecurityChecks)
    Update-SecGrid
    Clear-Busy 'Comprobación de seguridad terminada.'
    Show-SecDetail
}

function Invoke-SecFix {
    $c = Get-SelectedSec
    if (-not $c) { return }
    $mod = 'Seguridad'
    switch ($c.Id) {
        'av'     { Start-Process 'windowsdefender:'; return }
        'tamper' { Start-Process 'windowsdefender://threatsettings'; return }
        'hosts'  { Start-Process notepad.exe (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'); return }
        'sb'     { Show-Info "El arranque seguro se activa en la BIOS, no desde Windows.`n`nEn placas MSI: entra en la BIOS con Supr al encender, pulsa F7 y ve a Settings > Advanced > Windows OS Configuration. Pon 'BIOS CSM/UEFI Mode' en UEFI y después activa 'Secure Boot'. Guarda con F10.`n`nImportante: Windows debe estar instalado en modo UEFI (disco GPT). Si el PC arranca en modo antiguo, primero hay que convertir el disco."; return }
        'tpm'    { Show-Info "El TPM se activa en la BIOS, no desde Windows.`n`nEn placas MSI con Ryzen: entra en la BIOS con Supr al encender, pulsa F7 y ve a Settings > Security > Trusted Computing. Pon 'Security Device Support' en Enabled y 'AMD fTPM switch' en 'AMD CPU fTPM'. Guarda con F10."; return }
        'firmas' {
            Set-Busy 'Actualizando las firmas del antivirus...'
            Update-MpSignature -ErrorAction Stop
            Clear-Busy 'Firmas actualizadas.'
        }
        'scan'   {
            Start-Process powershell.exe -WindowStyle Minimized -ArgumentList '-NoProfile -Command Start-MpScan -ScanType QuickScan'
            Show-Info 'El análisis rápido se está ejecutando en segundo plano. Verás el resultado en Seguridad de Windows > Protección antivirus y contra amenazas.'
            return
        }
        'excl'   {
            $n = 0
            foreach ($x in @($c.Datos)) {
                if (Ask-YesNo ("¿Quitar esta exclusión del antivirus?`n`n$($x.Texto)`n`nSi la pusiste tú a propósito (por ejemplo, para una carpeta de juegos), contesta No.") 'Warning') {
                    switch ($x.Clase) {
                        'Path'      { Remove-MpPreference -ExclusionPath $x.Valor -ErrorAction Stop }
                        'Process'   { Remove-MpPreference -ExclusionProcess $x.Valor -ErrorAction Stop }
                        'Extension' { Remove-MpPreference -ExclusionExtension $x.Valor -ErrorAction Stop }
                    }
                    Add-ChangeLog $mod "Exclusión del antivirus quitada: $($x.Texto)" 'Exclusion' @{ Clase = $x.Clase; Valor = $x.Valor }
                    $n++
                }
            }
            $script:UI.TxtStatus.Text = "Exclusiones quitadas: $n"
        }
        'pol'    {
            foreach ($x in @($c.Datos)) {
                if (Ask-YesNo ("¿Quitar este bloqueo?`n`n$($x.Texto)") 'Warning') {
                    Remove-RegValueLogged $mod "Bloqueo quitado: $($x.Texto)" $x.Key $x.Name
                }
            }
        }
        'winlogon' {
            if (-not (Ask-YesNo 'Se restaurarán los valores originales de Windows (explorer.exe y userinit.exe). ¿Continuar?' 'Warning')) { return }
            Confirm-FirstChange
            $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            Set-RegValueLogged $mod 'Winlogon: Shell restaurado a explorer.exe' $wl 'Shell' 'explorer.exe' 'String'
            Set-RegValueLogged $mod 'Winlogon: Userinit restaurado' $wl 'Userinit' ($env:SystemRoot + '\system32\userinit.exe,') 'String'
        }
        'uac'    {
            Set-RegValueLogged $mod 'Control de cuentas (UAC) activado' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA' 1 'DWord'
            Show-Info 'Control de cuentas activado. Reinicia el PC para que se aplique.'
        }
        'fw'     {
            foreach ($perfil in @($c.Datos)) {
                Set-NetFirewallProfile -Name $perfil -Enabled True -ErrorAction Stop
                Add-ChangeLog $mod "Firewall activado en el perfil $perfil" 'Firewall' @{ Perfil = $perfil }
            }
        }
        'proxy'  {
            if (-not (Ask-YesNo 'Se desactivará el proxy de internet. Si lo usas a propósito (por ejemplo, en una red de empresa), contesta No. ¿Continuar?')) { return }
            $is = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
            Set-RegValueLogged $mod 'Proxy de internet desactivado' $is 'ProxyEnable' 0 'DWord'
            $pac = (Get-ItemProperty -LiteralPath $is -Name AutoConfigURL -ErrorAction SilentlyContinue).AutoConfigURL
            if ($pac) { Remove-RegValueLogged $mod 'Script de proxy automático quitado' $is 'AutoConfigURL' }
        }
    }
    Update-UndoGrid
    Start-SecScan
}

# ----------------------------------------------------------------------------------------------
#  Módulo: Programas (instalación con winget, el instalador de programas de Microsoft)
# ----------------------------------------------------------------------------------------------
$script:AppCategories = @(
    [pscustomobject]@{ Id = 'nav';   Nombre = 'Navegadores';                     Desc = 'Para navegar por internet. Windows ya trae Microsoft Edge: instala otro solo si lo prefieres.' },
    [pscustomobject]@{ Id = 'game';  Nombre = 'Tiendas y launchers de juegos';   Desc = 'Los programas desde los que se compran, descargan y abren los juegos de cada compañía.' },
    [pscustomobject]@{ Id = 'chat';  Nombre = 'Comunicación';                    Desc = 'Para hablar con tus amigos mientras juegas o fuera del juego.' },
    [pscustomobject]@{ Id = 'hw';    Nombre = 'Gaming, rendimiento y hardware';  Desc = 'Para grabar partidas, ver temperaturas y FPS, y comprobar el estado del PC.' },
    [pscustomobject]@{ Id = 'media'; Nombre = 'Música y vídeo';                  Desc = 'Reproductores de música y vídeo.' },
    [pscustomobject]@{ Id = 'util';  Nombre = 'Utilidades y seguridad';          Desc = 'Herramientas básicas que conviene tener en cualquier PC.' }
)

function New-AppItem([string]$Cat, [string]$Nombre, [string]$Id, [string]$Desc, [string]$Source = 'winget', [switch]$Rec) {
    return [pscustomobject]@{ Cat = $Cat; Nombre = $Nombre; Id = $Id; Source = $Source; Desc = $Desc; Recomendado = [bool]$Rec }
}

# Identificadores comprobados en el repositorio oficial de winget (microsoft/winget-pkgs) y en la Microsoft Store.
$script:AppCatalog = @(
    New-AppItem 'nav'  'Google Chrome'            'Google.Chrome'                  'El navegador más usado: rápido, compatible con todas las webs y sincronizado con tu cuenta de Google.'
    New-AppItem 'nav'  'Mozilla Firefox'          'Mozilla.Firefox.es-ES'          'Navegador independiente y centrado en la privacidad. Se instala en español.' -Rec
    New-AppItem 'nav'  'Brave'                    'Brave.Brave'                    'Basado en Chrome, con bloqueo de anuncios y rastreadores ya incluido.'
    New-AppItem 'nav'  'Opera GX'                 'Opera.OperaGX'                  'Navegador para gamers: permite limitar la CPU y la RAM que usa mientras juegas e integra Discord y Twitch.'
    New-AppItem 'nav'  'Vivaldi'                  'Vivaldi.Vivaldi'                'Muy personalizable, para quien quiere controlar cada detalle del navegador.'

    New-AppItem 'game' 'Steam'                    'Valve.Steam'                    'La tienda de juegos de PC más grande. Imprescindible para la mayoría de juegos.' -Rec
    New-AppItem 'game' 'Epic Games Launcher'      'EpicGames.EpicGamesLauncher'    'La tienda de Epic: Fortnite, Rocket League y un juego gratis cada semana.' -Rec
    New-AppItem 'game' 'EA app'                   'ElectronicArts.EADesktop'       'Para los juegos de EA: Battlefield, EA Sports FC, Apex Legends, Los Sims...'
    New-AppItem 'game' 'Ubisoft Connect'          'Ubisoft.Connect'                "Para los juegos de Ubisoft: Assassin's Creed, Far Cry, Rainbow Six Siege..."
    New-AppItem 'game' 'Battle.net'               'Blizzard.BattleNet'             'Para los juegos de Blizzard y Activision: Call of Duty, Overwatch 2, Diablo IV, World of Warcraft...'
    New-AppItem 'game' 'Rockstar Games Launcher'  'RockstarGames.Launcher'         'Necesario para GTA V, Red Dead Redemption 2 y el resto de juegos de Rockstar.'
    New-AppItem 'game' 'GOG Galaxy'               'GOG.Galaxy'                     'Tienda de juegos sin DRM (los compras y son tuyos para siempre). También reúne tus otras bibliotecas.'
    New-AppItem 'game' 'Valorant (Europa)'        'RiotGames.Valorant.EU'          'Instala Valorant con el cliente de Riot y su antitrampas Vanguard. En Windows 11 exige TPM 2.0 y Secure Boot.'
    New-AppItem 'game' 'League of Legends (EUW)'  'RiotGames.LeagueOfLegends.EUW'  'Instala League of Legends para los servidores de Europa Oeste, con el cliente de Riot.'
    New-AppItem 'game' 'Xbox'                     '9MV0B5HZVK9Z'                   'La app de Xbox para PC: necesaria para PC Game Pass y los juegos de Microsoft. Se instala desde la Microsoft Store.' 'msstore'
    New-AppItem 'game' 'Playnite'                 'Playnite.Playnite'              'Biblioteca gratuita que junta los juegos de todas tus tiendas en un único sitio.'

    New-AppItem 'chat' 'Discord'                  'Discord.Discord'                'El chat de voz y texto que usan casi todos los jugadores.' -Rec
    New-AppItem 'chat' 'TeamSpeak 3'              'TeamSpeakSystems.TeamSpeakClient' 'Chat de voz de muy baja latencia, muy usado por clanes y comunidades.'
    New-AppItem 'chat' 'Telegram'                 'Telegram.TelegramDesktop'       'Mensajería rápida, con grupos y canales.'
    New-AppItem 'chat' 'WhatsApp'                 '9NKSQGP7F2NH'                   'WhatsApp para el ordenador, vinculado a tu móvil. Se instala desde la Microsoft Store.' 'msstore'

    New-AppItem 'hw'   'HWiNFO'                   'REALiX.HWiNFO'                  'Muestra temperaturas, voltajes y velocidades de todo el PC. Ideal para comprobar que nada se calienta.' -Rec
    New-AppItem 'hw'   'MSI Afterburner'          'Guru3D.Afterburner'             'Muestra FPS, temperaturas y uso de CPU y GPU mientras juegas, y permite ajustar la gráfica.'
    New-AppItem 'hw'   'OBS Studio'               'OBSProject.OBSStudio'           'Para grabar tus partidas o hacer directos en Twitch y YouTube. Gratuito y sin marcas de agua.'
    New-AppItem 'hw'   'CPU-Z'                    'CPUID.CPU-Z'                    'Información del procesador, la placa base y la RAM (por ejemplo, si la memoria va a su velocidad real).'
    New-AppItem 'hw'   'GPU-Z'                    'TechPowerUp.GPU-Z'              'Información detallada de la tarjeta gráfica, incluido si Resizable BAR está activado.'
    New-AppItem 'hw'   'CrystalDiskInfo'          'CrystalDewWorld.CrystalDiskInfo' 'Revisa la salud de los discos duros y SSD para avisarte antes de que fallen.'

    New-AppItem 'media' 'VLC'                     'VideoLAN.VLC'                   'Reproduce cualquier vídeo o audio sin tener que instalar códecs.' -Rec
    New-AppItem 'media' 'Spotify'                 '9NCBCSZSJRSB'                   'Música en streaming. Se instala desde la Microsoft Store.' 'msstore'

    New-AppItem 'util' '7-Zip'                    '7zip.7zip'                      'Abre y crea archivos comprimidos (.zip, .rar, .7z...). Gratuito y sin publicidad.' -Rec
    New-AppItem 'util' 'Bitwarden'                'Bitwarden.Bitwarden'            'Gestor de contraseñas gratuito y de código abierto: crea y guarda una contraseña distinta y segura para cada web.' -Rec
    New-AppItem 'util' 'Malwarebytes'             'Malwarebytes.Malwarebytes'      'Segundo antivirus para análisis puntuales. Ojo: trae 14 días de prueba Premium que sustituyen a Defender mientras duran.'
    New-AppItem 'util' 'PowerToys'                'Microsoft.PowerToys'            'Utilidades oficiales de Microsoft: organizar ventanas, selector de color, renombrar archivos en grupo...'
    New-AppItem 'util' 'Everything'               'voidtools.Everything'           'Encuentra cualquier archivo del PC al instante.'
    New-AppItem 'util' 'Notepad++'                'Notepad++.Notepad++'            'Editor de texto mucho más completo que el Bloc de notas.'
)

$script:AppChecks    = @{}
$script:AppStatus    = @{}
$script:InstalledApps = $null

function Get-WingetPath {
    $c = Get-Command winget.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) { return $c.Source }
    $p = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe'
    if (Test-FileQuiet $p) { return $p }
    return $null
}

function Get-Winget {
    $w = Get-WingetPath
    if ($w) { return $w }
    # En algunas instalaciones nuevas de Windows, winget está pero no se ha registrado todavía.
    try { Add-AppxPackage -RegisterByFamilyName -MainPackage 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe' -ErrorAction Stop } catch { }
    $w = Get-WingetPath
    if ($w) { return $w }
    $msg = "Para instalar programas hace falta winget, el instalador de programas de Microsoft, y no está disponible en este PC.`n`nSe arregla instalando o actualizando la aplicación 'Instalador de aplicación' desde la Microsoft Store. ¿Quieres abrirla ahora?"
    if (Ask-YesNo $msg) { Start-Process 'ms-windows-store://pdp/?ProductId=9NBLGGH4NNS1' }
    return $null
}

function ConvertTo-PsLiteral([string]$Text) { return "'" + ($Text -replace "'", "''") + "'" }

function New-InstallScriptText([string]$Winget, [object[]]$Apps) {
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('$host.UI.RawUI.WindowTitle = ''RigWarden - Instalando programas''')
    [void]$sb.AppendLine('$winget = ' + (ConvertTo-PsLiteral $Winget))
    [void]$sb.AppendLine('$apps = @(')
    foreach ($a in $Apps) {
        [void]$sb.AppendLine('    @{ N = ' + (ConvertTo-PsLiteral $a.Nombre) + '; I = ' + (ConvertTo-PsLiteral $a.Id) + '; S = ' + (ConvertTo-PsLiteral $a.Source) + ' }')
    }
    [void]$sb.AppendLine(')')
    [void]$sb.Append(@'
$ok = @(); $fail = @(); $i = 0
Write-Host 'RigWarden - Instalación de programas' -ForegroundColor Cyan
Write-Host 'No cierres esta ventana hasta que termine.' -ForegroundColor Yellow
foreach ($a in $apps) {
    $i++
    Write-Host ''
    Write-Host ('[{0}/{1}] Instalando {2}...' -f $i, $apps.Count, $a.N) -ForegroundColor Cyan
    & $winget install --id $a.I --exact --source $a.S --accept-package-agreements --accept-source-agreements --silent
    $code = $LASTEXITCODE
    if ($code -eq 0) { $ok += $a.N }
    elseif ($code -eq -1978335135 -or $code -eq -1978335189) { $ok += ($a.N + ' (ya estaba instalado)') }
    else { $fail += ('{0} (código de error {1})' -f $a.N, $code) }
}
Write-Host ''
Write-Host '==================== RESUMEN ====================' -ForegroundColor Cyan
foreach ($x in $ok)   { Write-Host ('  Correcto:    ' + $x) -ForegroundColor Green }
foreach ($x in $fail) { Write-Host ('  Ha fallado:  ' + $x) -ForegroundColor Red }
if ($fail.Count -gt 0) {
    Write-Host ''
    Write-Host 'Si alguno ha fallado, vuelve a intentarlo más tarde o descárgalo desde su web oficial.' -ForegroundColor Yellow
}
Write-Host ''
Read-Host 'Pulsa Enter para cerrar esta ventana'
'@)
    return $sb.ToString()
}

function New-UpgradeScriptText([string]$Winget) {
    $head = '$host.UI.RawUI.WindowTitle = ''RigWarden - Actualizando programas''' + "`r`n" + '$winget = ' + (ConvertTo-PsLiteral $Winget) + "`r`n"
    return $head + @'
Write-Host 'RigWarden - Actualizando todos los programas' -ForegroundColor Cyan
Write-Host 'No cierres esta ventana hasta que termine.' -ForegroundColor Yellow
Write-Host ''
& $winget upgrade --all --accept-package-agreements --accept-source-agreements --silent
Write-Host ''
Read-Host 'Terminado. Pulsa Enter para cerrar esta ventana'
'@
}

function Start-ScriptWindow([string]$Prefix, [string]$Content) {
    $file = Join-Path $script:DataDir ($Prefix + '-' + (Get-Timestamp) + '.ps1')
    [IO.File]::WriteAllText($file, $Content, (New-Object Text.UTF8Encoding($true)))
    Start-Process powershell.exe -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "' + $file + '"')
}

function Get-InstalledAppIds([string]$Winget) {
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $tmp = Join-Path $env:TEMP ('rigwarden-programas-' + (Get-Timestamp) + '.json')
    & $Winget export -o $tmp --accept-source-agreements 2>&1 | Out-Null
    if (Test-FileQuiet $tmp) {
        try {
            $j = [IO.File]::ReadAllText($tmp) | ConvertFrom-Json
            foreach ($s in @($j.Sources)) { foreach ($p in @($s.Packages)) { if ($p.PackageIdentifier) { [void]$set.Add([string]$p.PackageIdentifier) } } }
        } catch { }
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
    return , $set
}

function New-Brush([string]$Hex) { return (New-Object System.Windows.Media.BrushConverter).ConvertFromString($Hex) }

function New-WrapLabel([string]$Text) {
    # Etiqueta de una casilla: con TextBlock el texto largo pasa a la línea siguiente en vez de cortarse.
    $tb = New-Object System.Windows.Controls.TextBlock
    $tb.Text = $Text
    $tb.TextWrapping = [System.Windows.TextWrapping]::Wrap
    return $tb
}

function Build-AppsPanel {
    $panel = $script:UI.PanelApps
    $panel.Children.Clear()
    $script:AppChecks = @{}
    $script:AppStatus = @{}
    foreach ($cat in $script:AppCategories) {
        $h = New-Object System.Windows.Controls.TextBlock
        $h.Text = $cat.Nombre
        $h.FontSize = 16
        $h.FontWeight = [System.Windows.FontWeights]::SemiBold
        $h.Foreground = New-Brush '#1F4E79'
        $h.Margin = [System.Windows.Thickness]::new(0, 10, 0, 2)
        [void]$panel.Children.Add($h)

        $d = New-Object System.Windows.Controls.TextBlock
        $d.Text = $cat.Desc
        $d.TextWrapping = [System.Windows.TextWrapping]::Wrap
        $d.Foreground = New-Brush '#555555'
        $d.Margin = [System.Windows.Thickness]::new(0, 0, 0, 8)
        [void]$panel.Children.Add($d)

        $wrap = New-Object System.Windows.Controls.WrapPanel
        foreach ($app in @($script:AppCatalog | Where-Object { $_.Cat -eq $cat.Id })) {
            $card = New-Object System.Windows.Controls.Border
            $card.Background = New-Brush '#FFFFFF'
            $card.BorderBrush = New-Brush '#C9D3DD'
            $card.BorderThickness = [System.Windows.Thickness]::new(1)
            $card.CornerRadius = [System.Windows.CornerRadius]::new(6)
            $card.Padding = [System.Windows.Thickness]::new(10, 8, 10, 8)
            $card.Margin = [System.Windows.Thickness]::new(0, 0, 10, 10)
            $card.Width = 285

            $sp = New-Object System.Windows.Controls.StackPanel
            $cb = New-Object System.Windows.Controls.CheckBox
            $cb.Content = New-WrapLabel $app.Nombre
            $cb.FontWeight = [System.Windows.FontWeights]::SemiBold
            $cb.Tag = $app.Id
            $cb.Add_Click({ Invoke-Safe { Update-AppCount } })
            [void]$sp.Children.Add($cb)

            $tb = New-Object System.Windows.Controls.TextBlock
            $tb.Text = $app.Desc
            $tb.TextWrapping = [System.Windows.TextWrapping]::Wrap
            $tb.FontSize = 12
            $tb.Foreground = New-Brush '#444444'
            $tb.Margin = [System.Windows.Thickness]::new(20, 3, 0, 0)
            [void]$sp.Children.Add($tb)

            $st = New-Object System.Windows.Controls.TextBlock
            $st.Text = 'Ya instalado'
            $st.FontSize = 12
            $st.FontWeight = [System.Windows.FontWeights]::SemiBold
            $st.Foreground = New-Brush '#2E7D32'
            $st.Margin = [System.Windows.Thickness]::new(20, 4, 0, 0)
            $st.Visibility = [System.Windows.Visibility]::Collapsed
            [void]$sp.Children.Add($st)

            $card.Child = $sp
            [void]$wrap.Children.Add($card)
            $script:AppChecks[$app.Id] = $cb
            $script:AppStatus[$app.Id] = $st
        }
        [void]$panel.Children.Add($wrap)
    }
    Update-AppCount
}

function Get-SelectedApps {
    return @($script:AppCatalog | Where-Object { $script:AppChecks[$_.Id] -and $script:AppChecks[$_.Id].IsChecked })
}

# Segunda vía de detección. winget no siempre reconoce los programas que se instalan solo para tu usuario
# (Discord, Opera GX...) ni algunas apps de la Microsoft Store, así que también se mira la lista de
# programas instalados de Windows (Arp) y los paquetes de la Store (Appx).
$script:AppDetect = @{
    'Google.Chrome' = @{ Arp = '^Google Chrome$' }
    'Mozilla.Firefox.es-ES' = @{ Arp = '^Mozilla Firefox' }
    'Brave.Brave' = @{ Arp = '^Brave$' }
    'Opera.OperaGX' = @{ Arp = '^Opera GX' }
    'Vivaldi.Vivaldi' = @{ Arp = '^Vivaldi$' }
    'Valve.Steam' = @{ Arp = '^Steam$' }
    'EpicGames.EpicGamesLauncher' = @{ Arp = '^Epic Games Launcher$' }
    'ElectronicArts.EADesktop' = @{ Arp = '^EA app$' }
    'Ubisoft.Connect' = @{ Arp = '^Ubisoft Connect$' }
    'Blizzard.BattleNet' = @{ Arp = '^Battle\.net$' }
    'RockstarGames.Launcher' = @{ Arp = '^Rockstar Games Launcher$' }
    'GOG.Galaxy' = @{ Arp = '^GOG GALAXY' }
    'RiotGames.Valorant.EU' = @{ Arp = '^VALORANT$' }
    'RiotGames.LeagueOfLegends.EUW' = @{ Arp = '^League of Legends$' }
    '9MV0B5HZVK9Z' = @{ Appx = 'Microsoft.GamingApp' }
    'Playnite.Playnite' = @{ Arp = '^Playnite' }
    'Discord.Discord' = @{ Arp = '^Discord$' }
    'TeamSpeakSystems.TeamSpeakClient' = @{ Arp = '^TeamSpeak 3 Client' }
    'Telegram.TelegramDesktop' = @{ Arp = '^Telegram Desktop' }
    '9NKSQGP7F2NH' = @{ Appx = '5319275A.WhatsAppDesktop' }
    'REALiX.HWiNFO' = @{ Arp = '^HWiNFO' }
    'Guru3D.Afterburner' = @{ Arp = '^MSI Afterburner' }
    'OBSProject.OBSStudio' = @{ Arp = '^OBS Studio' }
    'CPUID.CPU-Z' = @{ Arp = 'CPU-Z' }
    'TechPowerUp.GPU-Z' = @{ Arp = 'GPU-Z' }
    'CrystalDewWorld.CrystalDiskInfo' = @{ Arp = '^CrystalDiskInfo' }
    'VideoLAN.VLC' = @{ Arp = '^VLC media player' }
    '9NCBCSZSJRSB' = @{ Appx = 'SpotifyAB.SpotifyMusic'; Arp = '^Spotify$' }
    '7zip.7zip' = @{ Arp = '^7-Zip' }
    'Bitwarden.Bitwarden' = @{ Arp = '^Bitwarden' }
    'Malwarebytes.Malwarebytes' = @{ Arp = '^Malwarebytes' }
    'Microsoft.PowerToys' = @{ Arp = '^PowerToys' }
    'voidtools.Everything' = @{ Arp = '^Everything( \d|$)' }
    'Notepad++.Notepad++' = @{ Arp = '^Notepad\+\+' }
}
$script:LocalArpNames = @()
$script:LocalAppx = $null

function Update-LocalAppInventory {
    $names = New-Object 'System.Collections.Generic.List[string]'
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                     'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                     'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        foreach ($e in @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)) {
            if ($e.DisplayName) { $names.Add(("$($e.DisplayName)").Trim()) }
        }
    }
    $script:LocalArpNames = $names.ToArray()
    $script:LocalAppx = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    try { foreach ($a in @(Get-AppxPackage -ErrorAction Stop)) { [void]$script:LocalAppx.Add([string]$a.Name) } } catch { }
}

function Test-AppInstalled($App) {
    if ($null -ne $script:InstalledApps -and $script:InstalledApps.Contains($App.Id)) { return $true }
    $d = $script:AppDetect[$App.Id]
    if (-not $d) { return $false }
    if ($d.Appx -and $null -ne $script:LocalAppx -and $script:LocalAppx.Contains($d.Appx)) { return $true }
    if ($d.Arp) { foreach ($n in $script:LocalArpNames) { if ($n -match $d.Arp) { return $true } } }
    return $false
}

function Update-AppCount {
    $n = @(Get-SelectedApps).Count
    if ($n -eq 0) { $script:UI.TxtAppsCount.Text = 'Ningún programa seleccionado.' }
    elseif ($n -eq 1) { $script:UI.TxtAppsCount.Text = '1 programa seleccionado.' }
    else { $script:UI.TxtAppsCount.Text = "$n programas seleccionados." }
    $script:UI.BtnAppsInstall.IsEnabled = ($n -gt 0)
}

function Select-RecommendedApps {
    foreach ($a in $script:AppCatalog) {
        if ($a.Recomendado -and -not (Test-AppInstalled $a)) { $script:AppChecks[$a.Id].IsChecked = $true }
    }
    Update-AppCount
}

function Clear-AppSelection {
    foreach ($cb in $script:AppChecks.Values) { $cb.IsChecked = $false }
    Update-AppCount
}

function Start-AppsCheck {
    $w = Get-Winget
    if (-not $w) { return }
    Set-Busy 'Comprobando qué programas tienes instalados (puede tardar hasta un minuto)...'
    $script:InstalledApps = Get-InstalledAppIds $w
    Update-LocalAppInventory
    $n = 0
    foreach ($a in $script:AppCatalog) {
        if (Test-AppInstalled $a) {
            $n++
            $script:AppStatus[$a.Id].Visibility = [System.Windows.Visibility]::Visible
            $script:AppChecks[$a.Id].IsChecked = $false
        } else {
            $script:AppStatus[$a.Id].Visibility = [System.Windows.Visibility]::Collapsed
        }
    }
    Update-AppCount
    Clear-Busy "Programas: tienes instalados $n de los $($script:AppCatalog.Count) del catálogo."
}

function Start-AppsInstall {
    $sel = @(Get-SelectedApps)
    if ($sel.Count -eq 0) { Show-Info 'Marca primero los programas que quieras instalar.'; return }
    $w = Get-Winget
    if (-not $w) { return }
    $list = ($sel | ForEach-Object { '  - ' + $_.Nombre }) -join "`n"
    $msg = "Se van a instalar estos programas:`n`n$list`n`nSe descargan de su fuente oficial a través de winget, el instalador de programas de Microsoft, y se instalan solos, sin tener que ir pulsando Siguiente.`n`nSe abrirá una ventana con el progreso: no la cierres hasta que termine. Mientras tanto puedes seguir usando RigWarden.`n`n¿Empezar?"
    if (-not (Ask-YesNo $msg)) { return }
    Start-ScriptWindow 'instalar' (New-InstallScriptText $w $sel)
    Add-ChangeLog 'Programas' ('Instalación lanzada: ' + (($sel | ForEach-Object { $_.Nombre }) -join ', ') + '. Para desinstalar, usa Configuración > Aplicaciones.') 'Info' @{}
    foreach ($a in $sel) { $script:AppChecks[$a.Id].IsChecked = $false }
    Update-AppCount
    Update-UndoGrid
    $script:UI.TxtStatus.Text = 'Instalación en marcha en otra ventana. Cuando termine, pulsa "Comprobar qué tengo instalado".'
}

function Start-AppsUpgrade {
    $w = Get-Winget
    if (-not $w) { return }
    $msg = "Se buscarán actualizaciones de todos los programas del PC que winget reconoce y se instalarán automáticamente.`n`nSe abrirá una ventana con el progreso. Conviene cerrar antes los programas que se vayan a actualizar (navegadores, Discord, launchers...).`n`n¿Continuar?"
    if (-not (Ask-YesNo $msg)) { return }
    Start-ScriptWindow 'actualizar' (New-UpgradeScriptText $w)
    Add-ChangeLog 'Programas' 'Actualización de todos los programas lanzada' 'Info' @{}
    Update-UndoGrid
    $script:UI.TxtStatus.Text = 'Actualización en marcha en otra ventana.'
}

# ----------------------------------------------------------------------------------------------
#  Módulo: Gaming (ajustes de Windows para jugar)
# ----------------------------------------------------------------------------------------------
$script:WinBuild      = 0
try { $script:WinBuild = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuild -ErrorAction Stop).CurrentBuild } catch { }
$script:GuidRegex     = '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}'
$script:HighPerfGuid  = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
$script:UltimateGuid  = 'e9a42b02-d5df-448d-aa00-03f14749eb61'
$script:DxKey         = 'HKCU:\Software\Microsoft\DirectX\UserGpuPreferences'
$script:HvciKey       = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
$script:PowerPlanFile = Join-Path $script:DataDir 'plan-energia.txt'
$script:IsLaptop      = $false
$script:GameChecks    = @{}
$script:GameStatus    = @{}

function Get-RegValueOr([string]$Key, [string]$Name, $Default) {
    try { return (Get-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction Stop).$Name } catch { return $Default }
}

function Get-DxSettings {
    $raw = "$(Get-RegValueOr $script:DxKey 'DirectXUserGlobalSettings' '')"
    $d = [ordered]@{}
    foreach ($part in $raw.Split(';')) {
        if ($part -match '^\s*([^=]+)=(.*)$') { $d[$Matches[1].Trim()] = $Matches[2].Trim() }
    }
    return $d
}

function ConvertTo-DxString($Settings) {
    $parts = @()
    foreach ($k in $Settings.Keys) { $parts += ($k + '=' + $Settings[$k]) }
    return (($parts -join ';') + ';')
}

function Set-DxSetting([string]$Name, [string]$Value, [string]$Descripcion) {
    $d = Get-DxSettings
    $d[$Name] = $Value
    Set-RegValueLogged 'Gaming' $Descripcion $script:DxKey 'DirectXUserGlobalSettings' (ConvertTo-DxString $d) 'String'
}

function Get-ActivePowerScheme {
    $o = (& powercfg.exe /getactivescheme) -join ' '
    if ($o -match $script:GuidRegex) { return $Matches[0].ToLowerInvariant() }
    return $null
}

function Get-OwnPowerPlan {
    if (Test-FileQuiet $script:PowerPlanFile) { return ([IO.File]::ReadAllText($script:PowerPlanFile)).Trim().ToLowerInvariant() }
    return ''
}

function Test-HighPerformancePlan {
    $a = Get-ActivePowerScheme
    if (-not $a) { return $false }
    $own = Get-OwnPowerPlan
    return ($a -eq $script:HighPerfGuid -or $a -eq $script:UltimateGuid -or ($own -and $a -eq $own))
}

function Set-HighPerformancePlan {
    $prev = Get-ActivePowerScheme
    $list = ((& powercfg.exe /list) -join "`n").ToLowerInvariant()
    $target = $null
    $own = Get-OwnPowerPlan
    if ($list.Contains($script:HighPerfGuid)) { $target = $script:HighPerfGuid }
    elseif ($own -and $list.Contains($own)) { $target = $own }
    else {
        # Algunos equipos esconden el plan de Alto rendimiento: se crea una copia.
        $out = (& powercfg.exe /duplicatescheme $script:HighPerfGuid) -join ' '
        if ($out -match $script:GuidRegex) {
            $target = $Matches[0].ToLowerInvariant()
            [IO.File]::WriteAllText($script:PowerPlanFile, $target)
        }
    }
    if (-not $target) { throw 'Windows no permite usar el plan de Alto rendimiento en este equipo (es habitual en portátiles con Modern Standby).' }
    & powercfg.exe /setactive $target | Out-Null
    Add-ChangeLog 'Gaming' 'Plan de energía cambiado a Alto rendimiento' 'PlanEnergia' @{ Anterior = $prev }
}

$script:GameTweaks = @(
    [pscustomobject]@{
        Id = 'gamemode'; Nombre = 'Modo de juego de Windows'; Impacto = 'Media'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'Windows da prioridad al juego que tienes abierto y evita que las actualizaciones se instalen o reinicien el PC mientras juegas.'
        Available = { $true }
        Test  = { (Get-RegValueOr 'HKCU:\Software\Microsoft\GameBar' 'AutoGameModeEnabled' 1) -eq 1 -and (Get-RegValueOr 'HKCU:\Software\Microsoft\GameBar' 'AllowAutoGameMode' 1) -eq 1 }
        Apply = {
            Set-RegValueLogged 'Gaming' 'Modo de juego activado' 'HKCU:\Software\Microsoft\GameBar' 'AutoGameModeEnabled' 1 'DWord'
            Set-RegValueLogged 'Gaming' 'Modo de juego permitido' 'HKCU:\Software\Microsoft\GameBar' 'AllowAutoGameMode' 1 'DWord'
        }
    },
    [pscustomobject]@{
        Id = 'hags'; Nombre = 'Programación de GPU acelerada por hardware'; Impacto = 'Media'; Reinicio = 'requiere reiniciar'; Recomendado = $true; Aviso = ''
        Desc = 'La tarjeta gráfica gestiona su propia memoria, lo que reduce algo el retraso. Necesaria para la Generación de fotogramas de NVIDIA (DLSS, en las RTX 40 y 50); en gráficas AMD e Intel modernas también es compatible.'
        Available = { $true }
        Test  = { (Get-RegValueOr 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' 'HwSchMode' 1) -eq 2 }
        Apply = { Set-RegValueLogged 'Gaming' 'Programación de GPU acelerada por hardware activada' 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' 'HwSchMode' 2 'DWord' }
    },
    [pscustomobject]@{
        Id = 'vrr'; Nombre = 'Frecuencia variable en todos los juegos'; Impacto = 'Media (con monitor G-Sync o FreeSync)'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'Si tu monitor tiene G-Sync o FreeSync, lo aplica también a los juegos antiguos que no lo traen: imagen más fluida y sin cortes. Sin un monitor compatible, no hace nada.'
        Available = { $true }
        Test  = { (Get-DxSettings)['VRROptimizeEnable'] -eq '1' }
        Apply = { Set-DxSetting 'VRROptimizeEnable' '1' 'Frecuencia variable activada en todos los juegos' }
    },
    [pscustomobject]@{
        Id = 'windowed'; Nombre = 'Optimizaciones para juegos en ventana'; Impacto = 'Media'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'Los juegos en modo ventana o "ventana sin bordes" funcionan como si estuvieran a pantalla completa: menos retraso y compatibles con frecuencia variable. Solo existe en Windows 11.'
        Available = { $script:WinBuild -ge 22621 }
        Test  = { (Get-DxSettings)['SwapEffectUpgradeEnable'] -eq '1' }
        Apply = { Set-DxSetting 'SwapEffectUpgradeEnable' '1' 'Optimizaciones para juegos en ventana activadas' }
    },
    [pscustomobject]@{
        Id = 'gamedvr'; Nombre = 'Quitar la grabación en segundo plano'; Impacto = 'Media'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'La Xbox Game Bar puede grabar sin parar los últimos segundos de partida, y eso consume rendimiento. Si usas Win + Alt + R para grabar clips con la Game Bar, no lo marques.'
        Available = { $true }
        Test  = { (Get-RegValueOr 'HKCU:\System\GameConfigStore' 'GameDVR_Enabled' 1) -eq 0 }
        Apply = {
            Set-RegValueLogged 'Gaming' 'Grabación en segundo plano de la Game Bar desactivada' 'HKCU:\System\GameConfigStore' 'GameDVR_Enabled' 0 'DWord'
            Set-RegValueLogged 'Gaming' 'Capturas de la Game Bar desactivadas' 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' 'AppCaptureEnabled' 0 'DWord'
        }
    },
    [pscustomobject]@{
        Id = 'power'; Nombre = 'Plan de energía de Alto rendimiento'; Impacto = 'Baja'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'El procesador se mantiene listo a máxima velocidad en lugar de ahorrar energía. En un PC de sobremesa apenas cambia el consumo; la mejora es pequeña, sobre todo en los mínimos de FPS.'
        Available = { $true }
        Test  = { Test-HighPerformancePlan }
        Apply = { Set-HighPerformancePlan }
    },
    [pscustomobject]@{
        Id = 'mouse'; Nombre = 'Quitar la aceleración del ratón'; Impacto = 'Alta en shooters'; Reinicio = 'requiere cerrar sesión'; Recomendado = $true; Aviso = ''
        Desc = 'Desactiva la "precisión del puntero mejorada". Así el ratón recorre siempre la misma distancia por cada movimiento de la mano, que es lo que necesitas para apuntar con precisión.'
        Available = { $true }
        Test  = { "$(Get-RegValueOr 'HKCU:\Control Panel\Mouse' 'MouseSpeed' '1')" -eq '0' }
        Apply = {
            Set-RegValueLogged 'Gaming' 'Aceleración del ratón desactivada (velocidad)' 'HKCU:\Control Panel\Mouse' 'MouseSpeed' '0' 'String'
            Set-RegValueLogged 'Gaming' 'Aceleración del ratón desactivada (umbral 1)' 'HKCU:\Control Panel\Mouse' 'MouseThreshold1' '0' 'String'
            Set-RegValueLogged 'Gaming' 'Aceleración del ratón desactivada (umbral 2)' 'HKCU:\Control Panel\Mouse' 'MouseThreshold2' '0' 'String'
        }
    },
    [pscustomobject]@{
        Id = 'sticky'; Nombre = 'Quitar el aviso de Teclas especiales'; Impacto = 'Comodidad'; Reinicio = 'requiere cerrar sesión'; Recomendado = $true; Aviso = ''
        Desc = 'Evita que, al pulsar Mayús cinco veces o mantenerla pulsada, salga la ventana de Teclas especiales y te saque del juego.'
        Available = { $true }
        Test  = { "$(Get-RegValueOr 'HKCU:\Control Panel\Accessibility\StickyKeys' 'Flags' '510')" -eq '506' }
        Apply = {
            Set-RegValueLogged 'Gaming' 'Atajo de Teclas especiales desactivado' 'HKCU:\Control Panel\Accessibility\StickyKeys' 'Flags' '506' 'String'
            Set-RegValueLogged 'Gaming' 'Atajo de Teclas de alternancia desactivado' 'HKCU:\Control Panel\Accessibility\ToggleKeys' 'Flags' '58' 'String'
            Set-RegValueLogged 'Gaming' 'Atajo de Teclas filtro desactivado' 'HKCU:\Control Panel\Accessibility\Keyboard Response' 'Flags' '122' 'String'
        }
    },
    [pscustomobject]@{
        Id = 'hvci'; Nombre = 'Desactivar la Integridad de memoria'; Impacto = 'Media (5-10 % en algunos juegos)'; Reinicio = 'requiere reiniciar'; Recomendado = $false
        Aviso = 'Reduce la seguridad: desactiva una protección contra el malware que ataca el núcleo de Windows. No lo recomendamos, y menos aún si el PC ha tenido alguna infección.'
        Desc = 'La Integridad de memoria (aislamiento del núcleo) protege Windows, pero en algunos juegos cuesta rendimiento. Solo para quien quiera exprimir hasta el último FPS sabiendo lo que pierde.'
        Available = { $true }
        Test  = { (Get-RegValueOr $script:HvciKey 'Enabled' 0) -ne 1 }
        Apply = { Set-RegValueLogged 'Gaming' 'Integridad de memoria desactivada' $script:HvciKey 'Enabled' 0 'DWord' }
    }
)

function Get-GamingChecks {
    $r = @()
    try {
        $mem = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction Stop)
        if ($mem.Count -gt 0) {
            $speed = ($mem | Measure-Object -Property ConfiguredClockSpeed -Maximum).Maximum
            $gb = [math]::Round((($mem | Measure-Object -Property Capacity -Sum).Sum) / 1GB)
            $ddr5 = @($mem | Where-Object { $_.SMBIOSMemoryType -eq 34 }).Count -gt 0
            $model = (@($mem | ForEach-Object { "$($_.PartNumber)".Trim() } | Where-Object { $_ } | Select-Object -Unique) -join ', ')
            $t = "Memoria RAM: $gb GB a $speed MHz"
            if ($model) { $t += " (modelo $model)" }
            $low = ($ddr5 -and $speed -le 4800) -or ((-not $ddr5) -and $speed -le 2666)
            if ($low) { $r += [pscustomobject]@{ Ok = $false; Texto = $t; Consejo = 'Parece la velocidad básica. Si tu memoria es más rápida (mira el modelo o la caja: 3200, 3600, 6000 MHz...), activa el perfil EXPO, XMP o DOCP en la BIOS. Es una de las mayores mejoras posibles, sobre todo con procesadores Ryzen.' } }
            else { $r += [pscustomobject]@{ Ok = $true; Texto = $t; Consejo = 'Funciona a una velocidad alta: el perfil EXPO/XMP parece activado.' } }
        }
    } catch { }
    try {
        $gpus = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop | Where-Object { $_.Name -notmatch 'Basic|Remote|Virtual|Parsec|Meta|Mirror|DisplayLink|Indirect' })
        # Gráficas integradas en el procesador (Ryzen con gráficos, Intel UHD/Iris/Arc integrada).
        $igpuPattern = '(?i)^AMD Radeon\(TM\) Graphics$|Radeon\(TM\) (Vega \d+|\d+M) Graphics|^AMD Radeon\(TM\) \d{3}M$|Intel\(R\) (UHD|HD|Iris)|^Intel\(R\) Graphics$|^Intel\(R\) Arc\(TM\) Graphics$'
        $hasDedicated = @($gpus | Where-Object { $_.Name -notmatch $igpuPattern }).Count -gt 0
        foreach ($g in $gpus) {
            $isIgpu = $hasDedicated -and ($g.Name -match $igpuPattern)
            $days = $null
            if ($g.DriverDate) { $days = [int]((Get-Date) - [datetime]$g.DriverDate).TotalDays }
            if ($isIgpu) { $t = "Gráfica integrada del procesador: $($g.Name) · driver $($g.DriverVersion)" }
            else { $t = "Gráfica: $($g.Name) · driver $($g.DriverVersion)" }
            if ($null -ne $days) { $t += " (de hace $days días)" }
            if ($isIgpu) {
                $r += [pscustomobject]@{ Ok = $true; Texto = $t; Consejo = 'Es la gráfica que viene dentro del procesador. Como tienes una tarjeta gráfica aparte, los juegos usan esa otra; esta no influye en el rendimiento.' }
            } elseif ($null -ne $days -and $days -gt 120) { $r += [pscustomobject]@{ Ok = $false; Texto = $t; Consejo = 'El driver tiene más de 4 meses. Actualízalo desde la NVIDIA App, AMD Software: Adrenalin o Intel Graphics: los drivers nuevos traen mejoras para los juegos recientes.' } }
            else { $r += [pscustomobject]@{ Ok = $true; Texto = $t; Consejo = 'El driver es reciente.' } }
            if ($g.CurrentRefreshRate) {
                $hz = [int]$g.CurrentRefreshRate
                $t2 = "Pantalla: $($g.CurrentHorizontalResolution) x $($g.CurrentVerticalResolution) a $hz Hz"
                if ($isIgpu -and -not $script:IsLaptop) {
                    $r += [pscustomobject]@{ Ok = $false; Texto = "$t2 (conectada a la gráfica integrada)"; Consejo = 'Esta pantalla está enchufada a la placa base, no a la tarjeta gráfica. Así los juegos rinden mucho peor. Conecta el cable del monitor a las salidas de la tarjeta gráfica (las de la parte de abajo de la caja, en horizontal).' }
                } elseif ($hz -le 60) { $r += [pscustomobject]@{ Ok = $false; Texto = $t2; Consejo = 'Si tu monitor es de 120, 144 Hz o más, Windows no lo está aprovechando. Ve a Configuración > Sistema > Pantalla > Pantalla avanzada y elige la frecuencia más alta. Usa un cable DisplayPort o HDMI 2.0 o superior.' } }
                else { $r += [pscustomobject]@{ Ok = $true; Texto = $t2; Consejo = 'Frecuencia de pantalla alta.' } }
            }
        }
    } catch { }
    try {
        $c = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='" + $env:SystemDrive + "'") -ErrorAction Stop
        if ($c -and $c.Size) {
            $pct = [math]::Round($c.FreeSpace / $c.Size * 100)
            $free = [math]::Round($c.FreeSpace / 1GB)
            $t = "Disco del sistema ($($env:SystemDrive)): $free GB libres ($pct %)"
            if ($pct -lt 15) { $r += [pscustomobject]@{ Ok = $false; Texto = $t; Consejo = 'Queda poco espacio: Windows y los juegos funcionan peor con menos de un 15 % libre. Mueve juegos a otro disco o borra lo que no uses.' } }
            else { $r += [pscustomobject]@{ Ok = $true; Texto = $t; Consejo = 'Espacio suficiente.' } }
        }
    } catch { }
    return $r
}

function Show-GamingChecks {
    $tb = $script:UI.TxtGameChecks
    $tb.Inlines.Clear()
    $checks = @(Get-GamingChecks)
    if ($checks.Count -eq 0) { $tb.Inlines.Add((New-Object System.Windows.Documents.Run 'No se ha podido leer la información del equipo.')); return }
    $first = $true
    foreach ($c in $checks) {
        if (-not $first) { $tb.Inlines.Add((New-Object System.Windows.Documents.LineBreak)); $tb.Inlines.Add((New-Object System.Windows.Documents.LineBreak)) }
        $first = $false
        $tag = New-Object System.Windows.Documents.Run
        $tag.FontWeight = [System.Windows.FontWeights]::SemiBold
        if ($c.Ok) { $tag.Text = 'Correcto · '; $tag.Foreground = New-Brush '#2E7D32' } else { $tag.Text = 'Mejorable · '; $tag.Foreground = New-Brush '#B26A00' }
        $tb.Inlines.Add($tag)
        $txt = New-Object System.Windows.Documents.Run ($c.Texto)
        $txt.FontWeight = [System.Windows.FontWeights]::SemiBold
        $tb.Inlines.Add($txt)
        $tb.Inlines.Add((New-Object System.Windows.Documents.LineBreak))
        $adv = New-Object System.Windows.Documents.Run ($c.Consejo)
        $adv.Foreground = New-Brush '#444444'
        $tb.Inlines.Add($adv)
    }
}

function Build-GamePanel {
    try { $script:IsLaptop = [bool](Get-CimInstance -ClassName Win32_Battery -ErrorAction Stop) } catch { $script:IsLaptop = $false }
    $panel = $script:UI.PanelGame
    $panel.Children.Clear()
    $script:GameChecks = @{}
    $script:GameStatus = @{}
    foreach ($t in $script:GameTweaks) {
        if ($t.Id -eq 'power' -and $script:IsLaptop) { $t.Recomendado = $false; $t.Aviso = 'Este equipo es un portátil: con este plan gastará bastante más batería.' }
    }
    $wrap = New-Object System.Windows.Controls.WrapPanel
    foreach ($t in $script:GameTweaks) {
        $card = New-Object System.Windows.Controls.Border
        $card.Background = New-Brush '#FFFFFF'
        $card.BorderBrush = New-Brush '#C9D3DD'
        $card.BorderThickness = [System.Windows.Thickness]::new(1)
        $card.CornerRadius = [System.Windows.CornerRadius]::new(6)
        $card.Padding = [System.Windows.Thickness]::new(10, 8, 10, 8)
        $card.Margin = [System.Windows.Thickness]::new(0, 0, 10, 10)
        $card.Width = 340
        $sp = New-Object System.Windows.Controls.StackPanel

        $cb = New-Object System.Windows.Controls.CheckBox
        $cb.Content = New-WrapLabel $t.Nombre
        $cb.FontWeight = [System.Windows.FontWeights]::SemiBold
        $cb.Tag = $t.Id
        $cb.Add_Click({ Invoke-Safe { Update-GameCount } })
        [void]$sp.Children.Add($cb)

        $d = New-Object System.Windows.Controls.TextBlock
        $d.Text = $t.Desc
        $d.TextWrapping = [System.Windows.TextWrapping]::Wrap
        $d.FontSize = 12
        $d.Foreground = New-Brush '#444444'
        $d.Margin = [System.Windows.Thickness]::new(20, 3, 0, 0)
        [void]$sp.Children.Add($d)

        $meta = 'Mejora: ' + $t.Impacto
        if ($t.Reinicio) { $meta += ' · ' + $t.Reinicio }
        if ($t.Recomendado) { $meta += ' · Recomendado' }
        $m = New-Object System.Windows.Controls.TextBlock
        $m.Text = $meta
        $m.TextWrapping = [System.Windows.TextWrapping]::Wrap
        $m.FontSize = 11
        $m.Foreground = New-Brush '#1F4E79'
        $m.Margin = [System.Windows.Thickness]::new(20, 4, 0, 0)
        [void]$sp.Children.Add($m)

        if ($t.Aviso) {
            $w = New-Object System.Windows.Controls.TextBlock
            $w.Text = 'Atención: ' + $t.Aviso
            $w.TextWrapping = [System.Windows.TextWrapping]::Wrap
            $w.FontSize = 12
            $w.Foreground = New-Brush '#A4262C'
            $w.Margin = [System.Windows.Thickness]::new(20, 4, 0, 0)
            [void]$sp.Children.Add($w)
        }

        $st = New-Object System.Windows.Controls.TextBlock
        $st.FontSize = 12
        $st.FontWeight = [System.Windows.FontWeights]::SemiBold
        $st.Margin = [System.Windows.Thickness]::new(20, 4, 0, 0)
        [void]$sp.Children.Add($st)

        $card.Child = $sp
        [void]$wrap.Children.Add($card)
        $script:GameChecks[$t.Id] = $cb
        $script:GameStatus[$t.Id] = $st
    }
    [void]$panel.Children.Add($wrap)
}

function Get-TweakState($Tweak) {
    $avail = $false; $active = $false
    try { $avail = [bool](& $Tweak.Available) } catch { $avail = $false }
    if ($avail) { try { $active = [bool](& $Tweak.Test) } catch { $active = $false } }
    return [pscustomobject]@{ Disponible = $avail; Activo = $active }
}

function Update-GameStatus {
    foreach ($t in $script:GameTweaks) {
        $s = Get-TweakState $t
        $cb = $script:GameChecks[$t.Id]
        $st = $script:GameStatus[$t.Id]
        if (-not $s.Disponible) {
            $st.Text = 'No disponible en tu versión de Windows'
            $st.Foreground = New-Brush '#888888'
            $cb.IsChecked = $false; $cb.IsEnabled = $false
        } elseif ($s.Activo) {
            $st.Text = 'Ya aplicado'
            $st.Foreground = New-Brush '#2E7D32'
            $cb.IsChecked = $false; $cb.IsEnabled = $false
        } else {
            $st.Text = 'Sin aplicar'
            $st.Foreground = New-Brush '#B26A00'
            $cb.IsEnabled = $true
        }
    }
    Update-GameCount
}

function Update-GameCount {
    $n = @($script:GameTweaks | Where-Object { $script:GameChecks[$_.Id].IsChecked }).Count
    if ($n -eq 0) { $script:UI.TxtGameCount.Text = 'Ningún ajuste seleccionado.' }
    elseif ($n -eq 1) { $script:UI.TxtGameCount.Text = '1 ajuste seleccionado.' }
    else { $script:UI.TxtGameCount.Text = "$n ajustes seleccionados." }
    $script:UI.BtnGameApply.IsEnabled = ($n -gt 0)
}

function Get-PendingRecommendedTweaks {
    return @($script:GameTweaks | Where-Object { $_.Recomendado -and $script:GameChecks[$_.Id].IsEnabled })
}

function Select-RecommendedTweaks {
    foreach ($t in (Get-PendingRecommendedTweaks)) { $script:GameChecks[$t.Id].IsChecked = $true }
    Update-GameCount
}

function Start-GameRefresh {
    Set-Busy 'Comprobando el equipo y los ajustes de juego...'
    Update-GameStatus
    Show-GamingChecks
    $act = @($script:GameTweaks | Where-Object { -not $script:GameChecks[$_.Id].IsEnabled -and $script:GameStatus[$_.Id].Text -eq 'Ya aplicado' }).Count
    Clear-Busy "Gaming: $act de $($script:GameTweaks.Count) ajustes ya aplicados."
}

function Invoke-GameTweaks([object[]]$Tweaks, [string]$Intro) {
    $Tweaks = @($Tweaks | Where-Object { $_ })
    if ($Tweaks.Count -eq 0) { Show-Info 'No hay nada que aplicar: los ajustes recomendados ya están aplicados.'; return }
    $names = ($Tweaks | ForEach-Object { '  - ' + $_.Nombre }) -join "`n"
    $msg = "$Intro`n`n$names`n`nCada cambio queda apuntado en la pestaña Deshacer para poder revertirlo cuando quieras."
    $warn = @($Tweaks | Where-Object { $_.Aviso })
    foreach ($w in $warn) { $msg += "`n`nAtención ($($w.Nombre)): $($w.Aviso)" }
    $msg += "`n`n¿Continuar?"
    $icon = 'Question'; if ($warn.Count -gt 0) { $icon = 'Warning' }
    if (-not (Ask-YesNo $msg $icon)) { return }
    Confirm-FirstChange
    Set-Busy 'Aplicando ajustes de juego...'
    $ok = @(); $fail = @(); $restart = @(); $logoff = @()
    foreach ($t in $Tweaks) {
        try {
            & $t.Apply
            $ok += $t.Nombre
            if ($t.Reinicio -like '*reiniciar*') { $restart += $t.Nombre }
            elseif ($t.Reinicio -like '*sesión*') { $logoff += $t.Nombre }
        } catch { $fail += ($t.Nombre + ': ' + $_.Exception.Message) }
    }
    Update-UndoGrid
    Update-GameStatus
    Clear-Busy ("Gaming: $($ok.Count) ajuste(s) aplicado(s).")
    $res = ''
    if ($ok.Count -gt 0)   { $res += "Aplicado:`n" + (($ok | ForEach-Object { '  - ' + $_ }) -join "`n") }
    if ($fail.Count -gt 0) { $res += "`n`nNo se pudo aplicar:`n" + (($fail | ForEach-Object { '  - ' + $_ }) -join "`n") }
    if ($restart.Count -gt 0) { $res += "`n`nReinicia el PC para que funcionen: " + ($restart -join ', ') + '.' }
    elseif ($logoff.Count -gt 0) { $res += "`n`nCierra sesión y vuelve a entrar (o reinicia) para que funcionen: " + ($logoff -join ', ') + '.' }
    Show-Info $res.Trim()
}

function Start-GameAuto {
    Invoke-GameTweaks (Get-PendingRecommendedTweaks) 'Se van a activar todos los ajustes recomendados para jugar que todavía no tienes:'
}

function Start-GameApplySelected {
    $sel = @($script:GameTweaks | Where-Object { $script:GameChecks[$_.Id].IsChecked })
    Invoke-GameTweaks $sel 'Se van a aplicar estos ajustes:'
}

# --- Pestaña: Limpieza (debloat) --------------------------------------------------------------
# Apps preinstaladas que se pueden quitar sin romper nada. Nunca se tocan: la Microsoft Store, el
# Instalador de aplicación (winget), Xbox y Game Bar, Calculadora, Fotos, Bloc de notas, Recortes,
# Terminal, Edge, Seguridad de Windows ni las bibliotecas del sistema (VCLibs, UI.Xaml...).
function New-BloatItem([string]$Id, [string]$Nombre, [string[]]$Pkg, [string]$Desc, [switch]$Rec) {
    return [pscustomobject]@{ Id = $Id; Nombre = $Nombre; Pkg = $Pkg; Desc = $Desc; Recomendado = [bool]$Rec }
}

$script:BloatApps = @(
    New-BloatItem 'news'      'Noticias de Microsoft'        @('Microsoft.BingNews')                 'Noticias de MSN con publicidad. Se pueden leer igual en el navegador.' -Rec
    New-BloatItem 'weather'   'El Tiempo de Microsoft'       @('Microsoft.BingWeather')              'App del tiempo de MSN. Si la usas a menudo, déjala.' -Rec
    New-BloatItem 'bingsrch'  'Búsqueda de Bing'             @('Microsoft.BingSearch')               'App que lleva las búsquedas de Windows a Bing. Quitarla no afecta a la búsqueda de archivos del PC.' -Rec
    New-BloatItem 'gethelp'   'Obtener ayuda'                @('Microsoft.GetHelp')                  'Chat de soporte de Microsoft. Casi nadie lo usa.' -Rec
    New-BloatItem 'tips'      'Consejos'                     @('Microsoft.Getstarted')               'Trucos y anuncios de funciones de Windows.' -Rec
    New-BloatItem 'solitaire' 'Microsoft Solitaire Collection' @('Microsoft.MicrosoftSolitaireCollection') 'Solitario con anuncios y suscripción de pago.' -Rec
    New-BloatItem 'feedback'  'Centro de opiniones'          @('Microsoft.WindowsFeedbackHub')       'Para enviar sugerencias a Microsoft.' -Rec
    New-BloatItem 'movies'    'Películas y TV'               @('Microsoft.ZuneVideo')                'Tienda de películas de Microsoft, ya cerrada. Para ver vídeos sirve el Reproductor multimedia o VLC.' -Rec
    New-BloatItem 'office'    'Microsoft 365 (Office)'       @('Microsoft.MicrosoftOfficeHub')       'No es Office: es un acceso a la web de Office y a la suscripción. Si tienes Office instalado, sigue funcionando igual.' -Rec
    New-BloatItem 'skype'     'Skype'                        @('Microsoft.SkypeApp')                 'Skype cerró en 2025; Microsoft lo sustituyó por Teams.' -Rec
    New-BloatItem 'people'    'Contactos'                    @('Microsoft.People')                   'Agenda de contactos antigua de Windows 10.' -Rec
    New-BloatItem 'maps'      'Mapas'                        @('Microsoft.WindowsMaps')              'Mapas sin conexión. Google Maps en el navegador hace lo mismo.' -Rec
    New-BloatItem 'mixedr'    'Portal de realidad mixta'     @('Microsoft.MixedReality.Portal')      'Solo sirve para las gafas de realidad mixta de Windows, ya descatalogadas.' -Rec
    New-BloatItem '3d'        'Visor 3D, Paint 3D y 3D Builder' @('Microsoft.Microsoft3DViewer', 'Microsoft.MSPaint', 'Microsoft.3DBuilder', 'Microsoft.Print3D') 'Apps de modelos 3D de Windows 10, abandonadas por Microsoft. El Paint de siempre no se toca.' -Rec
    New-BloatItem 'cortana'   'Cortana'                      @('Microsoft.549981C3F5F10')            'El asistente antiguo de Windows, ya retirado.' -Rec
    New-BloatItem 'oldw10'    'Apps antiguas de Windows 10'  @('Microsoft.Messaging', 'Microsoft.OneConnect', 'Microsoft.Wallet') 'Mensajería, Wi-Fi de pago y Cartera: restos de Windows 10 que ya no funcionan.' -Rec
    New-BloatItem 'clipchamp' 'Clipchamp'                    @('Clipchamp.Clipchamp')                'Editor de vídeo online. Quítalo si no editas vídeos.' -Rec
    New-BloatItem 'pad'       'Power Automate'               @('Microsoft.PowerAutomateDesktop')     'Para automatizar tareas de oficina. En un PC de casa no se usa.' -Rec
    New-BloatItem 'devhome'   'Dev Home'                     @('Microsoft.Windows.DevHome')          'Panel para programadores que Microsoft ha dejado de desarrollar.' -Rec
    New-BloatItem 'king'      'Juegos de King (Candy Crush...)' @('king.com.*')                      'Juegos con compras dentro que Windows instala por su cuenta como publicidad.' -Rec
    New-BloatItem 'todo'      'Microsoft To Do'              @('Microsoft.Todos')                    'Lista de tareas. Quítala solo si no la usas.'
    New-BloatItem 'teams'     'Microsoft Teams'              @('MicrosoftTeams', 'MSTeams')          'Chat y videollamadas. Quítalo solo si no lo usas para clase o trabajo.'
    New-BloatItem 'outlook'   'Outlook (nuevo), Correo y Calendario' @('Microsoft.OutlookForWindows', 'Microsoft.windowscommunicationsapps') 'Apps de correo de Windows. Quítalas solo si lees el correo en el navegador o con otro programa.'
    New-BloatItem 'phone'     'Enlace móvil'                 @('Microsoft.YourPhone')                'Conecta el móvil al PC para ver notificaciones y fotos. Quítalo solo si no lo usas.'
    New-BloatItem 'copilot'   'Copilot'                      @('Microsoft.Copilot')                  'El asistente de IA de Microsoft. Quítalo si no lo usas; se puede volver a instalar desde la Store.'
    New-BloatItem 'family'    'Microsoft Family Safety'      @('MicrosoftCorporationII.MicrosoftFamily') 'Control parental. Si gestionas la cuenta de un menor, déjalo.'
    New-BloatItem 'social'    'TikTok, Instagram, Facebook y Messenger' @('BytedancePte.Ltd.TikTok', 'Facebook.Instagram*', 'Facebook.Facebook*', 'FACEBOOK.*') 'A veces vienen preinstaladas como publicidad. Quítalas solo si no las usas en el PC.'
    New-BloatItem 'video'     'Disney+, Prime Video y Netflix' @('Disney.*', 'AmazonVideo.PrimeVideo', '4DF9E0F8.Netflix') 'Apps de series que a veces vienen preinstaladas. Quítalas solo si no las usas en el PC.'
    New-BloatItem 'linkedin'  'LinkedIn'                     @('7EE7776C.LinkedInforWindows')        'Red social profesional, a veces preinstalada.'
)

# Ajustes de privacidad y anuncios. Todos son valores del registro que se pueden deshacer.
$script:CdmKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'

function Test-RegValuesEqual([string]$Key, [string[]]$Names, $Value, $Default) {
    foreach ($n in $Names) { if ("$(Get-RegValueOr $Key $n $Default)" -ne "$Value") { return $false } }
    return $true
}

function Set-RegValuesLogged([string]$Descripcion, [string]$Key, [string[]]$Names, $Value) {
    foreach ($n in $Names) { Set-RegValueLogged 'Limpieza' "$Descripcion ($n)" $Key $n $Value 'DWord' }
}

$script:PrivTweaks = @(
    [pscustomobject]@{
        Id = 'ads'; Nombre = 'Quitar anuncios y sugerencias de Windows'; Impacto = 'Menos anuncios'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'Quita las "aplicaciones sugeridas" del menú Inicio, los consejos que aparecen como notificaciones y el contenido promocionado de Configuración.'
        Available = { $true }
        Test  = { Test-RegValuesEqual $script:CdmKey @('SubscribedContent-338388Enabled', 'SubscribedContent-338389Enabled', 'SubscribedContent-338393Enabled', 'SubscribedContent-353694Enabled', 'SubscribedContent-353696Enabled', 'SystemPaneSuggestionsEnabled', 'SoftLandingEnabled') 0 1 }
        Apply = { Set-RegValuesLogged 'Anuncios y sugerencias de Windows desactivados' $script:CdmKey @('SubscribedContent-338388Enabled', 'SubscribedContent-338389Enabled', 'SubscribedContent-338393Enabled', 'SubscribedContent-353694Enabled', 'SubscribedContent-353696Enabled', 'SystemPaneSuggestionsEnabled', 'SoftLandingEnabled') 0 }
    },
    [pscustomobject]@{
        Id = 'silent'; Nombre = 'Impedir que Windows instale apps de publicidad'; Impacto = 'Menos apps basura'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'Windows instala por su cuenta juegos y apps patrocinadas (Candy Crush, TikTok...). Con esto deja de hacerlo, y las que quites no vuelven.'
        Available = { $true }
        Test  = { Test-RegValuesEqual $script:CdmKey @('SilentInstalledAppsEnabled', 'PreInstalledAppsEnabled', 'OemPreInstalledAppsEnabled') 0 1 }
        Apply = { Set-RegValuesLogged 'Instalación automática de apps patrocinadas desactivada' $script:CdmKey @('SilentInstalledAppsEnabled', 'PreInstalledAppsEnabled', 'OemPreInstalledAppsEnabled') 0 }
    },
    [pscustomobject]@{
        Id = 'lock'; Nombre = 'Quitar anuncios de la pantalla de bloqueo'; Impacto = 'Menos anuncios'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'Quita los textos, curiosidades y anuncios que aparecen sobre la imagen de la pantalla de bloqueo. La imagen se mantiene.'
        Available = { $true }
        Test  = { Test-RegValuesEqual $script:CdmKey @('RotatingLockScreenOverlayEnabled', 'SubscribedContent-338387Enabled') 0 1 }
        Apply = { Set-RegValuesLogged 'Anuncios de la pantalla de bloqueo desactivados' $script:CdmKey @('RotatingLockScreenOverlayEnabled', 'SubscribedContent-338387Enabled') 0 }
    },
    [pscustomobject]@{
        Id = 'adid'; Nombre = 'Desactivar el identificador de publicidad'; Impacto = 'Privacidad'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'Windows asigna a tu cuenta un código para que las apps te muestren anuncios personalizados. Sin él, los anuncios siguen, pero no se basan en lo que haces.'
        Available = { $true }
        Test  = { (Get-RegValueOr 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' 'Enabled' 1) -eq 0 }
        Apply = { Set-RegValueLogged 'Limpieza' 'Identificador de publicidad desactivado' 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' 'Enabled' 0 'DWord' }
    },
    [pscustomobject]@{
        Id = 'tailored'; Nombre = 'Desactivar las experiencias personalizadas'; Impacto = 'Privacidad'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'Impide que Microsoft use tus datos de diagnóstico para mostrarte consejos, anuncios y recomendaciones a medida.'
        Available = { $true }
        Test  = { (Get-RegValueOr 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' 'TailoredExperiencesWithDiagnosticDataEnabled' 1) -eq 0 }
        Apply = { Set-RegValueLogged 'Limpieza' 'Experiencias personalizadas desactivadas' 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' 'TailoredExperiencesWithDiagnosticDataEnabled' 0 'DWord' }
    },
    [pscustomobject]@{
        Id = 'telemetry'; Nombre = 'Reducir los datos de diagnóstico al mínimo'; Impacto = 'Privacidad'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'Windows solo enviará a Microsoft los datos imprescindibles para las actualizaciones y la seguridad. En Configuración aparecerá el aviso "Tu organización administra algunas opciones": es normal.'
        Available = { $true }
        Test  = { (Get-RegValueOr 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry' 3) -eq 0 }
        Apply = { Set-RegValueLogged 'Limpieza' 'Datos de diagnóstico reducidos al mínimo' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry' 0 'DWord' }
    },
    [pscustomobject]@{
        Id = 'activity'; Nombre = 'Desactivar el historial de actividad'; Impacto = 'Privacidad'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'Windows deja de guardar qué programas y archivos abres y cuándo.'
        Available = { $true }
        Test  = { Test-RegValuesEqual 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' @('PublishUserActivities', 'UploadUserActivities') 0 1 }
        Apply = { Set-RegValuesLogged 'Historial de actividad desactivado' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' @('PublishUserActivities', 'UploadUserActivities') 0 }
    },
    [pscustomobject]@{
        Id = 'bing'; Nombre = 'Quitar los resultados de Bing del menú Inicio'; Impacto = 'Búsqueda más rápida'; Reinicio = 'requiere cerrar sesión'; Recomendado = $true; Aviso = ''
        Desc = 'Al buscar en el menú Inicio solo aparecerán tus programas, archivos y ajustes, sin resultados de internet. Es más rápido y no envía lo que escribes.'
        Available = { $true }
        Test  = { (Get-RegValueOr 'HKCU:\Software\Policies\Microsoft\Windows\Explorer' 'DisableSearchBoxSuggestions' 0) -eq 1 }
        Apply = { Set-RegValueLogged 'Limpieza' 'Resultados de Bing quitados del menú Inicio' 'HKCU:\Software\Policies\Microsoft\Windows\Explorer' 'DisableSearchBoxSuggestions' 1 'DWord' }
    },
    [pscustomobject]@{
        Id = 'widgets'; Nombre = 'Quitar Widgets y noticias de la barra de tareas'; Impacto = 'Menos programas en segundo plano'; Reinicio = 'requiere cerrar sesión'; Recomendado = $true; Aviso = ''
        Desc = 'Quita el panel de noticias, tiempo y bolsa de la barra de tareas (Widgets en Windows 11, "Noticias e intereses" en Windows 10). Además deja de consumir memoria en segundo plano.'
        Available = { $true }
        Test  = {
            if ($script:WinBuild -ge 22000) { (Get-RegValueOr 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh' 'AllowNewsAndInterests' 1) -eq 0 }
            else { (Get-RegValueOr 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds' 'EnableFeeds' 1) -eq 0 }
        }
        Apply = {
            if ($script:WinBuild -ge 22000) { Set-RegValueLogged 'Limpieza' 'Widgets desactivados' 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh' 'AllowNewsAndInterests' 0 'DWord' }
            else { Set-RegValueLogged 'Limpieza' 'Noticias e intereses desactivado' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds' 'EnableFeeds' 0 'DWord' }
        }
    },
    [pscustomobject]@{
        Id = 'setup'; Nombre = 'Quitar el aviso "Terminemos de configurar tu dispositivo"'; Impacto = 'Menos molestias'; Reinicio = ''; Recomendado = $true; Aviso = ''
        Desc = 'Es la pantalla azul que aparece tras algunas actualizaciones para ofrecerte OneDrive, Microsoft 365 o Game Pass.'
        Available = { $true }
        Test  = { (Get-RegValueOr 'HKCU:\Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement' 'ScoobeSystemSettingEnabled' 1) -eq 0 }
        Apply = { Set-RegValueLogged 'Limpieza' 'Aviso de terminar la configuración desactivado' 'HKCU:\Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement' 'ScoobeSystemSettingEnabled' 0 'DWord' }
    },
    [pscustomobject]@{
        Id = 'recall'; Nombre = 'Desactivar Recall'; Impacto = 'Privacidad'; Reinicio = 'requiere reiniciar'; Recomendado = $true; Aviso = ''
        Desc = 'Recall hace capturas de pantalla continuas para que puedas buscar "lo que viste". Solo existe en los PC Copilot+; en el resto no cambia nada.'
        Available = { $script:WinBuild -ge 26100 }
        Test  = { (Get-RegValueOr 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' 'DisableAIDataAnalysis' 0) -eq 1 }
        Apply = { Set-RegValueLogged 'Limpieza' 'Recall desactivado' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' 'DisableAIDataAnalysis' 1 'DWord' }
    },
    [pscustomobject]@{
        Id = 'copilot'; Nombre = 'Desactivar el Copilot integrado'; Impacto = 'Menos IA integrada'; Reinicio = 'requiere cerrar sesión'; Recomendado = $false; Aviso = ''
        Desc = 'Desactiva el Copilot integrado en Windows 11. En las versiones más nuevas Copilot es una app aparte: para quitarla del todo, márcala también en "Apps preinstaladas".'
        Available = { $script:WinBuild -ge 22000 }
        Test  = { (Get-RegValueOr 'HKCU:\Software\Policies\Microsoft\Windows\WindowsCopilot' 'TurnOffWindowsCopilot' 0) -eq 1 }
        Apply = { Set-RegValueLogged 'Limpieza' 'Copilot integrado desactivado' 'HKCU:\Software\Policies\Microsoft\Windows\WindowsCopilot' 'TurnOffWindowsCopilot' 1 'DWord' }
    }
)

# --- Tarjetas de ajustes ---
function New-TweakCards([object[]]$Tweaks, [hashtable]$Checks, [hashtable]$Status, [scriptblock]$OnClick, [string]$MetaLabel) {
    $wrap = New-Object System.Windows.Controls.WrapPanel
    foreach ($t in $Tweaks) {
        $card = New-Object System.Windows.Controls.Border
        $card.Background = New-Brush '#FFFFFF'
        $card.BorderBrush = New-Brush '#C9D3DD'
        $card.BorderThickness = [System.Windows.Thickness]::new(1)
        $card.CornerRadius = [System.Windows.CornerRadius]::new(6)
        $card.Padding = [System.Windows.Thickness]::new(10, 8, 10, 8)
        $card.Margin = [System.Windows.Thickness]::new(0, 0, 10, 10)
        $card.Width = 340
        $sp = New-Object System.Windows.Controls.StackPanel

        $cb = New-Object System.Windows.Controls.CheckBox
        $cb.Content = New-WrapLabel $t.Nombre
        $cb.FontWeight = [System.Windows.FontWeights]::SemiBold
        $cb.Tag = $t.Id
        $cb.Add_Click($OnClick)
        [void]$sp.Children.Add($cb)

        $d = New-Object System.Windows.Controls.TextBlock
        $d.Text = $t.Desc
        $d.TextWrapping = [System.Windows.TextWrapping]::Wrap
        $d.FontSize = 12
        $d.Foreground = New-Brush '#444444'
        $d.Margin = [System.Windows.Thickness]::new(20, 3, 0, 0)
        [void]$sp.Children.Add($d)

        $meta = ''
        if ($t.Impacto) { $meta = $MetaLabel + $t.Impacto }
        if ($t.Reinicio) { if ($meta) { $meta += ' · ' }; $meta += $t.Reinicio }
        if ($t.Recomendado) { if ($meta) { $meta += ' · ' }; $meta += 'Recomendado' }
        if ($meta) {
            $m = New-Object System.Windows.Controls.TextBlock
            $m.Text = $meta
            $m.TextWrapping = [System.Windows.TextWrapping]::Wrap
            $m.FontSize = 11
            $m.Foreground = New-Brush '#1F4E79'
            $m.Margin = [System.Windows.Thickness]::new(20, 4, 0, 0)
            [void]$sp.Children.Add($m)
        }

        if ($t.Aviso) {
            $w = New-Object System.Windows.Controls.TextBlock
            $w.Text = 'Atención: ' + $t.Aviso
            $w.TextWrapping = [System.Windows.TextWrapping]::Wrap
            $w.FontSize = 12
            $w.Foreground = New-Brush '#A4262C'
            $w.Margin = [System.Windows.Thickness]::new(20, 4, 0, 0)
            [void]$sp.Children.Add($w)
        }

        $st = New-Object System.Windows.Controls.TextBlock
        $st.FontSize = 12
        $st.FontWeight = [System.Windows.FontWeights]::SemiBold
        $st.Margin = [System.Windows.Thickness]::new(20, 4, 0, 0)
        [void]$sp.Children.Add($st)

        $card.Child = $sp
        [void]$wrap.Children.Add($card)
        $Checks[$t.Id] = $cb
        $Status[$t.Id] = $st
    }
    return $wrap
}

function Update-TweakCards([object[]]$Tweaks, [hashtable]$Checks, [hashtable]$Status, [string]$ActiveText) {
    foreach ($t in $Tweaks) {
        $s = Get-TweakState $t
        $cb = $Checks[$t.Id]
        $st = $Status[$t.Id]
        if (-not $s.Disponible) {
            $st.Text = 'No disponible en tu versión de Windows'
            $st.Foreground = New-Brush '#888888'
            $cb.IsChecked = $false; $cb.IsEnabled = $false
        } elseif ($s.Activo) {
            $st.Text = $ActiveText
            $st.Foreground = New-Brush '#2E7D32'
            $cb.IsChecked = $false; $cb.IsEnabled = $false
        } else {
            $st.Text = 'Sin aplicar'
            $st.Foreground = New-Brush '#B26A00'
            $cb.IsEnabled = $true
        }
    }
}

# --- Apps preinstaladas ---
function Get-InstalledBloat {
    $all = @()
    try { $all = @(Get-AppxPackage -ErrorAction Stop | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable }) } catch { return @() }
    $out = @()
    foreach ($b in $script:BloatApps) {
        $found = @()
        foreach ($p in $b.Pkg) { $found += @($all | Where-Object { $_.Name -like $p }) }
        $found = @($found | Sort-Object PackageFullName -Unique)
        if ($found.Count -gt 0) { $out += [pscustomobject]@{ Def = $b; Packages = $found } }
    }
    return $out
}

function Build-BloatPanel {
    $panel = $script:UI.PanelBloat
    $panel.Children.Clear()
    $script:BloatChecks = @{}
    $script:BloatFound = @{}
    $items = @(Get-InstalledBloat)
    if ($items.Count -eq 0) {
        $tb = New-Object System.Windows.Controls.TextBlock
        $tb.Text = 'No queda ninguna app preinstalada de la lista. Todo limpio.'
        $tb.Foreground = New-Brush '#2E7D32'
        $tb.FontWeight = [System.Windows.FontWeights]::SemiBold
        $tb.Margin = [System.Windows.Thickness]::new(0, 0, 0, 10)
        [void]$panel.Children.Add($tb)
        return
    }
    $wrap = New-Object System.Windows.Controls.WrapPanel
    foreach ($it in $items) {
        $b = $it.Def
        $card = New-Object System.Windows.Controls.Border
        $card.Background = New-Brush '#FFFFFF'
        $card.BorderBrush = New-Brush '#C9D3DD'
        $card.BorderThickness = [System.Windows.Thickness]::new(1)
        $card.CornerRadius = [System.Windows.CornerRadius]::new(6)
        $card.Padding = [System.Windows.Thickness]::new(10, 8, 10, 8)
        $card.Margin = [System.Windows.Thickness]::new(0, 0, 10, 10)
        $card.Width = 285
        $sp = New-Object System.Windows.Controls.StackPanel
        $cb = New-Object System.Windows.Controls.CheckBox
        $cb.Content = New-WrapLabel $b.Nombre
        $cb.FontWeight = [System.Windows.FontWeights]::SemiBold
        $cb.Tag = $b.Id
        $cb.Add_Click({ Invoke-Safe { Update-CleanCount } })
        [void]$sp.Children.Add($cb)
        $tb = New-Object System.Windows.Controls.TextBlock
        $tb.Text = $b.Desc
        $tb.TextWrapping = [System.Windows.TextWrapping]::Wrap
        $tb.FontSize = 12
        $tb.Foreground = New-Brush '#444444'
        $tb.Margin = [System.Windows.Thickness]::new(20, 3, 0, 0)
        [void]$sp.Children.Add($tb)
        $m = New-Object System.Windows.Controls.TextBlock
        if ($b.Recomendado) { $m.Text = 'Recomendado quitarla' } else { $m.Text = 'Quítala solo si no la usas' }
        $m.FontSize = 11
        $m.Foreground = New-Brush '#1F4E79'
        $m.Margin = [System.Windows.Thickness]::new(20, 4, 0, 0)
        [void]$sp.Children.Add($m)
        $card.Child = $sp
        [void]$wrap.Children.Add($card)
        $script:BloatChecks[$b.Id] = $cb
        $script:BloatFound[$b.Id] = $it
    }
    [void]$panel.Children.Add($wrap)
}

function Remove-BloatItem($Item) {
    # Se quita para tu usuario. No se borra la copia de Windows, así que se puede volver a instalar
    # desde la pestaña Deshacer o desde la Microsoft Store.
    $errors = @()
    foreach ($p in $Item.Packages) {
        try {
            Remove-AppxPackage -Package $p.PackageFullName -ErrorAction Stop
            Add-ChangeLog 'Limpieza' "App quitada: $($Item.Def.Nombre) ($($p.Name))" 'AppxEliminada' @{ Nombre = $Item.Def.Nombre; Paquete = $p.Name; PFN = $p.PackageFamilyName }
        } catch { $errors += "$($p.Name): $($_.Exception.Message)" }
    }
    if ($errors.Count -gt 0) { throw ($errors -join '; ') }
}

function Restore-AppxPackage($Datos) {
    try {
        Add-AppxPackage -RegisterByFamilyName -MainPackage $Datos.PFN -ErrorAction Stop
        return $true
    } catch {
        Start-Process ("ms-windows-store://pdp/?PFN=" + $Datos.PFN)
        return $false
    }
}

# --- Liberar espacio ---
function Get-TempTargets {
    return @(
        [pscustomobject]@{ Nombre = 'Archivos temporales de tu usuario'; Ruta = $env:TEMP },
        [pscustomobject]@{ Nombre = 'Archivos temporales de Windows'; Ruta = (Join-Path $env:SystemRoot 'Temp') },
        [pscustomobject]@{ Nombre = 'Descargas de Windows Update ya usadas'; Ruta = (Join-Path $env:SystemRoot 'SoftwareDistribution\Download') }
    )
}

function Get-OldFiles([string]$Path) {
    # Solo cuenta archivos de hace más de un día: los recientes pueden estar en uso por un instalador.
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return @() }
    $limit = (Get-Date).AddDays(-1)
    return @(Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $limit })
}

function Format-Size([double]$Bytes) {
    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N0} MB' -f ($Bytes / 1MB)) }
    return ('{0:N0} KB' -f ($Bytes / 1KB))
}

function Show-TempInfo {
    Set-Busy 'Calculando el espacio que ocupan los archivos temporales...'
    $lines = @(); $total = 0
    foreach ($t in (Get-TempTargets)) {
        $sum = 0
        foreach ($f in (Get-OldFiles $t.Ruta)) { $sum += $f.Length }
        $total += $sum
        $lines += "  $($t.Nombre): $(Format-Size $sum)"
    }
    $script:UI.TxtTempInfo.Text = "Se pueden liberar $(Format-Size $total):`n" + ($lines -join "`n")
    $script:UI.BtnTempClean.IsEnabled = ($total -gt 0)
    Clear-Busy "Limpieza: se pueden liberar $(Format-Size $total)."
}

function Start-TempClean {
    $msg = "Se van a borrar los archivos temporales de más de un día de antigüedad (los más recientes se dejan por si algún programa los está usando).`n`nSon archivos que Windows y los programas crean para trabajar y ya no necesitan: no se borra nada tuyo. Esto no se puede deshacer, pero tampoco hace falta.`n`n¿Continuar?"
    if (-not (Ask-YesNo $msg)) { return }
    Set-Busy 'Borrando archivos temporales...'
    $freed = 0; $skipped = 0
    foreach ($t in (Get-TempTargets)) {
        foreach ($f in (Get-OldFiles $t.Ruta)) {
            try { $len = $f.Length; Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $freed += $len } catch { $skipped++ }
        }
        if (Test-Path -LiteralPath $t.Ruta) {
            # Carpetas que han quedado vacías.
            Get-ChildItem -LiteralPath $t.Ruta -Recurse -Force -Directory -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length } -Descending |
                Where-Object { -not (Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue | Select-Object -First 1) } |
                ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
        }
    }
    Add-ChangeLog 'Limpieza' "Archivos temporales borrados: $(Format-Size $freed) liberados." 'Info' @{}
    Update-UndoGrid
    Clear-Busy "Limpieza: $(Format-Size $freed) liberados."
    $res = "Listo: se han liberado $(Format-Size $freed)."
    if ($skipped -gt 0) { $res += "`n`n$skipped archivo(s) estaban en uso y se han dejado; es normal." }
    Show-Info $res
    Show-TempInfo
}

# --- Selección y aplicación ---
function Update-CleanCount {
    $na = @($script:BloatChecks.Values | Where-Object { $_.IsChecked }).Count
    $nt = @($script:PrivTweaks | Where-Object { $script:PrivChecks[$_.Id].IsChecked }).Count
    $n = $na + $nt
    if ($n -eq 0) { $script:UI.TxtCleanCount.Text = 'Nada seleccionado.' }
    else {
        $parts = @()
        if ($na -gt 0) { $parts += "$na app(s)" }
        if ($nt -gt 0) { $parts += "$nt ajuste(s)" }
        $script:UI.TxtCleanCount.Text = ($parts -join ' y ') + ' seleccionado(s).'
    }
    $script:UI.BtnCleanApply.IsEnabled = ($n -gt 0)
}

function Build-PrivPanel {
    $panel = $script:UI.PanelPriv
    $panel.Children.Clear()
    $script:PrivChecks = @{}
    $script:PrivStatus = @{}
    [void]$panel.Children.Add((New-TweakCards $script:PrivTweaks $script:PrivChecks $script:PrivStatus { Invoke-Safe { Update-CleanCount } } ''))
}

function Update-CleanStatus {
    Build-BloatPanel
    Update-TweakCards $script:PrivTweaks $script:PrivChecks $script:PrivStatus 'Ya aplicado'
    Update-CleanCount
}

function Get-RecommendedClean {
    $apps = @($script:BloatFound.Values | Where-Object { $_.Def.Recomendado })
    $tweaks = @($script:PrivTweaks | Where-Object { $_.Recomendado -and $script:PrivChecks[$_.Id].IsEnabled })
    return [pscustomobject]@{ Apps = $apps; Tweaks = $tweaks }
}

function Select-CleanRecommended {
    $r = Get-RecommendedClean
    foreach ($a in $r.Apps) { $script:BloatChecks[$a.Def.Id].IsChecked = $true }
    foreach ($t in $r.Tweaks) { $script:PrivChecks[$t.Id].IsChecked = $true }
    Update-CleanCount
}

function Invoke-Clean([object[]]$Apps, [object[]]$Tweaks, [string]$Intro) {
    $Apps = @($Apps | Where-Object { $_ }); $Tweaks = @($Tweaks | Where-Object { $_ })
    if ($Apps.Count -eq 0 -and $Tweaks.Count -eq 0) { Show-Info 'No hay nada pendiente: las apps recomendadas ya están quitadas y los ajustes, aplicados.'; return }
    $msg = $Intro
    if ($Apps.Count -gt 0) { $msg += "`n`nApps que se quitarán:`n" + (($Apps | ForEach-Object { '  - ' + $_.Def.Nombre }) -join "`n") }
    if ($Tweaks.Count -gt 0) { $msg += "`n`nAjustes que se aplicarán:`n" + (($Tweaks | ForEach-Object { '  - ' + $_.Nombre }) -join "`n") }
    $msg += "`n`nTodo queda apuntado en la pestaña Deshacer. Las apps se pueden volver a instalar desde allí o desde la Microsoft Store.`n`n¿Continuar?"
    if (-not (Ask-YesNo $msg)) { return }
    Confirm-FirstChange
    $ok = @(); $fail = @(); $restart = @(); $logoff = @()
    foreach ($t in $Tweaks) {
        Set-Busy "Aplicando: $($t.Nombre)..."
        try {
            & $t.Apply
            $ok += $t.Nombre
            if ($t.Reinicio -like '*reiniciar*') { $restart += $t.Nombre }
            elseif ($t.Reinicio -like '*sesión*') { $logoff += $t.Nombre }
        } catch { $fail += ($t.Nombre + ': ' + $_.Exception.Message) }
    }
    foreach ($a in $Apps) {
        Set-Busy "Quitando: $($a.Def.Nombre)..."
        try { Remove-BloatItem $a; $ok += ('App quitada: ' + $a.Def.Nombre) }
        catch { $fail += ($a.Def.Nombre + ': ' + $_.Exception.Message) }
    }
    Update-UndoGrid
    Update-CleanStatus
    Clear-Busy ("Limpieza: $($ok.Count) cambio(s) hecho(s).")
    $res = ''
    if ($ok.Count -gt 0)   { $res += "Hecho:`n" + (($ok | ForEach-Object { '  - ' + $_ }) -join "`n") }
    if ($fail.Count -gt 0) { $res += "`n`nNo se pudo:`n" + (($fail | ForEach-Object { '  - ' + $_ }) -join "`n") }
    if ($restart.Count -gt 0) { $res += "`n`nReinicia el PC para que todo funcione: " + (($restart + $logoff) -join ', ') + '.' }
    elseif ($logoff.Count -gt 0) { $res += "`n`nCierra sesión y vuelve a entrar (o reinicia) para que funcionen: " + ($logoff -join ', ') + '.' }
    Show-Info $res.Trim()
}

function Start-CleanAuto {
    $r = Get-RecommendedClean
    Invoke-Clean $r.Apps $r.Tweaks 'Se va a hacer la limpieza recomendada: quitar las apps preinstaladas que casi nadie usa y desactivar anuncios y recopilación de datos.'
}

function Start-CleanApplySelected {
    $apps = @($script:BloatFound.Values | Where-Object { $script:BloatChecks[$_.Def.Id].IsChecked })
    $tweaks = @($script:PrivTweaks | Where-Object { $script:PrivChecks[$_.Id].IsChecked })
    Invoke-Clean $apps $tweaks 'Se va a aplicar lo que has seleccionado.'
}

function Start-CleanRefresh {
    Set-Busy 'Comprobando apps preinstaladas y ajustes de privacidad...'
    Update-CleanStatus
    $nApps = $script:BloatFound.Count
    $nPend = @($script:PrivTweaks | Where-Object { $script:PrivChecks[$_.Id].IsEnabled }).Count
    Clear-Busy "Limpieza: $nApps app(s) preinstalada(s) que se pueden quitar y $nPend ajuste(s) sin aplicar."
}

# --- Pestaña: Deshacer ------------------------------------------------------------------------
function Update-UndoGrid {
    $t = New-Table @('Id', 'Fecha', 'Modulo', 'Descripcion', 'Estado')
    $script:UndoList = @(Read-JsonList $script:LogFile)
    $script:UndoById = @{}
    foreach ($c in $script:UndoList) {
        $script:UndoById[$c.Id] = $c
        $estado = 'Aplicado'
        if ($c.Deshecho) { $estado = 'Deshecho' }
        elseif ($c.Tipo -eq 'Info') { $estado = 'Informativo' }
        elseif ($script:ReversibleTypes -notcontains $c.Tipo) { $estado = 'No reversible' }
        $r = $t.NewRow()
        $r['Id'] = $c.Id; $r['Fecha'] = $c.Fecha; $r['Modulo'] = $c.Modulo; $r['Descripcion'] = $c.Descripcion; $r['Estado'] = $estado
        $t.Rows.Add($r)
    }
    $t.DefaultView.Sort = 'Fecha DESC'
    $script:UndoTable = $t
    $script:UI.GridUndo.ItemsSource = $t.DefaultView
    Show-UndoDetail
}

function Get-SelectedUndo {
    $sel = $script:UI.GridUndo.SelectedItem
    if (-not $sel) { return $null }
    $id = [string]$sel.Row['Id']
    if ($script:UndoById.ContainsKey($id)) { return $script:UndoById[$id] }
    return $null
}

function Show-UndoDetail {
    $c = Get-SelectedUndo
    $script:UI.BtnUndo.IsEnabled = $false
    if (-not $c) {
        $script:UI.TxtUndoDetail.Text = 'Selecciona un cambio para deshacerlo. Los cambios más recientes aparecen arriba.'
        return
    }
    $txt = "$($c.Fecha) · $($c.Modulo)`n$($c.Descripcion)`n`n"
    if ($c.Deshecho) { $txt += 'Este cambio ya se deshizo.' }
    elseif ($c.Tipo -eq 'Info') { $txt += 'Es solo un aviso informativo; no hay nada que deshacer.' }
    elseif ($script:ReversibleTypes -notcontains $c.Tipo) { $txt += 'Este cambio no se puede deshacer automáticamente.' }
    else {
        $txt += 'Pulsa "Deshacer este cambio" para dejarlo como estaba.'
        if ($c.Tipo -eq 'ServicioEliminado') { $txt += ' En el caso de un servicio eliminado, hay que reiniciar el PC después.' }
        $script:UI.BtnUndo.IsEnabled = $true
    }
    $script:UI.TxtUndoDetail.Text = $txt
}

function Invoke-UndoSelected {
    $c = Get-SelectedUndo
    if (-not $c) { return }
    if (-not (Ask-YesNo "¿Deshacer este cambio?`n`n$($c.Descripcion)")) { return }
    $script:UndoNote = ''
    Undo-Change $c
    Update-UndoGrid
    $script:UI.TxtStatus.Text = "Cambio deshecho: $($c.Descripcion)"
    if ($c.Tipo -eq 'ServicioEliminado') { Show-Info 'Servicio restaurado. Reinicia el PC para que vuelva a funcionar.' }
    if ($script:UndoNote) { Show-Info $script:UndoNote }
}

# --- Arranque de la ventana -------------------------------------------------------------------
function Start-RigWarden {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Data
    Initialize-DataDir
    Load-Reviewed

    [xml]$xml = $script:Xaml
    $reader = New-Object System.Xml.XmlNodeReader $xml
    $window = [Windows.Markup.XamlReader]::Load($reader)
    $script:UI = @{ Window = $window }
    foreach ($node in $xml.SelectNodes('//*[@*[local-name()="Name"]]')) {
        $name = $node.Attributes | Where-Object { $_.LocalName -eq 'Name' } | Select-Object -First 1
        if ($name) { $script:UI[$name.Value] = $window.FindName($name.Value) }
    }

    $window.Title = "$AppName $AppVersion"
    $script:UI.TxtTitle.Text = $AppName
    $script:UI.TxtSubtitle.Text = 'Vigila lo que se ejecuta en tu PC, entiende qué es y decide tú. Todo se puede deshacer.'
    $intro = Get-IntroTexts
    $script:UI.TxtAutoIntro.Text = $intro.Auto
    $script:UI.TxtProcIntro.Text = $intro.Proc
    $script:UI.TxtSecIntro.Text  = $intro.Sec
    $script:UI.TxtCleanIntro.Text = $intro.Clean
    $script:UI.TxtGameIntro.Text = $intro.Game
    $script:UI.TxtAppsIntro.Text = $intro.Apps
    $script:UI.TxtUndoIntro.Text = $intro.Undo
    $script:UI.TxtHelp.Text      = Get-HelpText
    $script:UI.TxtStatus.Text    = 'Listo. Empieza por la pestaña "Inicio automático" y pulsa "Analizar".'

    # Inicio automático
    $script:UI.BtnAutoScan.Add_Click({ Invoke-Safe { Start-AutoScan } })
    $script:UI.GridAuto.Add_SelectionChanged({ Invoke-Safe { Show-AutoDetail } })
    $script:UI.ChkAutoRisk.Add_Click({ Invoke-Safe { Set-AutoFilter } })
    $script:UI.ChkAutoHideReviewed.Add_Click({ Invoke-Safe { Set-AutoFilter } })
    $script:UI.TxtAutoSearch.Add_TextChanged({ Invoke-Safe { Set-AutoFilter } })
    $script:UI.BtnAutoKeep.Add_Click({ Invoke-Safe { Invoke-AutoKeep } })
    $script:UI.BtnAutoDisable.Add_Click({ Invoke-Safe { Invoke-AutoUserAction 'Desactivar' } })
    $script:UI.BtnAutoEnable.Add_Click({ Invoke-Safe { Invoke-AutoUserAction 'Activar' } })
    $script:UI.BtnAutoDelete.Add_Click({ Invoke-Safe { Invoke-AutoUserAction 'Eliminar' } })
    $script:UI.BtnAutoOpen.Add_Click({ Invoke-Safe { $e = Get-SelectedAuto; if ($e) { Open-Location $e.Ruta } } })
    $script:UI.BtnAutoSearch.Add_Click({ Invoke-Safe { $e = Get-SelectedAuto; if ($e) { Search-Web $e.Nombre $e.Ruta } } })
    $script:UI.BtnAutoVT.Add_Click({ Invoke-Safe { $e = Get-SelectedAuto; if ($e) { Open-VirusTotal $e.Ruta } } })

    # Procesos
    $script:UI.BtnProcScan.Add_Click({ Invoke-Safe { Start-ProcScan } })
    $script:UI.GridProc.Add_SelectionChanged({ Invoke-Safe { Show-ProcDetail } })
    $script:UI.ChkProcRisk.Add_Click({ Invoke-Safe { Set-ProcFilter } })
    $script:UI.BtnProcKill.Add_Click({ Invoke-Safe { Invoke-ProcKill } })
    $script:UI.BtnProcOpen.Add_Click({ Invoke-Safe { $p = Get-SelectedProc; if ($p) { Open-Location $p.Ruta } } })
    $script:UI.BtnProcSearch.Add_Click({ Invoke-Safe { $p = Get-SelectedProc; if ($p) { Search-Web $p.Proceso $p.Ruta } } })
    $script:UI.BtnProcVT.Add_Click({ Invoke-Safe { $p = Get-SelectedProc; if ($p) { Open-VirusTotal $p.Ruta } } })

    # Seguridad
    $script:UI.BtnSecScan.Add_Click({ Invoke-Safe { Start-SecScan } })
    $script:UI.GridSec.Add_SelectionChanged({ Invoke-Safe { Show-SecDetail } })
    $script:UI.BtnSecFix.Add_Click({ Invoke-Safe { Invoke-SecFix } })
    $script:UI.BtnSecDefender.Add_Click({ Invoke-Safe { Start-Process 'windowsdefender:' } })

    # Limpieza
    Build-PrivPanel
    $script:UI.BtnCleanAuto.Add_Click({ Invoke-Safe { Start-CleanAuto } })
    $script:UI.BtnCleanApply.Add_Click({ Invoke-Safe { Start-CleanApplySelected } })
    $script:UI.BtnCleanRec.Add_Click({ Invoke-Safe { Select-CleanRecommended } })
    $script:UI.BtnCleanRefresh.Add_Click({ Invoke-Safe { Start-CleanRefresh } })
    $script:UI.BtnTempScan.Add_Click({ Invoke-Safe { Show-TempInfo } })
    $script:UI.BtnTempClean.Add_Click({ Invoke-Safe { Start-TempClean } })
    Invoke-Safe { Update-CleanStatus }

    # Gaming
    Build-GamePanel
    $script:UI.BtnGameAuto.Add_Click({ Invoke-Safe { Start-GameAuto } })
    $script:UI.BtnGameApply.Add_Click({ Invoke-Safe { Start-GameApplySelected } })
    $script:UI.BtnGameRec.Add_Click({ Invoke-Safe { Select-RecommendedTweaks } })
    $script:UI.BtnGameRefresh.Add_Click({ Invoke-Safe { Start-GameRefresh } })
    Invoke-Safe { Update-GameStatus; Show-GamingChecks }

    # Programas
    Build-AppsPanel
    $script:UI.BtnAppsInstall.Add_Click({ Invoke-Safe { Start-AppsInstall } })
    $script:UI.BtnAppsRecommended.Add_Click({ Invoke-Safe { Select-RecommendedApps } })
    $script:UI.BtnAppsClear.Add_Click({ Invoke-Safe { Clear-AppSelection } })
    $script:UI.BtnAppsCheck.Add_Click({ Invoke-Safe { Start-AppsCheck } })
    $script:UI.BtnAppsUpgrade.Add_Click({ Invoke-Safe { Start-AppsUpgrade } })

    # Deshacer
    $script:UI.GridUndo.Add_SelectionChanged({ Invoke-Safe { Show-UndoDetail } })
    $script:UI.BtnUndo.Add_Click({ Invoke-Safe { Invoke-UndoSelected } })
    $script:UI.BtnRestorePoint.Add_Click({ Invoke-Safe {
        Set-Busy 'Creando punto de restauración...'
        New-RestorePoint
        Clear-Busy 'Punto de restauración creado.'
        $script:RestoreChecked = $true
        Update-UndoGrid
        Show-Info 'Punto de restauración creado correctamente.'
    } })
    $script:UI.BtnOpenRstrui.Add_Click({ Invoke-Safe { Start-Process rstrui.exe } })
    $script:UI.BtnOpenBackups.Add_Click({ Invoke-Safe { Start-Process explorer.exe $script:BackupDir } })

    Show-AutoDetail
    Show-ProcDetail
    Show-SecDetail
    Update-UndoGrid

    [void]$window.ShowDialog()
}

# ----------------------------------------------------------------------------------------------
#  Punto de entrada
# ----------------------------------------------------------------------------------------------
if (-not (Test-Admin)) {
    Write-Host "$AppName necesita permisos de administrador. Acepta el aviso de Windows que va a aparecer." -ForegroundColor Yellow
    Remove-Item Env:RIGWARDEN_UTF8 -ErrorAction SilentlyContinue
    if ($PSCommandPath) { $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" }
    else { $arguments = "-NoProfile -ExecutionPolicy Bypass -Command `"irm '$RepoRawUrl' | iex`"" }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $arguments
} elseif ([Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    Write-Host 'Reiniciando en modo compatible con ventanas...' -ForegroundColor Yellow
    if ($PSCommandPath) { $arguments = "-STA -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" }
    else { $arguments = "-STA -NoProfile -ExecutionPolicy Bypass -Command `"irm '$RepoRawUrl' | iex`"" }
    Start-Process powershell.exe -ArgumentList $arguments
} else {
    Write-Host "Abriendo $AppName $AppVersion... (no cierres esta ventana mientras la uses)" -ForegroundColor Cyan
    Start-RigWarden
}
