#Requires -Version 5.1
<#
    RigWarden - el guardián de tu PC
    Herramienta para revisar qué arranca con Windows, comprobar la seguridad del equipo
    y deshacer cualquier cambio. Pensada para usuarios sin conocimientos técnicos.

    Uso (PowerShell):
        irm https://raw.githubusercontent.com/Jvillado29/rigwarden/estable/RigWarden.ps1 | iex

    Secciones: Inicio automático · Procesos · Seguridad · Limpieza · Gaming · Programas · Deshacer
#>

# ----------------------------------------------------------------------------------------------
#  Configuración
# ----------------------------------------------------------------------------------------------
$AppName    = 'RigWarden'
$AppVersion = '0.7.1'
# Repositorio oficial:
# Rama "estable": solo cambia cuando se publica una versión que ha pasado las pruebas.
$RepoRawUrl = 'https://raw.githubusercontent.com/Jvillado29/rigwarden/estable/RigWarden.ps1'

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

function Add-FlatItems($Item, $Out) {
    if ($null -eq $Item) { return }
    if ($Item -is [System.Array]) { foreach ($x in $Item) { Add-FlatItems $x $Out }; return }
    # PowerShell 5.1 guarda las listas anidadas como {"value": [...], "Count": N}: se abre el envoltorio.
    if ($Item -is [System.Management.Automation.PSCustomObject]) {
        $names = @($Item.PSObject.Properties | ForEach-Object { $_.Name })
        if ($names -contains 'value' -and $names -notcontains 'Id') { Add-FlatItems $Item.value $Out; return }
    }
    $Out.Add($Item)
}

function Read-JsonList([string]$Path) {
    # En Windows PowerShell 5.1, ConvertFrom-Json devuelve una lista JSON como un único objeto. Se lee en
    # una variable y se aplana; así también se arreglan los registros que se guardaron anidados.
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    try {
        $raw = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
        if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
        $obj = ConvertFrom-Json -InputObject $raw
        $out = New-Object 'System.Collections.Generic.List[object]'
        Add-FlatItems $obj $out
        return $out.ToArray()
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
        Ajuste      = $script:CurrentTweak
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
    if (-not (Test-Path -LiteralPath $KeyPath)) { New-Item -Path $KeyPath -Force -ErrorAction Stop | Out-Null }
    New-ItemProperty -LiteralPath $KeyPath -Name $Name -Value $Value -PropertyType $Kind -Force -ErrorAction Stop | Out-Null
    Add-ChangeLog $Modulo $Descripcion 'RegValor' @{ Key = $KeyPath; Name = $Name; Backup = $bk }
}

function Remove-RegValueLogged([string]$Modulo, [string]$Descripcion, [string]$KeyPath, [string]$Name) {
    $bk = Get-RegValueBackup $KeyPath $Name
    Remove-ItemProperty -LiteralPath $KeyPath -Name $Name -ErrorAction Stop
    Add-ChangeLog $Modulo $Descripcion 'RegValor' @{ Key = $KeyPath; Name = $Name; Backup = $bk }
}

$script:CurrentTweak = $null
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
    # En cmd, ^ escapa el carácter siguiente (C:\Program^ Files): se quita para leer la ruta real.
    $c = [regex]::Replace([Environment]::ExpandEnvironmentVariables($Command), '\^(.)', '$1')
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
        Title="RigWarden" Height="840" Width="1320" MinHeight="640" MinWidth="1080"
        WindowStartupLocation="CenterScreen" Background="#EDF1F4" Foreground="#17212B"
        FontFamily="Segoe UI Variable Text, Segoe UI" FontSize="13"
        UseLayoutRounding="True" TextOptions.TextFormattingMode="Display">
  <Window.Resources>
    <FontFamily x:Key="IconFont">Segoe Fluent Icons, Segoe MDL2 Assets</FontFamily>

    <Style TargetType="Button">
      <Setter Property="Padding" Value="14,7"/>
      <Setter Property="Margin" Value="0,0,8,8"/>
      <Setter Property="Background" Value="#FFFFFF"/>
      <Setter Property="Foreground" Value="#17212B"/>
      <Setter Property="BorderBrush" Value="#C3CDD6"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="ToolTipService.ShowOnDisabled" Value="True"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Grid>
              <Border x:Name="Ring" CornerRadius="6" BorderBrush="#0E9C78" BorderThickness="2" Margin="-3" Visibility="Collapsed"/>
              <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="4" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
                <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" RecognizesAccessKey="True"/>
              </Border>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Ring" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#F2F5F7"/><Setter Property="BorderBrush" Value="#9FAEBB"/></Trigger>
        <Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="#E4E9ED"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="#0E9C78"/>
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="BorderBrush" Value="#0E9C78"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#0B8667"/><Setter Property="BorderBrush" Value="#0B8667"/></Trigger>
        <Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="#097257"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="Danger" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Foreground" Value="#B4232F"/>
      <Setter Property="BorderBrush" Value="#E3AEB3"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#FCEDEE"/><Setter Property="BorderBrush" Value="#C9707A"/></Trigger>
      </Style.Triggers>
    </Style>

    <Style TargetType="CheckBox">
      <Setter Property="Foreground" Value="#17212B"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <Grid Background="Transparent">
              <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <Border x:Name="Box" Width="18" Height="18" CornerRadius="4" BorderThickness="1.5" BorderBrush="#8D9BA8" Background="White" VerticalAlignment="Top" Margin="0,1,0,0">
                <TextBlock x:Name="Mark" Text="&#xE73E;" FontFamily="{StaticResource IconFont}" FontSize="11" Foreground="White" HorizontalAlignment="Center" VerticalAlignment="Center" Visibility="Collapsed"/>
              </Border>
              <ContentPresenter x:Name="Cp" Grid.Column="1" Margin="8,0,0,0" VerticalAlignment="Center" RecognizesAccessKey="True"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="HasContent" Value="False"><Setter TargetName="Cp" Property="Margin" Value="0"/></Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Box" Property="BorderBrush" Value="#0E9C78"/></Trigger>
              <Trigger Property="IsChecked" Value="True"><Setter TargetName="Box" Property="Background" Value="#0E9C78"/><Setter TargetName="Box" Property="BorderBrush" Value="#0E9C78"/><Setter TargetName="Mark" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Box" Property="BorderBrush" Value="#0B7A5E"/><Setter TargetName="Box" Property="BorderThickness" Value="2.5"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.35"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style TargetType="TextBox">
      <Setter Property="BorderBrush" Value="#C3CDD6"/>
      <Setter Property="Background" Value="White"/>
      <Setter Property="Padding" Value="6,4"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
    </Style>

    <Style TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/>
      <Setter Property="IsReadOnly" Value="True"/>
      <Setter Property="SelectionMode" Value="Single"/>
      <Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/>
      <Setter Property="HorizontalGridLinesBrush" Value="#E6EBEF"/>
      <Setter Property="Background" Value="White"/>
      <Setter Property="RowBackground" Value="White"/>
      <Setter Property="BorderBrush" Value="#D9E0E6"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="RowHeaderWidth" Value="0"/>
      <Setter Property="MinRowHeight" Value="32"/>
      <Setter Property="ColumnHeaderHeight" Value="36"/>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="#F5F7F9"/>
      <Setter Property="Foreground" Value="#5A6876"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="Padding" Value="10,0"/>
      <Setter Property="BorderBrush" Value="#D9E0E6"/>
      <Setter Property="BorderThickness" Value="0,0,0,1"/>
    </Style>
    <Style TargetType="DataGridCell">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Padding" Value="10,6"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}">
              <ContentPresenter VerticalAlignment="Center"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="#CDEBE1"/><Setter Property="Foreground" Value="#17212B"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="RiskRow" TargetType="DataGridRow">
      <Style.Triggers>
        <DataTrigger Binding="{Binding Riesgo}" Value="Sospechoso"><Setter Property="Background" Value="#FBE4E6"/></DataTrigger>
        <DataTrigger Binding="{Binding Riesgo}" Value="Revisar"><Setter Property="Background" Value="#FDF1DC"/></DataTrigger>
        <DataTrigger Binding="{Binding Riesgo}" Value="Resto"><Setter Property="Background" Value="#F0F2F4"/></DataTrigger>
        <DataTrigger Binding="{Binding Estado}" Value="Desactivado"><Setter Property="Foreground" Value="#8A96A2"/></DataTrigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="StateRow" TargetType="DataGridRow">
      <Style.Triggers>
        <DataTrigger Binding="{Binding Estado}" Value="Problema"><Setter Property="Background" Value="#FBE4E6"/></DataTrigger>
        <DataTrigger Binding="{Binding Estado}" Value="Atención"><Setter Property="Background" Value="#FDF1DC"/></DataTrigger>
        <DataTrigger Binding="{Binding Estado}" Value="Correcto"><Setter Property="Background" Value="#E6F4EC"/></DataTrigger>
        <DataTrigger Binding="{Binding Estado}" Value="Info"><Setter Property="Background" Value="#E8F0FA"/></DataTrigger>
        <DataTrigger Binding="{Binding Estado}" Value="Deshecho"><Setter Property="Foreground" Value="#8A96A2"/></DataTrigger>
      </Style.Triggers>
    </Style>

    <Style x:Key="Detail" TargetType="Border">
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#D9E0E6"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="CornerRadius" Value="8"/>
      <Setter Property="Padding" Value="16,14"/>
      <Setter Property="Margin" Value="0,12,0,0"/>
    </Style>
    <Style x:Key="PageTitle" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe UI Variable Display, Segoe UI"/>
      <Setter Property="FontSize" Value="26"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Foreground" Value="#17212B"/>
      <Setter Property="Margin" Value="0,0,0,4"/>
    </Style>
    <Style x:Key="Intro" TargetType="TextBlock">
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="MaxWidth" Value="880"/>
      <Setter Property="HorizontalAlignment" Value="Left"/>
      <Setter Property="LineHeight" Value="20"/>
      <Setter Property="Margin" Value="0,0,0,16"/>
      <Setter Property="Foreground" Value="#5A6876"/>
    </Style>
    <Style x:Key="SectionTitle" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe UI Variable Display, Segoe UI"/>
      <Setter Property="FontSize" Value="17"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Foreground" Value="#17212B"/>
      <Setter Property="Margin" Value="0,18,0,2"/>
    </Style>
    <Style x:Key="SectionNote" TargetType="TextBlock">
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="MaxWidth" Value="880"/>
      <Setter Property="HorizontalAlignment" Value="Left"/>
      <Setter Property="Foreground" Value="#5A6876"/>
      <Setter Property="Margin" Value="0,0,0,10"/>
    </Style>

    <Style TargetType="TabControl">
      <Setter Property="TabStripPlacement" Value="Left"/>
      <Setter Property="Foreground" Value="#17212B"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabControl">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="224"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <Border Grid.Column="0" Background="#18232E">
                <DockPanel>
                  <StackPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="22,24,16,28">
                    <Grid Width="38" Height="38">
                      <TextBlock Text="&#xEA18;" FontFamily="{StaticResource IconFont}" FontSize="34" Foreground="#2FD6A6" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                      <TextBlock Text="&#xE890;" FontFamily="{StaticResource IconFont}" FontSize="12" Foreground="#2FD6A6" HorizontalAlignment="Center" VerticalAlignment="Center" Margin="0,0,0,2"/>
                    </Grid>
                    <StackPanel Margin="11,0,0,0" VerticalAlignment="Center">
                      <TextBlock Text="RigWarden" Foreground="White" FontSize="18" FontWeight="SemiBold" FontFamily="Segoe UI Variable Display, Segoe UI"/>
                      <TextBlock Text="{Binding Tag, RelativeSource={RelativeSource AncestorType=Window}}" Foreground="#8B9BAA" FontSize="11.5"/>
                    </StackPanel>
                  </StackPanel>
                  <TextBlock DockPanel.Dock="Bottom" Text="Todo lo que cambies queda apuntado en Deshacer." Foreground="#8B9BAA" FontSize="11.5" TextWrapping="Wrap" Margin="24,0,22,20"/>
                  <TabPanel IsItemsHost="True" Margin="12,0,12,0"/>
                </DockPanel>
              </Border>
              <Border Grid.Column="1" Padding="32,26,28,16">
                <ContentPresenter ContentSource="SelectedContent"/>
              </Border>
            </Grid>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="TabItem">
      <Setter Property="Foreground" Value="#17212B"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabItem">
            <Border x:Name="Bd" Background="Transparent" BorderBrush="Transparent" BorderThickness="1" CornerRadius="6" Margin="0,1" Padding="12,9" Width="200">
              <Grid>
                <Grid.ColumnDefinitions><ColumnDefinition Width="30"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                <Rectangle x:Name="Bar" Width="3" Height="18" RadiusX="1.5" RadiusY="1.5" Fill="#2FD6A6" HorizontalAlignment="Left" Margin="-12,0,0,0" Visibility="Collapsed"/>
                <TextBlock x:Name="Ico" Text="{Binding Tag, RelativeSource={RelativeSource TemplatedParent}}" FontFamily="{StaticResource IconFont}" FontSize="16" VerticalAlignment="Center" Foreground="#B3C0CB"/>
                <ContentPresenter x:Name="Hdr" Grid.Column="1" ContentSource="Header" VerticalAlignment="Center" TextElement.Foreground="#B3C0CB"/>
              </Grid>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="Bd" Property="Background" Value="#203040"/>
                <Setter TargetName="Hdr" Property="TextElement.Foreground" Value="#E6ECF1"/>
                <Setter TargetName="Ico" Property="Foreground" Value="#E6ECF1"/>
              </Trigger>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="Bd" Property="Background" Value="#263A4C"/>
                <Setter TargetName="Hdr" Property="TextElement.Foreground" Value="#FFFFFF"/>
                <Setter TargetName="Ico" Property="Foreground" Value="#2FD6A6"/>
                <Setter TargetName="Bar" Property="Visibility" Value="Visible"/>
              </Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Bd" Property="BorderBrush" Value="#2FD6A6"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
  </Window.Resources>

  <DockPanel>
    <Border DockPanel.Dock="Bottom" Background="#18232E" Padding="24,7">
      <DockPanel>
        <ProgressBar x:Name="BusyBar" DockPanel.Dock="Right" IsIndeterminate="True" Width="140" Height="4" Margin="16,0,0,0" Foreground="#2FD6A6" Background="#2A3A49" BorderThickness="0" VerticalAlignment="Center" Visibility="Collapsed"/>
        <Ellipse Width="7" Height="7" Fill="#2FD6A6" VerticalAlignment="Center" Margin="0,0,10,0"/>
        <TextBlock x:Name="TxtStatus" Foreground="#C9D3DC" FontSize="12" TextTrimming="CharacterEllipsis" VerticalAlignment="Center"/>
      </DockPanel>
    </Border>

    <TabControl x:Name="Tabs" Background="Transparent" BorderThickness="0">

      <TabItem Header="Inicio automático" Tag="&#xE7E8;">
        <Grid>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <StackPanel Grid.Row="0"><TextBlock Text="Inicio automático" Style="{StaticResource PageTitle}"/><TextBlock x:Name="TxtAutoIntro" Style="{StaticResource Intro}"/></StackPanel>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnAutoScan" Tag="scan" Style="{StaticResource Primary}" Content="Analizar"/>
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
                <TextBlock x:Name="TxtAutoDetail" TextWrapping="Wrap" Foreground="#17212B" LineHeight="20"/>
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

      <TabItem Header="Procesos" Tag="&#xE9D9;">
        <Grid>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <StackPanel Grid.Row="0"><TextBlock Text="Procesos" Style="{StaticResource PageTitle}"/><TextBlock x:Name="TxtProcIntro" Style="{StaticResource Intro}"/></StackPanel>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnProcScan" Tag="scan" Style="{StaticResource Primary}" Content="Analizar procesos (5 segundos)"/>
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
                <TextBlock x:Name="TxtProcDetail" TextWrapping="Wrap" Foreground="#17212B" LineHeight="20"/>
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

      <TabItem Header="Seguridad" Tag="&#xEA18;">
        <Grid>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <StackPanel Grid.Row="0"><TextBlock Text="Seguridad" Style="{StaticResource PageTitle}"/><TextBlock x:Name="TxtSecIntro" Style="{StaticResource Intro}"/></StackPanel>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnSecScan" Tag="scan" Style="{StaticResource Primary}" Content="Comprobar"/>
            <Button x:Name="BtnSecDefender" Content="Abrir Seguridad de Windows"/>
            <TextBlock x:Name="TxtSecSummary" Margin="8,8,0,8" FontWeight="SemiBold"/>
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
                <TextBlock x:Name="TxtSecDetail" TextWrapping="Wrap" Foreground="#17212B" LineHeight="20"/>
              </ScrollViewer>
              <WrapPanel Grid.Column="1" VerticalAlignment="Top">
                <Button x:Name="BtnSecFix" Style="{StaticResource Primary}" Content="Solucionar"/>
              </WrapPanel>
            </Grid>
          </Border>
        </Grid>
      </TabItem>

      <TabItem Header="Limpieza" Tag="&#xE75C;">
        <Grid>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <StackPanel Grid.Row="0"><TextBlock Text="Limpieza" Style="{StaticResource PageTitle}"/><TextBlock x:Name="TxtCleanIntro" Style="{StaticResource Intro}"/></StackPanel>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnCleanAuto" Style="{StaticResource Primary}" Content="Limpieza recomendada" ToolTip="Quita las apps preinstaladas recomendadas y aplica todos los ajustes recomendados de privacidad y anuncios."/>
            <Button x:Name="BtnCleanApply" Content="Aplicar seleccionados"/>
            <Button x:Name="BtnCleanRec" Content="Marcar los recomendados"/>
            <Button x:Name="BtnCleanRefresh" Content="Comprobar estado"/>
            <TextBlock x:Name="TxtCleanCount" Margin="8,6,0,8" FontWeight="SemiBold"/>
          </WrapPanel>
          <ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto">
            <StackPanel Margin="0,0,8,0">
              <TextBlock Text="Apps preinstaladas" Style="{StaticResource SectionTitle}" Margin="0,0,0,2"/>
              <TextBlock Text="Solo aparecen las que tienes instaladas. Las apps importantes (Microsoft Store, Xbox, Calculadora, Fotos, Seguridad de Windows...) nunca se tocan." Style="{StaticResource SectionNote}"/>
              <StackPanel x:Name="PanelBloat"/>
              <TextBlock Text="Privacidad y anuncios" Style="{StaticResource SectionTitle}"/>
              <TextBlock Text="Ajustes de Windows para quitar publicidad y reducir los datos que se envían a Microsoft. No afectan a la seguridad ni a las actualizaciones." Style="{StaticResource SectionNote}"/>
              <StackPanel x:Name="PanelPriv"/>
              <TextBlock Text="Liberar espacio" Style="{StaticResource SectionTitle}" Margin="0,18,0,8"/>
              <Border Style="{StaticResource Detail}" Margin="0,0,12,12" MaxWidth="732" HorizontalAlignment="Left">
                <StackPanel>
                  <TextBlock x:Name="TxtTempInfo" TextWrapping="Wrap" Text="Pulsa &quot;Calcular espacio&quot; para ver cuánto ocupan los archivos temporales que ya no hacen falta."/>
                  <WrapPanel Margin="0,8,0,0">
                    <Button x:Name="BtnTempScan" Tag="scan" Content="Calcular espacio"/>
                    <Button x:Name="BtnTempClean" Content="Borrar archivos temporales" IsEnabled="False"/>
                  </WrapPanel>
                </StackPanel>
              </Border>
            </StackPanel>
          </ScrollViewer>
        </Grid>
      </TabItem>

      <TabItem Header="Gaming" Tag="&#xE7FC;">
        <Grid>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <StackPanel Grid.Row="0"><TextBlock Text="Gaming" Style="{StaticResource PageTitle}"/><TextBlock x:Name="TxtGameIntro" Style="{StaticResource Intro}"/></StackPanel>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnGameAuto" Style="{StaticResource Primary}" Content="Optimizar automáticamente" ToolTip="Activa de una vez todos los ajustes recomendados que todavía no tienes."/>
            <Button x:Name="BtnGameApply" Content="Aplicar seleccionados"/>
            <Button x:Name="BtnGameRec" Content="Marcar los recomendados"/>
            <Button x:Name="BtnGameRefresh" Content="Comprobar estado"/>
            <TextBlock x:Name="TxtGameCount" Margin="8,6,0,8" FontWeight="SemiBold"/>
          </WrapPanel>
          <ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto">
            <StackPanel Margin="0,0,8,0">
              <TextBlock Text="Estado del equipo" Style="{StaticResource SectionTitle}" Margin="0,0,0,8"/>
              <Border Style="{StaticResource Detail}" Margin="0,0,12,6" MaxWidth="1104" HorizontalAlignment="Left">
                <StackPanel x:Name="PanelGameChecks"/>
              </Border>
              <TextBlock Text="Ajustes de Windows para jugar" Style="{StaticResource SectionTitle}" Margin="0,22,0,10"/>
              <StackPanel x:Name="PanelGame"/>
            </StackPanel>
          </ScrollViewer>
        </Grid>
      </TabItem>

      <TabItem Header="Programas" Tag="&#xE71D;">
        <Grid>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <StackPanel Grid.Row="0"><TextBlock Text="Programas" Style="{StaticResource PageTitle}"/><TextBlock x:Name="TxtAppsIntro" Style="{StaticResource Intro}"/></StackPanel>
          <WrapPanel Grid.Row="1">
            <Button x:Name="BtnAppsInstall" Style="{StaticResource Primary}" Content="Instalar seleccionados"/>
            <Button x:Name="BtnAppsRecommended" Content="Marcar la selección recomendada" ToolTip="Marca una selección básica para un PC de juegos: Firefox, Steam, Epic, Discord, HWiNFO, VLC, 7-Zip y Bitwarden."/>
            <Button x:Name="BtnAppsClear" Content="Desmarcar todo"/>
            <Button x:Name="BtnAppsCheck" Tag="scan" Content="Comprobar qué tengo instalado"/>
            <Button x:Name="BtnAppsUpgrade" Content="Actualizar todos mis programas"/>
            <TextBlock x:Name="TxtAppsCount" Margin="8,6,0,8" FontWeight="SemiBold"/>
          </WrapPanel>
          <ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto">
            <StackPanel x:Name="PanelApps" Margin="0,0,8,0"/>
          </ScrollViewer>
        </Grid>
      </TabItem>

      <TabItem Header="Deshacer" Tag="&#xE7A7;">
        <Grid>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <StackPanel Grid.Row="0"><TextBlock Text="Deshacer" Style="{StaticResource PageTitle}"/><TextBlock x:Name="TxtUndoIntro" Style="{StaticResource Intro}"/></StackPanel>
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

      <TabItem Header="Informe" Tag="&#xE8A5;">
        <ScrollViewer VerticalScrollBarVisibility="Auto">
          <StackPanel MaxWidth="900" HorizontalAlignment="Left">
            <TextBlock Text="Informe del PC" Style="{StaticResource PageTitle}"/>
            <TextBlock x:Name="TxtReportIntro" Style="{StaticResource Intro}"/>
            <Border Style="{StaticResource Detail}" Margin="0,0,0,14">
              <StackPanel>
                <TextBlock Text="Qué incluir" Style="{StaticResource SectionTitle}" Margin="0,0,0,10"/>
                <CheckBox x:Name="ChkRepProc" Content="Procesos en marcha (tarda 5 segundos más; no toques el PC mientras)" IsChecked="True" Margin="0,0,0,10"/>
                <CheckBox x:Name="ChkRepPrivate" Content="Datos que te identifican: tu nombre de usuario y el nombre del equipo"/>
                <TextBlock Style="{StaticResource SectionNote}" Margin="26,4,0,0" Text="Déjalo sin marcar si vas a mandar el informe a otra persona: en las rutas de archivos aparecerá &lt;usuario&gt; en lugar de tu nombre."/>
              </StackPanel>
            </Border>
            <WrapPanel>
              <Button x:Name="BtnReport" Tag="scan" Style="{StaticResource Primary}" Content="Crear informe"/>
              <Button x:Name="BtnReportOpen" Content="Abrir el último informe" IsEnabled="False"/>
              <Button x:Name="BtnReportCopy" Content="Copiar resumen en texto" IsEnabled="False" ToolTip="Copia una versión corta del informe para pegarla en un chat o un correo."/>
            </WrapPanel>
            <TextBlock x:Name="TxtReportResult" TextWrapping="Wrap" Foreground="#17212B" Margin="0,6,0,0"/>
          </StackPanel>
        </ScrollViewer>
      </TabItem>

      <TabItem Header="Ayuda" Tag="&#xE897;">
        <ScrollViewer VerticalScrollBarVisibility="Auto">
          <StackPanel>
            <TextBlock Text="Ayuda" Style="{StaticResource PageTitle}" Margin="0,0,0,12"/>
            <TextBlock x:Name="TxtHelp" TextWrapping="Wrap" MaxWidth="880" HorizontalAlignment="Left" LineHeight="21"/>
          </StackPanel>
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
        Report = 'Crea un resumen de tu PC en una página que se abre en el navegador: los componentes y la versión de Windows, el estado de seguridad, lo que arranca solo y lo que conviene revisar, el estado para jugar y los ajustes que ha hecho RigWarden. Sirve para guardarlo o para mandárselo a alguien que te esté ayudando. Se guarda en tu Escritorio y no se envía a ningún sitio.'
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

== Informe ==

La pestaña Informe crea una página con el resumen del PC: componentes, seguridad, lo que arranca solo, procesos, estado para jugar y ajustes aplicados. Se guarda en el Escritorio y se abre en el navegador; desde ahí puedes imprimirla o guardarla en PDF. Por defecto no incluye tu nombre de usuario ni el nombre del equipo, para que puedas mandársela a otra persona sin problema.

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

# --- Trabajo en segundo plano -----------------------------------------------------------------
# Las tareas lentas (analizar, medir procesos, consultar winget...) se hacen en otro hilo para que la
# ventana no se congele. El trabajo no toca la ventana: devuelve datos y la ventana los pinta al final.
$script:BgSession = $null
$script:BgJob     = $null
$script:BgState   = [hashtable]::Synchronized(@{ Message = '' })
$script:BgSkipVars = @('UI', 'BgSession', 'BgJob', 'BgState', 'Error', 'input', 'args', 'this', '_', 'PSItem', 'MyInvocation',
    'PSBoundParameters', 'ExecutionContext', 'Host', 'PID', 'PSHOME', 'ShellId', 'StackTrace', 'true', 'false', 'null',
    'PSCmdlet', 'PSScriptRoot', 'PSCommandPath', 'PWD', 'HOME', 'PSVersionTable', 'PSCulture', 'PSUICulture', 'NestedPromptLevel',
    'LASTEXITCODE', 'Matches', 'ConsoleFileName', 'PSEdition', 'IsCoreCLR', 'IsWindows', 'IsLinux', 'IsMacOS', 'foreach', 'switch', 'sender', 'EventArgs', 'Event', 'EventSubscriber', 'SourceArgs', 'SourceEventArgs')

function Test-UiValue($Value) {
    if ($null -eq $Value) { return $false }
    if ($Value -is [System.Windows.Threading.DispatcherObject]) { return $true }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($v in @($Value.Values)) { if ($v -is [System.Windows.Threading.DispatcherObject]) { return $true } }
    }
    return $false
}

function New-BackgroundPowerShell {
    # Prepara un PowerShell aparte con todas las funciones de RigWarden y una copia de sus datos.
    if (-not $script:BgSession) {
        $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
        $existing = @{}
        foreach ($c in $iss.Commands) { $existing[$c.Name] = $true }
        foreach ($f in @(Get-ChildItem -Path Function:)) {
            if ($f.Name -match ':' -or -not $f.ScriptBlock -or $existing.ContainsKey($f.Name) -or $f.Name -in @('Set-Busy', 'Update-UI')) { continue }
            $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($f.Name, $f.Definition)))
        }
        # Dentro del segundo plano, los mensajes de progreso se guardan en lugar de escribirse en la ventana.
        $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry('Set-Busy', 'param([string]$Message) $BgState.Message = $Message')))
        $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry('Update-UI', '')))
        $script:BgSession = $iss
    }
    $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($script:BgSession)
    $rs.ApartmentState = [System.Threading.ApartmentState]::STA
    $rs.Open()
    foreach ($v in @(Get-Variable -Scope Script -ErrorAction SilentlyContinue)) {
        if ($script:BgSkipVars -contains $v.Name) { continue }
        if (($v.Options -band [System.Management.Automation.ScopedItemOptions]::Constant) -or ($v.Options -band [System.Management.Automation.ScopedItemOptions]::ReadOnly)) { continue }
        if (Test-UiValue $v.Value) { continue }
        try { $rs.SessionStateProxy.SetVariable($v.Name, $v.Value) } catch { }
    }
    $rs.SessionStateProxy.SetVariable('BgState', $script:BgState)
    $ps = [System.Management.Automation.PowerShell]::Create()
    $ps.Runspace = $rs
    return $ps
}

function Set-BackgroundUi([bool]$On) {
    $script:UI.BusyBar.Visibility = $(if ($On) { 'Visible' } else { 'Collapsed' })
    foreach ($b in @($script:UI.Values)) {
        if ($b -is [System.Windows.Controls.Button] -and "$($b.Tag)" -eq 'scan') { $b.IsEnabled = -not $On }
    }
}

function Start-Background {
    # Ejecuta $Work en segundo plano y, al terminar, llama a $Done con lo que devuelva.
    param([string]$Message, [scriptblock]$Work, [scriptblock]$Done, [object[]]$Arguments = @())
    if ($script:BgJob) { Show-Info 'RigWarden está terminando otra tarea. Espera a que acabe (lo verás abajo, en la barra de estado).'; return }
    $script:BgState.Message = $Message
    $script:UI.TxtStatus.Text = $Message
    Set-BackgroundUi $true
    $ps = New-BackgroundPowerShell
    [void]$ps.AddScript($Work.ToString())
    foreach ($a in $Arguments) { [void]$ps.AddArgument($a) }
    $timer = New-Object System.Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(150)
    $script:BgJob = @{ PS = $ps; Async = $ps.BeginInvoke(); Done = $Done; Timer = $timer }
    $timer.Add_Tick({ Invoke-Safe { Test-BackgroundJob } })
    $timer.Start()
}

function Test-BackgroundJob {
    $j = $script:BgJob
    if (-not $j) { return }
    if ($script:UI.TxtStatus.Text -ne $script:BgState.Message) { $script:UI.TxtStatus.Text = $script:BgState.Message }
    if (-not $j.Async.IsCompleted) { return }
    $j.Timer.Stop()
    $script:BgJob = $null
    $result = $null; $err = $null
    try { $result = $j.PS.EndInvoke($j.Async) } catch { $err = $_.Exception.InnerException; if (-not $err) { $err = $_.Exception } }
    try { $j.PS.Runspace.Dispose(); $j.PS.Dispose() } catch { }
    Set-BackgroundUi $false
    if ($err) { Clear-Busy 'No se ha podido terminar.'; Show-Error "Ha habido un problema:`n`n$($err.Message)"; return }
    $items = @()
    if ($result) { foreach ($r in $result) { $items += $r } }
    & $j.Done $items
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
    Start-Background 'Analizando...' { Get-AutostartEntries { param($m) Set-Busy $m } } {
        param($r)
        $script:AutoList = @($r)
        Update-AutoGrid
        Clear-Busy $script:UI.TxtStatus.Text
        Show-AutoDetail
    }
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
    Start-Background 'Midiendo el uso de CPU durante 5 segundos...' { Get-ProcessScan 5 } {
        param($r)
        $script:ProcList = @($r)
        Complete-ProcScan
    }
}

function Complete-ProcScan {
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
    Start-Background 'Comprobando la seguridad del equipo...' { Get-SecurityChecks } {
        param($r)
        $script:SecList = @($r)
        Update-SecGrid
        Clear-Busy 'Comprobación de seguridad terminada.'
        Show-SecDetail
    }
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

# --- Elementos visuales comunes ---------------------------------------------------------------
# Iconos: fuente de iconos de Windows (Segoe Fluent Icons en Windows 11, Segoe MDL2 Assets en Windows 10).
$script:IconFontObj = $null
function Get-IconFont {
    if (-not $script:IconFontObj) { $script:IconFontObj = New-Object System.Windows.Media.FontFamily('Segoe Fluent Icons, Segoe MDL2 Assets') }
    return $script:IconFontObj
}

function Get-UiStyle([string]$Key) { return $script:UI.Window.FindResource($Key) }

$script:Colors = @{
    Ink = '#17212B'; Muted = '#5A6876'; Line = '#D9E0E6'; LineHover = '#AEBBC6'
    Accent = '#0E9C78'; AccentSoft = '#E1F5EF'; AccentInk = '#0B7A5E'; Selected = '#F3FBF8'
    Ok = '#1E7F4F'; OkSoft = '#E3F4EB'; Warn = '#9A5B00'; WarnSoft = '#FDF1DC'
    Bad = '#B4232F'; BadSoft = '#FBE4E6'; Off = '#6B7682'; OffSoft = '#EEF1F4'
    TileInk = '#2C4A63'; TileSoft = '#E8EEF3'
}

function New-Glyph([int]$Code, [double]$Size, [string]$Color) {
    $t = New-Object System.Windows.Controls.TextBlock
    $t.Text = [string][char]$Code
    $t.FontFamily = Get-IconFont
    $t.FontSize = $Size
    $t.Foreground = New-Brush $Color
    $t.HorizontalAlignment = 'Center'
    $t.VerticalAlignment = 'Center'
    return $t
}

function New-Tile([double]$Size, [string]$Bg) {
    $b = New-Object System.Windows.Controls.Border
    $b.Width = $Size; $b.Height = $Size
    $b.CornerRadius = [System.Windows.CornerRadius]::new([Math]::Round($Size / 4.5))
    $b.Background = New-Brush $Bg
    $b.VerticalAlignment = 'Top'
    return $b
}

function New-IconTile([int]$Code, [string]$Fg, [string]$Bg, [double]$Size = 38) {
    $b = New-Tile $Size $Bg
    $b.Child = New-Glyph $Code ([Math]::Round($Size * 0.47)) $Fg
    return $b
}

function New-MonoTile([string]$Letters, [string]$Bg, [double]$Size = 38) {
    # Inicial del programa sobre su color, para no descargar logotipos de internet.
    $b = New-Tile $Size $Bg
    $t = New-Object System.Windows.Controls.TextBlock
    $t.Text = $Letters
    $t.FontWeight = [System.Windows.FontWeights]::Bold
    $t.FontSize = [Math]::Round($Size * 0.36)
    $t.Foreground = New-Brush '#FFFFFF'
    $t.HorizontalAlignment = 'Center'
    $t.VerticalAlignment = 'Center'
    $b.Child = $t
    return $b
}

function New-Chip([string]$Text, [string]$Fg, [string]$Bg) {
    $b = New-Object System.Windows.Controls.Border
    $b.CornerRadius = [System.Windows.CornerRadius]::new(4)
    $b.Padding = [System.Windows.Thickness]::new(7, 2, 7, 2)
    $b.Margin = [System.Windows.Thickness]::new(0, 0, 6, 4)
    $b.Background = New-Brush $Bg
    $t = New-Object System.Windows.Controls.TextBlock
    $t.Text = $Text
    $t.FontSize = 11
    $t.Foreground = New-Brush $Fg
    $b.Child = $t
    return $b
}

function New-Pill {
    $b = New-Object System.Windows.Controls.Border
    $b.CornerRadius = [System.Windows.CornerRadius]::new(10)
    $b.Padding = [System.Windows.Thickness]::new(8, 2, 9, 3)
    $b.Margin = [System.Windows.Thickness]::new(0, 6, 0, 0)
    $b.HorizontalAlignment = 'Left'
    $sp = New-Object System.Windows.Controls.StackPanel
    $sp.Orientation = 'Horizontal'
    $g = New-Glyph 0xE73E 10 $script:Colors.Ok
    $g.Margin = [System.Windows.Thickness]::new(0, 1, 5, 0)
    $t = New-Object System.Windows.Controls.TextBlock
    $t.FontSize = 11.5
    $t.FontWeight = [System.Windows.FontWeights]::SemiBold
    [void]$sp.Children.Add($g)
    [void]$sp.Children.Add($t)
    $b.Child = $sp
    $b.Visibility = 'Collapsed'
    return $b
}

function Set-Pill($Pill, [string]$Kind, [string]$Text) {
    $g = $Pill.Child.Children[0]
    $t = $Pill.Child.Children[1]
    switch ($Kind) {
        'ok'    { $fg = $script:Colors.Ok;   $bg = $script:Colors.OkSoft;   $code = 0xE73E }
        'warn'  { $fg = $script:Colors.Warn; $bg = $script:Colors.WarnSoft; $code = 0 }
        'bad'   { $fg = $script:Colors.Bad;  $bg = $script:Colors.BadSoft;  $code = 0xE7BA }
        default { $fg = $script:Colors.Off;  $bg = $script:Colors.OffSoft;  $code = 0 }
    }
    $t.Text = $Text
    $t.Foreground = New-Brush $fg
    $Pill.Background = New-Brush $bg
    if ($code) { $g.Text = [string][char]$code; $g.Foreground = New-Brush $fg; $g.Visibility = 'Visible' }
    else { $g.Visibility = 'Collapsed' }
    $Pill.Visibility = 'Visible'
}

function New-SectionHeader([string]$Title, [string]$Note, [int]$Glyph = 0) {
    $sp = New-Object System.Windows.Controls.StackPanel
    $sp.Margin = [System.Windows.Thickness]::new(0, 18, 0, 10)
    $row = New-Object System.Windows.Controls.StackPanel
    $row.Orientation = 'Horizontal'
    if ($Glyph) {
        $g = New-Glyph $Glyph 16 $script:Colors.Accent
        $g.Margin = [System.Windows.Thickness]::new(0, 2, 10, 0)
        [void]$row.Children.Add($g)
    }
    $h = New-Object System.Windows.Controls.TextBlock
    $h.Text = $Title
    $h.Style = Get-UiStyle 'SectionTitle'
    $h.Margin = [System.Windows.Thickness]::new(0)
    [void]$row.Children.Add($h)
    [void]$sp.Children.Add($row)
    if ($Note) {
        $n = New-Object System.Windows.Controls.TextBlock
        $n.Text = $Note
        $n.Style = Get-UiStyle 'SectionNote'
        $n.Margin = [System.Windows.Thickness]::new(0, 3, 0, 0)
        [void]$sp.Children.Add($n)
    }
    return $sp
}

function Set-CardSelected($Check) {
    $card = $Check.Tag
    if (-not $card) { return }
    if ($Check.IsChecked) {
        $card.BorderBrush = New-Brush $script:Colors.Accent
        $card.Background = New-Brush $script:Colors.Selected
    } else {
        $card.BorderBrush = New-Brush $script:Colors.Line
        $card.Background = New-Brush '#FFFFFF'
    }
}

function New-OptionCard {
    # Tarjeta de una opción: icono, título, explicación, etiquetas, estado y casilla. Toda la tarjeta
    # se puede pulsar para marcarla.
    param([string]$Title, [string]$Desc, $Tile, [object[]]$Chips = @(), [string]$Warning = '', [double]$Width = 340, [scriptblock]$OnChange = $null)
    $card = New-Object System.Windows.Controls.Border
    $card.Background = New-Brush '#FFFFFF'
    $card.BorderBrush = New-Brush $script:Colors.Line
    $card.BorderThickness = [System.Windows.Thickness]::new(1)
    $card.CornerRadius = [System.Windows.CornerRadius]::new(8)
    $card.Padding = [System.Windows.Thickness]::new(14, 13, 12, 13)
    $card.Margin = [System.Windows.Thickness]::new(0, 0, 12, 12)
    $card.Width = $Width
    $card.Cursor = [System.Windows.Input.Cursors]::Hand

    $g = New-Object System.Windows.Controls.Grid
    foreach ($w in @('Auto', '*', 'Auto')) {
        $cd = New-Object System.Windows.Controls.ColumnDefinition
        if ($w -eq '*') { $cd.Width = [System.Windows.GridLength]::new(1, [System.Windows.GridUnitType]::Star) } else { $cd.Width = [System.Windows.GridLength]::Auto }
        [void]$g.ColumnDefinitions.Add($cd)
    }
    if ($Tile) {
        $Tile.Margin = [System.Windows.Thickness]::new(0, 0, 12, 0)
        [System.Windows.Controls.Grid]::SetColumn($Tile, 0)
        [void]$g.Children.Add($Tile)
    }

    $sp = New-Object System.Windows.Controls.StackPanel
    [System.Windows.Controls.Grid]::SetColumn($sp, 1)
    $tt = New-Object System.Windows.Controls.TextBlock
    $tt.Text = $Title
    $tt.TextWrapping = 'Wrap'
    $tt.FontSize = 13.5
    $tt.FontWeight = [System.Windows.FontWeights]::SemiBold
    $tt.Foreground = New-Brush $script:Colors.Ink
    [void]$sp.Children.Add($tt)
    if ($Desc) {
        $d = New-Object System.Windows.Controls.TextBlock
        $d.Text = $Desc
        $d.TextWrapping = 'Wrap'
        $d.FontSize = 12.5
        $d.LineHeight = 18
        $d.Foreground = New-Brush $script:Colors.Muted
        $d.Margin = [System.Windows.Thickness]::new(0, 3, 0, 0)
        [void]$sp.Children.Add($d)
    }
    if (@($Chips).Count -gt 0) {
        $wp = New-Object System.Windows.Controls.WrapPanel
        $wp.Margin = [System.Windows.Thickness]::new(0, 8, 0, 0)
        foreach ($c in $Chips) { [void]$wp.Children.Add($c) }
        [void]$sp.Children.Add($wp)
    }
    if ($Warning) {
        $w = New-Object System.Windows.Controls.TextBlock
        $w.Text = $Warning
        $w.TextWrapping = 'Wrap'
        $w.FontSize = 12
        $w.Foreground = New-Brush $script:Colors.Bad
        $w.Margin = [System.Windows.Thickness]::new(0, 6, 0, 0)
        [void]$sp.Children.Add($w)
    }
    $pill = New-Pill
    $act = New-Object System.Windows.Controls.Button
    $act.Content = 'Deshacer'
    $act.FontSize = 11.5
    $act.Padding = [System.Windows.Thickness]::new(9, 1, 9, 2)
    $act.Margin = [System.Windows.Thickness]::new(8, 6, 0, 0)
    $act.VerticalAlignment = 'Center'
    $act.Visibility = 'Collapsed'
    $act.ToolTip = 'Devuelve este ajuste a como estaba antes de que RigWarden lo cambiara.'
    $row = New-Object System.Windows.Controls.WrapPanel
    [void]$row.Children.Add($pill)
    [void]$row.Children.Add($act)
    [void]$sp.Children.Add($row)
    [void]$g.Children.Add($sp)

    $cb = New-Object System.Windows.Controls.CheckBox
    $cb.VerticalAlignment = 'Top'
    $cb.Margin = [System.Windows.Thickness]::new(10, 1, 0, 0)
    [System.Windows.Automation.AutomationProperties]::SetName($cb, $Title)
    [System.Windows.Controls.Grid]::SetColumn($cb, 2)
    [void]$g.Children.Add($cb)
    $card.Child = $g

    $cb.Tag = $card
    $card.Tag = @{ Check = $cb; OnChange = $OnChange }
    if ($OnChange) { $cb.Add_Click($OnChange) }
    $cb.Add_Checked({ param($s, $e) Set-CardSelected $s })
    $cb.Add_Unchecked({ param($s, $e) Set-CardSelected $s })
    $cb.Add_IsEnabledChanged({ param($s, $e)
        if ($s.IsEnabled) { $s.Tag.Cursor = [System.Windows.Input.Cursors]::Hand } else { $s.Tag.Cursor = [System.Windows.Input.Cursors]::Arrow }
    })
    $card.Add_MouseLeftButtonUp({ param($s, $e)
        $c = $s.Tag.Check
        if ($c.IsEnabled) {
            $c.IsChecked = -not [bool]$c.IsChecked
            if ($s.Tag.OnChange) { & $s.Tag.OnChange }
        }
    })
    $card.Add_MouseEnter({ param($s, $e) if (-not $s.Tag.Check.IsChecked -and $s.Tag.Check.IsEnabled) { $s.BorderBrush = New-Brush $script:Colors.LineHover } })
    $card.Add_MouseLeave({ param($s, $e) Set-CardSelected $s.Tag.Check })

    return [pscustomobject]@{ Card = $card; Check = $cb; Pill = $pill; Tile = $Tile; Action = $act }
}

function ConvertTo-Sentence([string]$Text) {
    if (-not $Text) { return $Text }
    return $Text.Substring(0, 1).ToUpper() + $Text.Substring(1)
}

# Iconos de cada opción.
$script:TweakGlyph = @{
    gamemode = 0xE7FC; hags = 0xE950; vrr = 0xE7F4; windowed = 0xE8A7; gamedvr = 0xE7C8
    power = 0xE945; mouse = 0xE962; sticky = 0xE765; hvci = 0xEA18
    ads = 0xED1A; silent = 0xE896; lock = 0xE72E; adid = 0xE8EC; tailored = 0xE716; telemetry = 0xE9D9
    activity = 0xE81C; bing = 0xE721; widgets = 0xE909; setup = 0xE713; recall = 0xE722; copilot = 0xE8F2
}
$script:BloatGlyph = @{
    news = 0xE909; weather = 0xE706; bingsrch = 0xE721; gethelp = 0xE897; tips = 0xE946; solitaire = 0xE7FC
    feedback = 0xE734; movies = 0xE8B2; office = 0xE8A5; skype = 0xE717; people = 0xE77B; maps = 0xE707
    mixedr = 0xE890; '3d' = 0xE70F; cortana = 0xE720; oldw10 = 0xE81C; clipchamp = 0xE714; pad = 0xE895
    devhome = 0xE943; king = 0xE7FC; todo = 0xE73E; teams = 0xE716; outlook = 0xE715; phone = 0xE8EA
    copilot = 0xE8F2; family = 0xE80F; social = 0xE8BD; video = 0xE8B2; linkedin = 0xE77B
}
$script:CategoryGlyph = @{ nav = 0xE774; game = 0xE7FC; chat = 0xE8F2; hw = 0xE950; media = 0xE8D6; util = 0xE90F }
# Inicial y color de cada programa del catálogo (se cambia por su icono real cuando está instalado).
$script:AppMono = @{
    'Google.Chrome' = @('C', '#1A73E8'); 'Mozilla.Firefox.es-ES' = @('F', '#E66000'); 'Brave.Brave' = @('B', '#E5492A')
    'Opera.OperaGX' = @('GX', '#C5162E'); 'Vivaldi.Vivaldi' = @('V', '#D93A3A'); 'Valve.Steam' = @('S', '#1B2838')
    'EpicGames.EpicGamesLauncher' = @('E', '#2F2F2F'); 'ElectronicArts.EADesktop' = @('EA', '#E8383D'); 'Ubisoft.Connect' = @('U', '#0067D6')
    'Blizzard.BattleNet' = @('B', '#0074E0'); 'RockstarGames.Launcher' = @('R', '#C98A00'); 'GOG.Galaxy' = @('G', '#7B2D80')
    'RiotGames.Valorant.EU' = @('V', '#E8424F'); 'RiotGames.LeagueOfLegends.EUW' = @('L', '#A8823A'); '9MV0B5HZVK9Z' = @('X', '#107C10')
    'Playnite.Playnite' = @('P', '#5B3C9E'); 'Discord.Discord' = @('D', '#5865F2'); 'TeamSpeakSystems.TeamSpeakClient' = @('TS', '#2275B8')
    'Telegram.TelegramDesktop' = @('T', '#1D93D2'); '9NKSQGP7F2NH' = @('W', '#1DA851'); 'REALiX.HWiNFO' = @('H', '#2D6DB5')
    'Guru3D.Afterburner' = @('A', '#C0161D'); 'OBSProject.OBSStudio' = @('O', '#302E31'); 'CPUID.CPU-Z' = @('C', '#5A4A9E')
    'TechPowerUp.GPU-Z' = @('G', '#3D7D3A'); 'CrystalDewWorld.CrystalDiskInfo' = @('CD', '#2F7EB0'); 'VideoLAN.VLC' = @('V', '#E77A00')
    '9NCBCSZSJRSB' = @('S', '#1AA34A'); '7zip.7zip' = @('7', '#3A3A3A'); 'Bitwarden.Bitwarden' = @('B', '#175DDC')
    'Malwarebytes.Malwarebytes' = @('M', '#0D3ECC'); 'Microsoft.PowerToys' = @('P', '#3B4A5A'); 'voidtools.Everything' = @('E', '#D9731A')
    'Notepad++.Notepad++' = @('N+', '#4C8C2B')
}

# Logotipos de los programas del catálogo: Simple Icons (simpleicons.org, licencia CC0), en el
# formato de dibujo vectorial de Windows. Cada marca pertenece a su dueño; aquí solo sirven para identificar el programa.
$script:AppLogo = @{
    'Google.Chrome' = 'F1 M12,0 C8.21,0 4.831,1.757 2.632,4.501 L6.585,11.349 A5.454,5.454 0 0 1 12,6.545 L22.691,6.545 A12,12 0 0 0 12,0 Z M1.931,5.47 A11.943,11.943 0 0 0 0,12 C0,18.012 4.42,22.991 10.189,23.864 L14.142,17.017 A5.45,5.45 0 0 1 7.277,14.727 Z M15.273,7.636 A5.446,5.446 0 0 1 16.723,14.726 L16.725,14.727 L16.723,14.727 L11.379,23.984 C11.585,23.994 11.792,24 12,24 C18.627,24 24,18.627 24,12 C24,10.46 23.71,8.989 23.182,7.636 Z M12,16.364 A4.364,4.364 0 1 1 12,7.636 A4.364,4.364 0 0 1 12,16.364 Z'
    'Mozilla.Firefox.es-ES' = 'F1 M8.824,7.287 C8.832,7.287 8.828,7.287 8.824,7.287 Z M6.024,5.887 C6.03,5.887 6.027,5.887 6.024,5.887 Z M22.778,8.048 C22.273,6.833 21.248,5.52 20.445,5.105 C21.099,6.388 21.478,7.675 21.622,8.635 L21.624,8.655 C20.31,5.377 18.08,4.055 16.258,1.178 C16.167,1.031 16.074,0.886 15.985,0.732 A3.545,3.545 0 0 1 15.855,0.492 A2.118,2.118 0 0 1 15.683,0.032 A0.03,0.03 0 0 0 15.656,0.002 A0.038,0.038 0 0 0 15.635,0.002 L15.629,0.003 A0.037,0.037 0 0 0 15.619,0.008 L15.624,0 C13.039,1.515 11.967,4.168 11.692,5.856 A6.197,6.197 0 0 0 9.387,6.443 A0.297,0.297 0 0 0 9.24,6.813 C9.297,6.975 9.48,7.053 9.636,6.983 A5.622,5.622 0 0 1 11.644,6.46 L11.711,6.455 A5.847,5.847 0 0 1 13.668,6.677 L13.763,6.707 A5.816,5.816 0 0 1 14.379,6.935 C14.459,6.971 14.539,7.008 14.617,7.047 L14.724,7.102 A5.835,5.835 0 0 1 15.092,7.313 A5.953,5.953 0 0 1 17.126,9.417 C16.506,8.98 15.393,8.549 14.323,8.736 C18.506,10.826 17.383,18.028 11.586,17.756 A5.164,5.164 0 0 1 10.073,17.464 A4.42,4.42 0 0 1 9.535,17.232 C8.115,16.497 6.942,15.111 6.795,13.426 C6.795,13.426 7.332,11.426 10.64,11.426 C10.997,11.426 12.02,10.428 12.038,10.139 C12.033,10.044 10.009,9.239 9.221,8.462 C8.799,8.046 8.599,7.846 8.421,7.695 A3.47,3.47 0 0 0 8.12,7.468 A5.388,5.388 0 0 1 8.088,4.626 C6.893,5.17 5.964,6.029 5.288,6.789 L5.282,6.789 C4.822,6.205 4.854,4.279 4.88,3.876 C4.874,3.851 4.537,4.052 4.491,4.082 C4.085,4.372 3.704,4.698 3.355,5.056 C2.958,5.459 2.595,5.895 2.27,6.359 A9.816,9.816 0 0 0 0.708,9.879 C0.705,9.892 0.598,10.366 0.518,10.952 C0.505,11.042 0.492,11.133 0.481,11.224 A7.8,7.8 0 0 0 0.412,11.891 L0.41,11.925 L0.387,12.312 L0.386,12.372 C0.386,18.795 5.593,24 12.016,24 C17.768,24 22.543,19.824 23.479,14.339 C23.499,14.19 23.514,14.041 23.531,13.891 C23.763,11.897 23.506,9.801 22.778,8.047 Z'
    'Brave.Brave' = 'F1 M15.68,0 L17.776,2.38 C17.776,2.38 19.616,1.868 20.485,2.738 C21.353,3.608 22.069,4.376 22.069,4.376 L21.507,5.757 L22.222,7.804 C22.222,7.804 20.118,15.784 19.872,16.759 C19.386,18.678 19.054,19.419 17.674,20.392 C16.294,21.364 13.79,23.052 13.381,23.308 C12.972,23.564 12.461,24 12.001,24 C11.541,24 11.031,23.564 10.621,23.308 A185.796,185.796 0 0 1 6.328,20.392 C4.948,19.419 4.616,18.678 4.131,16.759 C3.884,15.784 1.78,7.804 1.78,7.804 L2.495,5.757 L1.933,4.376 C1.933,4.376 2.649,3.608 3.518,2.738 C4.386,1.868 6.226,2.38 6.226,2.38 L8.321,0 L15.681,0 Z M12.001,14.936 C11.861,14.936 10.963,15.253 10.243,15.626 C9.523,15.999 9.001,16.263 8.834,16.368 C8.667,16.472 8.769,16.669 8.921,16.777 C9.073,16.884 11.115,18.467 11.314,18.643 C11.512,18.818 11.803,19.107 12.001,19.107 C12.199,19.107 12.491,18.817 12.689,18.643 C12.887,18.468 14.929,16.884 15.081,16.777 C15.233,16.669 15.335,16.472 15.168,16.367 C15.001,16.263 14.479,15.999 13.758,15.626 C13.038,15.253 12.141,14.936 12.001,14.936 Z M12.001,3.658 C12.001,3.658 11.592,3.659 10.979,3.864 C10.366,4.069 9.701,4.324 9.395,4.324 C9.088,4.324 6.814,3.89 6.814,3.89 C6.814,3.89 4.119,7.152 4.119,7.849 C4.119,8.546 4.458,8.73 4.799,9.092 L6.819,11.241 C7.011,11.444 7.409,11.752 7.175,12.307 C6.94,12.862 6.595,13.567 6.979,14.284 C7.363,15 8.021,15.478 8.443,15.399 C8.864,15.319 9.855,14.801 10.219,14.565 C10.583,14.328 11.737,13.375 11.737,13.011 C11.737,12.646 10.544,11.991 10.324,11.843 C10.104,11.693 9.098,11.118 9.077,10.893 C9.057,10.666 9.065,10.6 9.361,10.042 C9.658,9.483 10.192,8.738 10.103,8.242 C10.014,7.747 9.153,7.489 8.538,7.256 C7.923,7.024 6.739,6.585 6.591,6.516 C6.443,6.448 6.481,6.383 6.93,6.341 C7.378,6.298 8.649,6.129 9.222,6.289 C9.795,6.449 10.774,6.692 10.854,6.821 C10.933,6.951 11.003,6.955 10.921,7.4 C10.84,7.845 10.421,9.981 10.38,10.36 C10.34,10.74 10.26,10.99 10.668,11.084 C11.077,11.178 11.765,11.34 12.001,11.34 C12.237,11.34 12.925,11.178 13.334,11.084 C13.742,10.991 13.663,10.74 13.622,10.361 C13.582,9.981 13.162,7.845 13.081,7.4 C12.999,6.955 13.069,6.95 13.148,6.821 C13.228,6.692 14.207,6.449 14.78,6.289 C15.353,6.129 16.625,6.298 17.072,6.341 C17.521,6.383 17.559,6.448 17.411,6.516 C17.263,6.585 16.079,7.024 15.464,7.256 C14.849,7.489 13.988,7.746 13.899,8.242 C13.809,8.738 14.344,9.483 14.641,10.042 C14.938,10.6 14.945,10.666 14.925,10.892 C14.905,11.118 13.899,11.694 13.678,11.842 C13.458,11.992 12.265,12.646 12.265,13.011 C12.265,13.375 13.419,14.328 13.783,14.565 C14.147,14.801 15.138,15.32 15.559,15.399 C15.981,15.478 16.639,14.999 17.023,14.284 C17.407,13.568 17.062,12.862 16.828,12.307 C16.593,11.752 16.991,11.444 17.183,11.241 L19.203,9.092 C19.544,8.73 19.883,8.546 19.883,7.849 C19.883,7.152 17.188,3.889 17.188,3.889 C17.188,3.889 14.914,4.325 14.608,4.325 C14.301,4.325 13.636,4.069 13.023,3.864 C12.41,3.659 12.001,3.658 12.001,3.658 Z'
    'Opera.OperaGX' = 'F1 M24,12.01 C24,15.422 22.538,18.684 19.987,20.953 A12,12 0 0 1 11.992,24 C11.814,24 11.607,23.981 11.429,23.981 C5.016,23.681 0,18.403 0,11.991 C0,5.37 5.372,0 11.99,0 L12.028,0 C14.972,0 17.803,1.087 19.988,3.047 A12.04,12.04 0 0 1 24,12.009 Z M14.86,22.453 C12.131,22.397 9.581,21.056 7.819,18.769 C6.431,17.129 5.616,14.756 5.55,12.253 L5.55,11.709 C5.597,9.188 6.431,6.816 7.819,5.175 C9.563,2.906 12.113,1.565 14.831,1.509 A10.67,10.67 0 0 0 12.047,1.125 L12.009,1.125 C6.019,1.125 1.144,6.019 1.144,11.991 C1.144,17.803 5.672,22.575 11.484,22.838 A10.087,10.087 0 0 0 14.859,22.453 Z M22.856,12.009 C22.856,8.944 21.553,6.019 19.266,3.956 A7.69,7.69 0 0 0 15.038,2.672 C12.591,2.672 10.284,3.853 8.681,5.916 C7.434,7.378 6.712,9.506 6.656,11.746 L6.656,12.272 C6.712,14.522 7.434,16.641 8.662,18.084 L8.682,18.104 C10.284,20.175 12.591,21.356 15.037,21.356 A7.69,7.69 0 0 0 19.266,20.072 A10.894,10.894 0 0 0 22.856,12.009 Z M19.106,12.009 C19.106,16.059 16.922,19.35 14.194,19.594 C16.322,18.206 17.804,15.337 17.804,12.009 C17.804,8.681 16.341,5.812 14.194,4.434 C16.922,4.678 19.106,7.959 19.106,12.009 Z'
    'Vivaldi.Vivaldi' = 'F1 M12,0 C6.75,0 3.817,0 1.912,1.904 C0.007,3.81 0,6.75 0,12 C0,17.25 0,20.175 1.912,22.08 C3.825,23.985 6.75,24 12,24 C17.25,24 20.183,24 22.088,22.096 C23.993,20.19 24,17.25 24,12 C24,6.75 24,3.825 22.088,1.92 C20.175,0.015 17.25,0 12,0 Z M11.832,3 A9,9 0 0 1 18.322,5.648 A9,9 0 0 1 18.322,18.352 A9,9 0 1 1 11.832,3 Z M7.568,7.496 A1.433,1.433 0 0 0 7.426,7.5 A1.5,1.5 0 0 0 6.21,9.75 L7.911,12.75 C8.841,14.332 9.75,15.952 10.702,17.572 A1.417,1.417 0 0 0 12.112,18.322 A1.5,1.5 0 0 0 13.335,17.512 L17.782,9.75 A1.56,1.56 0 0 0 18,8.768 A1.5,1.5 0 1 0 15.172,9.682 A2.513,2.513 0 0 1 15.428,10.801 L15.428,11.047 A2.393,2.393 0 0 1 12.908,13.177 A2.348,2.348 0 0 1 10.943,11.963 C10.636,11.453 10.343,10.928 10.043,10.41 C9.623,9.69 9.217,9 8.797,8.25 A1.433,1.433 0 0 0 7.568,7.496 Z'
    'Valve.Steam' = 'F1 M11.979,0 C5.678,0 0.511,4.86 0.022,11.037 L6.454,13.695 C6.999,13.324 7.657,13.105 8.366,13.105 C8.429,13.105 8.491,13.109 8.554,13.111 L11.415,8.969 L11.415,8.91 C11.415,6.415 13.443,4.386 15.939,4.386 C18.433,4.386 20.463,6.417 20.463,8.913 C20.463,11.409 18.433,13.438 15.939,13.438 L15.834,13.438 L11.758,16.349 C11.758,16.401 11.762,16.454 11.762,16.508 C11.762,18.383 10.247,19.904 8.372,19.904 C6.737,19.904 5.356,18.731 5.041,17.177 L0.436,15.27 C1.862,20.307 6.486,24 11.979,24 C18.606,24 23.978,18.627 23.978,12 C23.978,5.373 18.605,0 11.979,0 Z M7.54,18.21 L6.067,17.6 C6.329,18.143 6.781,18.599 7.381,18.85 C8.678,19.389 10.174,18.774 10.713,17.475 C10.976,16.845 10.977,16.156 10.718,15.526 C10.459,14.896 9.968,14.405 9.341,14.143 C8.717,13.883 8.051,13.894 7.463,14.113 L8.986,14.743 C9.942,15.143 10.395,16.243 9.995,17.198 C9.598,18.155 8.498,18.608 7.541,18.21 L7.54,18.21 Z M18.955,8.907 C18.955,7.245 17.602,5.892 15.94,5.892 C14.275,5.892 12.925,7.245 12.925,8.907 C12.925,10.572 14.275,11.922 15.94,11.922 C17.603,11.922 18.955,10.572 18.955,8.907 Z M13.682,8.902 C13.682,7.65 14.695,6.636 15.947,6.636 C17.196,6.636 18.213,7.65 18.213,8.902 C18.213,10.153 17.196,11.167 15.947,11.167 C14.694,11.167 13.682,10.153 13.682,8.902 Z'
    'EpicGames.EpicGamesLauncher' = 'F1 M3.537,0 C2.165,0 1.66,0.506 1.66,1.879 L1.66,18.44 A4.262,4.262 0 0 0 1.68,18.873 C1.711,19.173 1.717,19.463 1.996,19.793 C2.023,19.826 2.307,20.038 2.307,20.038 C2.46,20.113 2.565,20.168 2.737,20.238 L11.072,23.729 C11.505,23.928 11.686,24.005 12,23.999 L12.002,23.999 C12.316,24.005 12.497,23.928 12.93,23.729 L21.265,20.237 C21.437,20.167 21.542,20.113 21.695,20.037 C21.695,20.037 21.979,19.826 22.006,19.794 C22.286,19.464 22.291,19.173 22.322,18.874 A4.261,4.261 0 0 0 22.342,18.44 L22.342,1.879 C22.342,0.506 21.836,-0.001 20.464,-0.001 Z M16.903,3.11 L17.583,3.11 C18.721,3.11 19.271,3.663 19.271,4.806 L19.271,6.686 L17.897,6.686 L17.897,4.886 C17.897,4.517 17.727,4.346 17.374,4.346 L17.139,4.346 C16.772,4.346 16.602,4.516 16.602,4.885 L16.602,10.695 C16.602,11.064 16.772,11.235 17.139,11.235 L17.401,11.235 C17.754,11.235 17.924,11.064 17.924,10.695 L17.924,8.619 L19.297,8.619 L19.297,10.762 C19.297,11.906 18.735,12.472 17.597,12.472 L16.903,12.472 C15.765,12.472 15.203,11.906 15.203,10.762 L15.203,4.82 C15.203,3.676 15.765,3.111 16.903,3.111 Z M4.717,3.19 L7.831,3.19 L7.831,4.464 L6.117,4.464 L6.117,7.067 L7.765,7.067 L7.765,8.342 L6.117,8.342 L6.117,11.116 L7.857,11.116 L7.857,12.391 L4.717,12.391 Z M8.533,3.19 L10.731,3.19 C11.869,3.19 12.431,3.754 12.431,4.898 L12.431,7.343 C12.431,8.487 11.869,9.053 10.731,9.053 L9.932,9.053 L9.932,12.391 L8.532,12.391 Z M13.063,3.19 L14.463,3.19 L14.463,12.391 L13.063,12.391 Z M9.933,4.425 L9.933,7.817 L10.508,7.817 C10.862,7.817 11.031,7.646 11.031,7.277 L11.031,4.965 C11.031,4.597 10.861,4.425 10.508,4.425 Z M6.193,14.572 A1.708,1.708 0 0 1 6.784,14.68 A1.745,1.745 0 0 1 7.274,14.979 L6.822,15.525 A1.247,1.247 0 0 0 6.514,15.33 A0.91,0.91 0 0 0 6.151,15.262 A0.658,0.658 0 0 0 5.871,15.322 A0.703,0.703 0 0 0 5.647,15.485 A0.783,0.783 0 0 0 5.496,15.728 A0.799,0.799 0 0 0 5.44,16.027 L5.44,16.035 A0.852,0.852 0 0 0 5.496,16.345 A0.7,0.7 0 0 0 5.653,16.59 A0.736,0.736 0 0 0 5.891,16.75 A0.774,0.774 0 0 0 6.194,16.808 A0.79,0.79 0 0 0 6.639,16.692 L6.639,16.353 L6.091,16.353 L6.091,15.788 L7.37,15.788 L7.37,17.043 A2.019,2.019 0 0 1 6.846,17.35 A1.789,1.789 0 0 1 6.163,17.473 A1.642,1.642 0 0 1 5.561,17.366 A1.46,1.46 0 0 1 5.083,17.066 A1.371,1.371 0 0 1 4.765,16.611 A1.438,1.438 0 0 1 4.65,16.031 L4.65,16.023 A1.426,1.426 0 0 1 4.763,15.453 A1.449,1.449 0 0 1 5.075,14.993 A1.418,1.418 0 0 1 5.549,14.684 A1.58,1.58 0 0 1 6.147,14.573 A1.708,1.708 0 0 1 6.192,14.573 Z M18.156,14.58 A2.006,2.006 0 0 1 18.768,14.674 A1.61,1.61 0 0 1 19.275,14.951 L18.889,15.497 A1.562,1.562 0 0 0 18.499,15.292 A1.178,1.178 0 0 0 18.111,15.222 A0.347,0.347 0 0 0 17.903,15.274 A0.154,0.154 0 0 0 17.833,15.401 L17.833,15.409 A0.158,0.158 0 0 0 17.855,15.493 A0.198,0.198 0 0 0 17.931,15.559 A0.831,0.831 0 0 0 18.078,15.619 C18.14,15.639 18.218,15.659 18.314,15.68 A3.389,3.389 0 0 1 18.744,15.802 A1.292,1.292 0 0 1 19.072,15.972 A0.678,0.678 0 0 1 19.279,16.212 A0.739,0.739 0 0 1 19.35,16.549 L19.35,16.557 A0.865,0.865 0 0 1 19.269,16.939 A0.82,0.82 0 0 1 19.04,17.224 A1.032,1.032 0 0 1 18.687,17.404 A1.606,1.606 0 0 1 18.227,17.465 A2.16,2.16 0 0 1 17.517,17.349 A1.718,1.718 0 0 1 16.924,17.003 L17.354,16.489 C17.631,16.712 17.932,16.824 18.254,16.824 A0.457,0.457 0 0 0 18.49,16.774 A0.157,0.157 0 0 0 18.572,16.632 L18.572,16.624 A0.15,0.15 0 0 0 18.552,16.547 A0.204,0.204 0 0 0 18.479,16.481 A0.753,0.753 0 0 0 18.336,16.419 A2.45,2.45 0 0 0 18.103,16.357 A5.036,5.036 0 0 1 17.69,16.244 A1.26,1.26 0 0 1 17.359,16.084 A0.72,0.72 0 0 1 17.137,15.841 A0.73,0.73 0 0 1 17.055,15.481 L17.055,15.473 A0.863,0.863 0 0 1 17.129,15.114 A0.794,0.794 0 0 1 17.343,14.831 A1.007,1.007 0 0 1 17.683,14.646 A1.423,1.423 0 0 1 18.131,14.58 A2.006,2.006 0 0 1 18.156,14.58 Z M8.798,14.605 L9.54,14.605 L10.723,17.415 L9.898,17.415 L9.695,16.916 L8.623,16.916 L8.425,17.414 L7.615,17.414 Z M10.995,14.625 L11.809,14.625 L12.472,15.705 L13.135,14.625 L13.949,14.625 L13.949,17.415 L13.183,17.415 L13.183,15.813 L12.472,16.904 L12.456,16.904 L11.749,15.821 L11.749,17.414 L10.995,17.414 Z M14.464,14.625 L16.699,14.625 L16.699,15.283 L15.226,15.283 L15.226,15.705 L16.56,15.705 L16.56,16.315 L15.226,16.315 L15.226,16.757 L16.719,16.757 L16.719,17.415 L14.464,17.415 Z M9.164,15.522 L8.849,16.315 L9.473,16.315 Z M8.019,20.712 L16.033,20.712 L11.943,22.06 Z'
    'ElectronicArts.EADesktop' = 'F1 M16.635,6.162 L10.707,15.539 L4.24,15.539 L5.748,13.239 L9.772,13.239 L11.246,10.904 L2.264,10.904 L0.79,13.239 L2.946,13.239 L0,17.84 L12.072,17.84 L16.635,10.581 L18.287,13.241 L16.886,13.241 L15.413,15.54 L19.76,15.54 L21.233,17.84 L24,17.84 Z M5.174,6.269 L3.7,8.604 L13.22,8.569 L14.694,6.269 Z'
    'Ubisoft.Connect' = 'F1 M23.561,11.988 C23.301,-0.304 6.954,-4.89 0.656,6.634 C0.938,6.84 1.317,7.111 1.599,7.306 A11.747,11.747 0 0 0 0.623,10.373 A11.885,11.885 0 0 0 0.439,12.444 C0.439,18.818 5.621,24 12.005,24 C18.39,24 23.561,18.83 23.561,12.444 L23.561,11.989 Z M3.291,14.048 C3.139,15.294 3.237,15.684 3.237,15.836 L2.955,15.934 C2.847,15.728 2.585,15.002 2.467,14.026 C2.163,10.308 4.7,6.96 8.57,6.33 C12.114,5.81 15.507,8.01 16.298,11.088 L16.016,11.186 C15.929,11.099 15.788,10.85 15.246,10.308 C10.965,6.027 4.244,7.988 3.29,14.048 Z M14.293,16.129 A3.145,3.145 0 0 1 11.703,17.484 A3.15,3.15 0 0 1 8.548,14.329 A3.159,3.159 0 0 1 11.475,11.185 C12.493,11.142 13.447,11.695 13.891,12.583 A2.58,2.58 0 0 1 13.436,15.533 C13.729,15.738 14.011,15.933 14.292,16.128 Z M20.873,16.249 C19.204,20.031 15.767,22.015 12.103,21.961 C5.069,21.614 3.02,13.495 7.723,10.568 L7.93,10.774 C7.854,10.882 7.572,11.099 7.139,11.956 C6.629,12.997 6.467,14.037 6.532,14.688 C6.901,20.358 14.846,21.518 17.577,15.902 C21.057,8.217 11.822,0.401 3.626,6.374 L3.442,6.19 C5.599,2.808 9.816,1.3 13.837,2.309 C19.984,3.859 23.29,10.265 20.872,16.249 Z'
    'Blizzard.BattleNet' = 'F1 M18.94,8.296 C15.9,6.892 11.534,6 7.426,6.332 C7.632,4.972 8.14,4.024 8.974,3.824 C10.122,3.549 11.374,4.304 12.568,5.678 C13.35,5.78 14.278,5.958 14.923,6.107 C12.747,2.013 9.828,-0.282 7.607,0.565 C5.919,1.209 5.054,3.535 5.159,6.659 C2.959,7.127 1.244,7.959 0.146,9.154 C0.09,9.219 -0.035,9.381 0.009,9.459 C0.043,9.517 0.155,9.451 0.203,9.419 C1.477,8.529 3.107,8.046 5.23,7.743 C5.533,11.076 6.943,15.303 9.285,18.695 C8.005,19.197 6.929,19.231 6.339,18.608 C5.527,17.752 5.555,16.29 6.149,14.568 A26.764,26.764 0 0 1 5.342,12.314 C2.883,16.248 2.356,19.924 4.199,21.424 C5.601,22.564 8.046,22.149 10.701,20.498 C12.206,22.17 13.784,23.238 15.368,23.592 C15.452,23.607 15.655,23.635 15.7,23.558 C15.734,23.498 15.62,23.434 15.569,23.409 C14.161,22.752 12.929,21.581 11.605,19.894 C14.34,17.965 17.296,14.631 19.062,10.906 C20.138,11.766 20.702,12.679 20.46,13.501 C20.124,14.632 18.845,15.341 17.057,15.686 A27.697,27.697 0 0 1 15.509,17.512 C20.143,17.672 23.589,16.292 23.967,13.947 C24.253,12.161 22.672,10.251 19.914,8.777 C20.61,6.638 20.746,4.737 20.26,3.189 C20.231,3.109 20.154,2.919 20.064,2.919 C19.996,2.919 19.997,3.049 20.001,3.106 C20.136,4.653 19.738,6.306 18.939,8.296 Z M10.407,18.165 C8.447,15.02 7.317,11.316 7.325,7.571 C11.027,7.447 14.799,8.319 18.039,10.198 C16.296,13.467 13.654,16.298 10.406,18.164 L10.407,18.164 Z'
    'RockstarGames.Launcher' = 'F1 M5.971,6.816 L9.212,6.816 C10.681,6.816 11.953,6.368 11.953,4.732 C11.953,3.432 10.836,3.156 9.763,3.156 L6.748,3.156 L5.971,6.816 Z M18.805,15.569 L23.973,15.569 L19.309,18.797 L20.064,23.884 L16.023,20.814 L10.599,24 L13.135,18.608 C13.135,18.608 10.185,15.533 10.188,15.533 C9.99,15.271 9.923,14.597 9.923,14.307 C9.923,13.94 9.947,13.568 9.972,13.173 C10,12.722 10.03,12.24 10.03,11.697 C10.03,10.359 9.44,9.659 7.994,9.659 L5.283,9.659 L4.103,15.184 L0.026,15.184 L3.269,0 L10.941,0 C13.793,0 15.968,0.702 15.968,3.936 C15.968,6.212 14.848,7.83 12.376,8.169 L12.376,8.214 C13.538,8.49 13.974,9.276 13.974,10.741 C13.974,11.326 13.956,11.839 13.94,12.322 C13.925,12.75 13.91,13.156 13.91,13.565 C13.91,14.09 14.047,14.947 14.39,15.533 L14.957,15.533 L17.985,10.473 L18.805,15.569 Z M17.572,12.621 L15.385,16.275 L11.928,16.275 L14.031,18.464 L12.301,22.136 L16.078,19.918 L19.054,22.181 L18.501,18.45 L21.594,16.311 L18.164,16.311 L17.572,12.621 Z'
    'GOG.Galaxy' = 'F1 M7.15,15.24 L4.36,15.24 A0.4,0.4 0 0 0 3.96,15.64 L3.96,17.64 C3.96,17.85 4.14,18.04 4.36,18.04 L7.16,18.04 L7.16,19.36 L3.66,19.36 C3.1,19.36 2.64,18.9 2.64,18.33 L2.64,14.94 C2.64,14.38 3.1,13.92 3.67,13.92 L7.15,13.92 L7.15,15.24 Z M8.16,11.54 C8.16,12.12 7.69,12.59 7.11,12.59 L2.63,12.59 L2.63,11.24 L6.41,11.24 A0.4,0.4 0 0 0 6.81,10.84 L6.81,6.39 A0.4,0.4 0 0 0 6.41,5.99 L4.39,5.99 A0.4,0.4 0 0 0 3.98,6.39 L3.98,8.41 C3.98,8.64 4.16,8.81 4.38,8.81 L6,8.81 L6,10.16 L3.68,10.16 C3.1,10.16 2.63,9.7 2.63,9.12 L2.63,5.68 C2.63,5.11 3.1,4.64 3.68,4.64 L7.1,4.64 C7.68,4.64 8.15,5.11 8.15,5.68 L8.15,11.54 Z M21.36,19.36 L20.04,19.36 L20.04,15.24 L19.11,15.24 A0.4,0.4 0 0 0 18.71,15.64 L18.71,19.36 L17.38,19.36 L17.38,15.24 L16.45,15.24 A0.4,0.4 0 0 0 16.05,15.64 L16.05,19.36 L14.72,19.36 L14.72,14.94 C14.72,14.38 15.18,13.92 15.75,13.92 L21.36,13.92 L21.36,19.36 Z M21.37,11.54 C21.37,12.12 20.9,12.59 20.32,12.59 L15.84,12.59 L15.84,11.24 L19.62,11.24 A0.4,0.4 0 0 0 20.02,10.84 L20.02,6.39 A0.4,0.4 0 0 0 19.62,5.99 L17.59,5.99 A0.4,0.4 0 0 0 17.19,6.39 L17.19,8.41 C17.19,8.64 17.37,8.81 17.59,8.81 L19.21,8.81 L19.21,10.16 L16.9,10.16 C16.32,10.16 15.85,9.7 15.85,9.12 L15.85,5.68 C15.85,5.11 16.32,4.64 16.9,4.64 L20.33,4.64 C20.91,4.64 21.38,5.11 21.38,5.68 L21.38,11.54 Z M13.72,4.64 L10.28,4.64 C9.7,4.64 9.24,5.11 9.24,5.68 L9.24,9.12 C9.24,9.7 9.7,10.16 10.28,10.16 L13.72,10.16 C14.29,10.16 14.76,9.7 14.76,9.12 L14.76,5.68 C14.76,5.11 14.29,4.64 13.72,4.64 M13.42,6.39 L13.42,8.41 A0.4,0.4 0 0 1 13.02,8.81 L10.99,8.81 A0.4,0.4 0 0 1 10.59,8.41 L10.59,6.4 C10.59,6.18 10.76,6 10.99,6 L13,6 C13.23,6 13.4,6.18 13.4,6.4 Z M12.63,13.92 L9.24,13.92 C8.67,13.92 8.21,14.38 8.21,14.94 L8.21,18.33 C8.21,18.9 8.67,19.36 9.24,19.36 L12.63,19.36 C13.2,19.36 13.66,18.9 13.66,18.33 L13.66,14.94 C13.66,14.38 13.2,13.92 12.63,13.92 M12.33,15.64 L12.33,17.64 A0.4,0.4 0 0 1 11.93,18.04 L11.93,18.03 L9.94,18.03 A0.4,0.4 0 0 1 9.54,17.63 L9.54,15.64 C9.54,15.42 9.72,15.24 9.94,15.24 L11.94,15.24 C12.16,15.24 12.34,15.42 12.34,15.64 Z M23.49,1.1 A1.74,1.74 0 0 0 22.25,0.58 L1.75,0.58 A1.74,1.74 0 0 0 0,2.33 L0,21.67 A1.74,1.74 0 0 0 1.75,23.42 L22.25,23.42 A1.74,1.74 0 0 0 24,21.67 L24,2.33 C24,1.85 23.8,1.41 23.49,1.09 M23.49,21.67 A1.23,1.23 0 0 1 22.25,22.91 L1.75,22.91 A1.23,1.23 0 0 1 0.5,21.67 L0.5,2.33 A1.23,1.23 0 0 1 1.74,1.09 L22.24,1.09 A1.24,1.24 0 0 1 23.48,2.33 L23.48,21.67 Z'
    'RiotGames.Valorant.EU' = 'F1 M23.792,2.152 A0.252,0.252 0 0 0 23.694,2.235 C20.31,6.465 16.925,10.695 13.544,14.925 C13.437,15.018 13.519,15.213 13.663,15.19 C16.102,15.193 18.54,15.19 20.979,15.191 A0.66,0.66 0 0 0 21.531,14.941 C22.305,13.974 23.081,13.007 23.855,12.038 A0.72,0.72 0 0 0 23.999,11.548 C23.997,8.471 23.999,5.395 23.996,2.318 C24.012,2.208 23.896,2.112 23.792,2.151 Z M0.077,2.166 C0,2.204 0.003,2.298 0.001,2.371 C0.003,5.445 0.002,8.521 0.002,11.596 A0.679,0.679 0 0 0 0.16,12.059 L7.8,21.609 C7.92,21.761 8.108,21.859 8.305,21.856 C10.76,21.856 13.215,21.859 15.67,21.856 C15.812,21.876 15.892,21.682 15.786,21.591 C10.661,15.176 5.526,8.766 0.4,2.35 C0.32,2.256 0.226,2.078 0.078,2.166 Z'
    'RiotGames.LeagueOfLegends.EUW' = 'F1 M1.912,0 L3.124,2.474 L3.124,21.527 L1.912,24 L16.642,24 L17.979,19.318 L8.33,19.318 L8.33,0 Z M12,1.516 C11.087,1.516 10.202,1.628 9.352,1.828 L9.352,3.568 A9.738,9.738 0 0 1 12,3.2 C17.267,3.2 21.536,7.384 21.536,12.548 A9.203,9.203 0 0 1 19.236,18.634 L18.963,19.588 L18.361,21.7 C21.313,19.707 23.251,16.365 23.251,12.578 C23.25,6.468 18.213,1.516 12,1.516 Z M12,4.189 C11.076,4.189 10.186,4.337 9.352,4.603 L9.352,18.316 L18.169,18.316 A8.246,8.246 0 0 0 20.529,12.548 C20.529,7.931 16.711,4.189 12,4.189 Z M2.104,7.312 A10.858,10.858 0 0 0 0.75,12.576 C0.75,14.482 1.242,16.276 2.105,17.842 Z'
    'Discord.Discord' = 'F1 M20.317,4.37 A19.791,19.791 0 0 0 15.432,2.855 A0.074,0.074 0 0 0 15.353,2.892 C15.142,3.267 14.909,3.756 14.745,4.141 C12.9,3.865 11.065,3.865 9.258,4.141 C9.095,3.748 8.852,3.267 8.641,2.892 A0.077,0.077 0 0 0 8.562,2.855 A19.736,19.736 0 0 0 3.677,4.37 A0.07,0.07 0 0 0 3.645,4.397 C0.533,9.046 -0.319,13.58 0.099,18.058 A0.082,0.082 0 0 0 0.13,18.114 C2.183,19.622 4.172,20.537 6.123,21.143 A0.078,0.078 0 0 0 6.207,21.116 C6.669,20.485 7.081,19.82 7.433,19.122 A0.076,0.076 0 0 0 7.392,19.016 C6.739,18.768 6.118,18.466 5.52,18.124 A0.077,0.077 0 0 1 5.512,17.996 C5.638,17.902 5.764,17.804 5.884,17.704 A0.074,0.074 0 0 1 5.962,17.694 C9.889,19.487 14.142,19.487 18.023,17.694 A0.074,0.074 0 0 1 18.101,17.703 C18.222,17.802 18.347,17.902 18.474,17.996 A0.077,0.077 0 0 1 18.468,18.123 A12.299,12.299 0 0 1 16.595,19.015 A0.077,0.077 0 0 0 16.554,19.122 C16.914,19.82 17.326,20.484 17.779,21.115 A0.076,0.076 0 0 0 17.863,21.143 C19.824,20.537 21.813,19.621 23.865,18.114 A0.077,0.077 0 0 0 23.897,18.059 C24.397,12.882 23.059,8.385 20.348,4.398 A0.061,0.061 0 0 0 20.317,4.37 Z M8.02,15.331 C6.837,15.331 5.863,14.245 5.863,12.912 C5.863,11.579 6.819,10.493 8.02,10.493 C9.231,10.493 10.196,11.589 10.177,12.912 C10.177,14.246 9.221,15.331 8.02,15.331 Z M15.995,15.331 C14.812,15.331 13.838,14.245 13.838,12.912 C13.838,11.579 14.793,10.493 15.995,10.493 C17.206,10.493 18.171,11.589 18.152,12.912 C18.152,14.246 17.206,15.331 15.995,15.331 Z'
    'TeamSpeakSystems.TeamSpeakClient' = 'F1 M12.005,0.605 L11.915,0.605 L11.887,0.606 L11.823,0.606 L11.793,0.607 L11.723,0.608 L11.703,0.609 L11.613,0.612 L11.591,0.612 L11.521,0.615 L11.491,0.616 L11.428,0.619 L11.4,0.62 L11.31,0.625 L11.22,0.631 L11.205,0.631 L11.195,0.632 L11.131,0.637 L11.101,0.639 L11.031,0.644 L11.011,0.646 L10.923,0.654 L10.903,0.655 L10.833,0.662 L10.806,0.665 L10.741,0.671 L10.716,0.674 L10.628,0.684 L10.538,0.694 L10.515,0.697 L10.449,0.705 L10.441,0.707 L10.426,0.709 L10.423,0.709 L10.35,0.719 L10.335,0.721 L10.285,0.728 L10.245,0.734 L10.231,0.736 L10.158,0.746 L10.134,0.751 L10.064,0.761 L10.044,0.765 L9.956,0.78 L9.921,0.786 L9.903,0.79 L9.868,0.796 L9.848,0.799 L9.778,0.812 L9.758,0.816 L9.678,0.831 L9.675,0.831 L9.671,0.832 L9.666,0.833 L9.579,0.851 L9.572,0.853 L9.57,0.853 L9.536,0.861 L9.493,0.871 L9.475,0.873 L9.4,0.89 L9.387,0.893 L9.297,0.913 L9.207,0.933 L9.197,0.936 L9.117,0.956 L9.106,0.959 L9.019,0.981 L8.927,1.005 L8.839,1.029 L8.829,1.031 L8.745,1.055 L8.742,1.055 L8.652,1.081 L8.561,1.108 L8.56,1.108 L8.487,1.131 L8.477,1.134 L8.472,1.136 L8.469,1.136 L8.441,1.146 A6.02,6.02 0 0 0 8.251,1.208 L8.171,1.233 L7.914,1.324 L7.839,1.351 A8.04,8.04 0 0 0 7.534,1.471 C7.514,1.478 7.493,1.485 7.473,1.494 L7.329,1.554 A12.574,12.574 0 0 0 6.799,1.794 L6.729,1.828 L6.649,1.868 C6.479,1.953 6.309,2.042 6.143,2.135 C5.989,2.315 5.839,2.497 5.693,2.683 L5.633,2.763 L5.597,2.806 L5.602,2.803 C5.565,2.851 5.53,2.901 5.492,2.949 C5.415,3.052 5.336,3.154 5.261,3.259 C5.204,3.339 5.149,3.421 5.094,3.502 C5.013,3.62 4.931,3.736 4.854,3.857 C4.8,3.94 4.749,4.025 4.696,4.107 C4.622,4.227 4.546,4.347 4.476,4.469 C4.425,4.554 4.376,4.641 4.328,4.727 C4.258,4.853 4.187,4.977 4.118,5.107 C4.074,5.193 4.028,5.281 3.986,5.367 A16.1,16.1 0 0 0 3.799,5.746 C3.754,5.842 3.711,5.939 3.667,6.036 A16.02,16.02 0 0 0 3.234,7.099 L3.184,7.227 L3.193,7.215 C3.066,7.572 2.948,7.932 2.845,8.299 L2.738,8.348 A4.673,4.673 0 0 0 2.723,8.354 A4.75,4.75 0 0 0 2.163,8.661 A4.673,4.673 0 0 0 2.128,8.683 A4.693,4.693 0 0 0 1.635,9.053 A4.673,4.673 0 0 0 1.59,9.091 A4.705,4.705 0 0 0 1.163,9.518 A4.673,4.673 0 0 0 1.119,9.568 A4.692,4.692 0 0 0 0.753,10.056 A4.673,4.673 0 0 0 0.728,10.096 A4.663,4.663 0 0 0 0.426,10.649 A4.673,4.673 0 0 0 0.416,10.673 A4.638,4.638 0 0 0 0.189,11.279 A4.673,4.673 0 0 0 0.186,11.292 C0.126,11.5 0.078,11.712 0.046,11.932 A4.673,4.673 0 0 0 0.046,11.942 A4.7,4.7 0 0 0 0.046,13.26 A4.673,4.673 0 0 0 0.046,13.27 C0.078,13.488 0.126,13.702 0.186,13.91 A4.673,4.673 0 0 0 0.19,13.924 C0.251,14.132 0.327,14.334 0.416,14.529 A4.673,4.673 0 0 0 0.426,14.553 C0.516,14.745 0.616,14.93 0.729,15.107 A4.673,4.673 0 0 0 0.753,15.145 C0.865,15.317 0.988,15.481 1.121,15.635 A4.673,4.673 0 0 0 1.162,15.684 C1.295,15.834 1.437,15.977 1.588,16.11 A4.673,4.673 0 0 0 1.636,16.15 C1.791,16.284 1.954,16.406 2.126,16.517 A4.673,4.673 0 0 0 2.166,16.544 C2.344,16.657 2.53,16.759 2.723,16.848 A4.673,4.673 0 0 0 2.738,16.854 C2.935,16.944 3.138,17.02 3.348,17.082 A4.673,4.673 0 0 0 3.365,17.087 C3.572,17.147 3.785,17.194 4.002,17.225 A4.673,4.673 0 0 0 4.014,17.227 A4.698,4.698 0 0 0 5.329,17.227 A4.673,4.673 0 0 0 5.341,17.225 C5.559,17.194 5.771,17.147 5.978,17.087 A4.673,4.673 0 0 0 5.995,17.082 A4.67,4.67 0 0 0 6.604,16.855 A4.673,4.673 0 0 0 6.621,16.847 C6.813,16.757 6.999,16.657 7.176,16.544 A4.673,4.673 0 0 0 7.218,16.517 C7.388,16.406 7.553,16.283 7.708,16.151 A4.673,4.673 0 0 0 7.753,16.111 C7.905,15.978 8.048,15.834 8.182,15.681 A4.673,4.673 0 0 0 8.221,15.637 C8.355,15.481 8.478,15.317 8.591,15.144 A4.673,4.673 0 0 0 8.611,15.109 A4.62,4.62 0 0 0 8.917,14.552 A4.673,4.673 0 0 0 8.927,14.531 C9.016,14.334 9.092,14.131 9.154,13.921 A4.673,4.673 0 0 0 9.156,13.913 C9.216,13.705 9.264,13.492 9.296,13.273 A4.673,4.673 0 0 0 9.296,13.253 A4.698,4.698 0 0 0 9.336,12.372 A4.673,4.673 0 0 0 9.336,12.37 C9.336,12.32 9.331,12.272 9.326,12.223 A4.673,4.673 0 0 0 9.32,12.138 A4.176,4.176 0 0 0 9.292,11.916 A4.673,4.673 0 0 0 9.292,11.911 A4.606,4.606 0 0 0 8.988,10.813 A4.673,4.673 0 0 0 8.988,10.812 C8.958,10.742 8.927,10.672 8.894,10.602 A4.673,4.673 0 0 0 8.892,10.599 A4.528,4.528 0 0 0 8.809,10.434 A4.673,4.673 0 0 0 8.789,10.394 L8.719,10.271 A4.673,4.673 0 0 0 8.669,10.186 L8.632,10.126 A4.673,4.673 0 0 0 8.545,9.989 L8.533,9.973 A4.673,4.673 0 0 0 7.14,8.635 C7.122,8.624 7.105,8.612 7.087,8.602 A4.673,4.673 0 0 0 6.991,8.547 C6.955,8.526 6.919,8.504 6.881,8.484 A4.673,4.673 0 0 0 6.837,8.462 A4.636,4.636 0 0 0 5.469,7.998 A13.673,13.673 0 0 1 8.859,2.765 A10.301,10.301 0 0 1 12.006,2.272 C17.706,2.272 22.335,6.901 22.336,12.601 L22.336,12.603 C22.336,14.733 21.689,16.713 20.583,18.359 L20.57,18.377 C18.5,21.46 14.682,23.57 9.503,23.02 L9.523,23.036 C14.723,24.174 18.898,22.491 21.405,19.576 L21.387,19.602 A10.7,10.7 0 0 0 21.695,19.23 C21.713,19.207 21.73,19.182 21.749,19.159 C21.843,19.037 21.935,18.914 22.024,18.789 L22.124,18.643 A10.726,10.726 0 0 0 22.63,17.827 L22.706,17.694 C22.879,17.374 23.035,17.047 23.175,16.713 L23.237,16.555 A10.68,10.68 0 0 0 23.551,15.654 C23.567,15.601 23.584,15.549 23.598,15.497 A9.7,9.7 0 0 0 23.734,14.97 L23.737,14.952 C23.776,14.782 23.809,14.609 23.84,14.436 L23.865,14.276 A10.6,10.6 0 0 0 23.973,13.326 C23.977,13.266 23.983,13.208 23.985,13.149 C23.994,12.968 24,12.786 24,12.604 C24.001,5.982 18.626,0.605 12.005,0.605 Z M12.237,3.882 C13.6,5.255 14.372,7.087 14.647,9.111 C14.751,9.876 14.601,10.721 13.877,11.241 C13.819,11.574 13.992,11.937 14.144,12.296 C14.532,13.216 15.124,14.053 15.552,14.938 C15.936,15.736 14.92,16.326 14.178,16.568 A6.24,6.24 0 0 1 13.903,16.652 C13.951,17.035 14.177,17.322 14.118,17.655 A0.98,0.98 0 0 1 13.746,18.255 C13.746,18.255 14.026,19.133 13.366,19.515 C13.214,19.602 13.036,19.619 13.002,19.855 C12.938,20.323 12.868,20.781 12.498,21.162 C12.442,21.219 12.383,21.272 12.321,21.321 C16.647,21.169 20.291,17.814 20.693,13.391 C21.128,8.597 17.589,4.351 12.793,3.915 A8.865,8.865 0 0 0 12.237,3.881 Z M10.264,4.052 A8.68,8.68 0 0 0 8.261,4.724 C8.649,4.858 8.997,5.04 9.231,5.258 C10.321,6.268 10.86,7.261 11.161,8.641 C11.428,9.859 11.556,10.45 10.916,10.894 C10.051,11.494 11.839,14.058 12.188,14.8 C11.728,15.392 11.126,15.379 10.808,15.543 C10.632,15.633 10.705,15.969 10.734,16.228 C10.762,16.482 10.994,16.641 10.867,16.838 C10.753,17.013 10.317,17.026 10.13,17.148 C10.312,17.348 10.715,17.547 10.66,17.806 C10.62,18.006 10.168,17.972 9.994,18.428 C9.901,18.673 9.949,19.126 9.756,19.355 C9.308,19.885 8.839,19.975 7.906,19.872 A15.94,15.94 0 0 1 6.998,19.745 A8.61,8.61 0 0 0 9.261,20.882 C9.511,20.964 9.778,20.992 10.041,20.964 C10.533,20.918 10.875,20.738 11.207,20.344 C11.427,20.084 11.372,19.568 11.477,19.29 C11.676,18.77 12.19,18.812 12.237,18.584 C12.297,18.288 11.839,18.061 11.633,17.834 C11.847,17.696 12.34,17.681 12.471,17.481 C12.616,17.258 12.351,17.077 12.319,16.788 C12.287,16.494 12.204,16.112 12.404,16.008 C12.764,15.822 13.449,15.836 13.973,15.164 C13.576,14.32 11.543,11.404 12.526,10.722 C13.254,10.216 13.109,9.545 12.806,8.159 C12.462,6.589 11.849,5.461 10.611,4.312 A2.214,2.214 0 0 0 10.264,4.052 Z'
    'Telegram.TelegramDesktop' = 'F1 M11.944,0 A12,12 0 0 0 0,12 A12,12 0 0 0 12,24 A12,12 0 0 0 24,12 A12,12 0 0 0 12,0 A12,12 0 0 0 11.944,0 Z M16.906,7.224 C17.006,7.222 17.227,7.247 17.371,7.364 A0.506,0.506 0 0 1 17.542,7.689 C17.558,7.782 17.578,7.995 17.562,8.161 C17.382,10.059 16.6,14.663 16.202,16.788 C16.034,17.688 15.703,17.989 15.382,18.018 C14.686,18.083 14.157,17.558 13.482,17.116 C12.426,16.423 11.829,15.992 10.804,15.316 C9.619,14.536 10.387,14.106 11.062,13.406 C11.239,13.222 14.309,10.429 14.369,10.176 C14.376,10.144 14.383,10.026 14.313,9.964 C14.243,9.902 14.139,9.923 14.064,9.94 C13.958,9.964 12.271,11.08 9.003,13.285 C8.523,13.615 8.09,13.775 7.701,13.765 C7.273,13.757 6.449,13.524 5.836,13.325 C5.084,13.08 4.487,12.951 4.539,12.536 C4.566,12.32 4.864,12.099 5.432,11.873 C8.93,10.349 11.262,9.344 12.43,8.859 C15.762,7.473 16.455,7.232 16.906,7.224 Z'
    '9NKSQGP7F2NH' = 'F1 M17.472,14.382 C17.175,14.233 15.714,13.515 15.442,13.415 C15.169,13.316 14.971,13.267 14.772,13.565 C14.575,13.862 14.005,14.531 13.832,14.729 C13.659,14.928 13.485,14.952 13.188,14.804 C12.891,14.654 11.933,14.341 10.798,13.329 C9.915,12.541 9.318,11.568 9.145,11.27 C8.972,10.973 9.127,10.812 9.275,10.664 C9.409,10.531 9.573,10.317 9.721,10.144 C9.87,9.97 9.919,9.846 10.019,9.647 C10.118,9.449 10.069,9.276 9.994,9.127 C9.919,8.978 9.325,7.515 9.078,6.92 C8.836,6.341 8.591,6.42 8.409,6.41 C8.236,6.402 8.038,6.4 7.839,6.4 C7.641,6.4 7.319,6.474 7.047,6.772 C6.775,7.069 6.007,7.788 6.007,9.251 C6.007,10.713 7.072,12.126 7.22,12.325 C7.369,12.523 9.316,15.525 12.297,16.812 C13.006,17.118 13.559,17.301 13.991,17.437 C14.703,17.664 15.351,17.632 15.862,17.555 C16.433,17.47 17.62,16.836 17.868,16.142 C18.116,15.448 18.116,14.853 18.041,14.729 C17.967,14.605 17.769,14.531 17.471,14.382 M12.05,21.785 L12.046,21.785 A9.87,9.87 0 0 1 7.015,20.407 L6.654,20.193 L2.913,21.175 L3.911,17.527 L3.676,17.153 A9.86,9.86 0 0 1 2.166,11.893 C2.167,6.443 6.602,2.009 12.054,2.009 C14.694,2.009 17.176,3.039 19.042,4.907 A9.825,9.825 0 0 1 21.935,11.901 C21.932,17.351 17.498,21.785 12.05,21.785 M20.463,3.488 A11.815,11.815 0 0 0 12.05,0 C5.495,0 0.16,5.335 0.157,11.892 C0.157,13.988 0.704,16.034 1.745,17.837 L0.057,24 L6.362,22.346 A11.882,11.882 0 0 0 12.045,23.794 L12.05,23.794 C18.604,23.794 23.94,18.459 23.943,11.901 A11.821,11.821 0 0 0 20.463,3.488 Z'
    'Guru3D.Afterburner' = 'F1 M16.362,10.042 C15.318,10.602 14.169,11.092 12.662,11.184 A4.26,4.26 0 0 1 10.341,10.628 C10.186,10.538 9.831,10.368 9.838,10.171 C9.849,9.929 10.42,9.868 10.654,9.865 C15.916,9.687 16.944,7.393 16.94,7.302 C16.94,7.219 16.85,7.313 16.85,7.313 C15.47,9.09 11.913,9.286 11.913,9.286 C11.036,9.407 10.152,9.206 9.698,8.757 A0.794,0.794 0 0 1 9.483,8.367 C9.381,8.489 9.313,8.617 9.192,8.746 C9.078,8.874 8.734,9.245 8.708,8.806 C8.689,8.481 8.784,8.413 8.908,8.22 A5.178,5.178 0 0 1 9.101,7.944 C9.475,7.454 9.785,6.947 10.224,6.542 C10.261,6.504 10.334,6.467 10.314,6.432 A6.221,6.221 0 0 0 6.69,10.598 A6.508,6.508 0 0 0 6.46,12.318 C6.46,12.938 6.542,13.527 6.67,14.068 C6.928,15.141 7.23,15.885 7.703,16.728 C7.858,16.517 7.922,16.237 8.009,15.976 C8.107,15.7 8.175,15.334 8.311,15.106 C8.632,14.578 10.39,14.71 9.91,14.343 A3.613,3.613 0 0 1 9.513,13.984 A7.083,7.083 0 0 1 8.84,13.153 C8.428,12.571 8.084,11.868 8.05,10.953 C8.519,12.163 9.23,13.175 10.363,13.727 C10.741,13.909 11.176,14.105 11.686,14.094 C10.345,13.841 9.524,12.809 8.969,11.72 C8.882,11.55 8.761,11.388 8.719,11.244 A0.4,0.4 0 0 1 8.708,11.055 C8.784,10.719 9.192,10.885 9.434,10.972 A8.489,8.489 0 0 0 13.036,11.41 A6.678,6.678 0 0 0 14.91,10.934 C15.455,10.707 15.95,10.416 16.362,10.038 M14.022,12.695 A8.001,8.001 0 0 1 11.622,12.506 A3.969,3.969 0 0 1 9.868,11.641 C9.687,11.475 9.573,11.172 9.271,11.244 C9.245,11.464 9.422,11.622 9.543,11.758 A3.507,3.507 0 0 0 11.116,12.654 C11.951,12.911 13.119,12.937 14.022,12.692 M11.35,10.22 C11.172,10.22 10.579,10.122 10.564,10.318 C10.552,10.439 10.809,10.53 10.945,10.568 C11.475,10.704 12.2,10.654 12.729,10.605 A8.515,8.515 0 0 0 14.827,10.14 C15.817,9.778 16.622,9.26 17.284,8.59 C17.465,8.41 17.446,8.356 17.25,8.523 A6.365,6.365 0 0 1 15.481,9.555 C14.309,10.027 12.964,10.22 11.35,10.22 M17.926,3.503 C18.062,3.537 18.225,3.53 18.296,3.571 C18.429,3.651 18.429,3.844 18.52,4.002 C17.98,4.093 17.802,3.7 17.548,3.417 C17.639,3.424 17.775,3.469 17.926,3.503 M7.325,16.57 C6.932,15.957 4.935,13.38 6.493,9.581 C8.621,4.403 14.373,5.809 14.914,6.024 C14.978,5.59 15.171,5.14 15.678,5.03 A1.712,1.712 0 0 1 16.29,5.03 C15.768,5.223 15.213,5.457 15.24,6.006 C15.262,6.496 15.76,6.841 16.176,6.916 C16.176,6.916 16.506,6.988 16.743,6.841 A0.019,0.019 0 0 0 16.759,6.829 C16.823,6.792 16.879,6.754 16.963,6.724 A0.979,0.979 0 0 1 17.492,6.701 C17.541,6.712 17.635,6.791 17.719,6.788 C17.771,6.788 17.855,6.712 17.93,6.701 C18.13,6.663 18.327,6.773 18.512,6.848 C18.637,6.901 18.977,6.947 19,7.121 C19.011,7.241 18.822,7.385 18.72,7.461 A1.765,1.765 0 0 1 18.297,7.691 C18.857,7.646 19.979,7.211 19.809,7.937 C19.794,8.013 19.752,8.077 19.767,8.115 C20.345,7.918 20.527,7.43 20.44,6.743 C20.364,6.765 20.3,6.913 20.24,6.958 L20.24,6.954 C20.24,6.758 20.25,6.463 20.115,6.342 C20.183,6.701 19.994,6.872 19.733,6.996 A6.176,6.176 0 0 0 19.038,6.021 C19.011,6.134 19.026,6.281 18.992,6.391 A0.518,0.518 0 0 0 18.554,6.04 C18.425,6.02 18.282,6.062 18.127,6.04 C17.927,6.006 17.696,5.866 17.681,5.715 C17.654,5.465 18.104,5.348 18.331,5.287 C18.38,5.45 18.448,5.582 18.501,5.737 A1.693,1.693 0 0 1 19.465,5.307 C19.567,5.307 19.794,5.344 19.828,5.42 C19.907,5.582 19.699,5.775 19.638,5.847 C19.601,5.885 19.54,5.927 19.559,5.949 C19.949,5.847 20.126,5.594 20.399,5.405 C20.542,5.594 20.595,5.995 20.572,6.263 C20.882,5.96 20.89,5.439 20.863,4.887 A1.761,1.761 0 0 1 21.612,5.484 A1.943,1.943 0 0 0 20.932,4.728 C20.832,4.664 20.704,4.634 20.629,4.562 C20.561,4.494 20.478,4.259 20.387,4.24 C20.274,4.218 20.122,4.35 19.99,4.358 C19.752,4.377 19.623,4.214 19.574,3.98 C18.996,4.138 18.774,3.783 18.637,3.348 C18.614,3.273 18.614,3.168 18.577,3.084 C18.535,2.978 18.304,2.872 18.183,2.827 A1.092,1.092 0 0 0 17.635,2.759 C17.465,2.785 17.341,2.872 17.144,2.879 C16.668,2.906 16.173,2.699 15.787,2.509 A8.289,8.289 0 0 1 12.896,0.113 C12.866,0.075 12.843,0.019 12.786,0 C12.911,0.385 13.134,0.707 13.342,1.005 C13.981,1.92 14.812,2.585 15.625,3.22 A1.308,1.308 0 0 1 14.82,3.012 A4.165,4.165 0 0 1 14.17,2.596 C13.32,3.322 11.622,3.406 10.254,3.73 C10.821,3.711 11.671,3.893 12.17,3.976 L12.155,3.976 C9.766,4.07 7.706,4.77 6.278,6.123 C6.648,5.987 6.984,5.817 7.396,5.718 C6.806,6.255 6.225,6.814 5.752,7.468 C5.284,8.115 4.785,8.798 4.766,9.872 C5.053,9.592 5.344,9.23 5.745,9.025 A13.108,13.108 0 0 0 4.895,11.293 C4.698,12.011 4.403,13.206 4.875,13.875 C4.905,13.637 4.905,13.365 5.065,13.251 C5.345,13.912 5.825,15.247 7.325,16.57 M13.005,2.475 C13.119,2.577 13.338,2.748 13.47,2.74 C13.678,2.74 13.784,2.551 13.928,2.468 C13.209,2.147 12.54,1.682 11.894,1.3 C11.992,1.451 12.121,1.58 12.249,1.735 C12.488,2.007 12.726,2.241 13.005,2.475 M4.955,7.635 C5.03,7.79 4.955,8.001 4.966,8.152 C5.2,7.517 5.654,7.018 6.085,6.58 C6.108,6.554 6.172,6.5 6.134,6.508 C5.907,6.618 5.779,6.822 5.469,6.848 C5.295,6.652 5.295,6.055 5.529,5.926 C5.817,6.013 6.006,5.764 5.975,5.499 C5.919,5.076 5.397,4.792 5.159,4.622 C5.284,4.781 5.526,4.925 5.582,5.159 C5.602,5.242 5.597,5.401 5.507,5.427 C5.374,5.465 5.299,5.317 5.167,5.337 C5.053,5.355 5,5.556 4.977,5.696 A2.76,2.76 0 0 0 4.947,6.225 C4.947,6.312 4.981,6.444 4.917,6.508 C4.837,6.47 4.819,6.372 4.785,6.293 C4.66,6.017 4.445,5.646 4.531,5.28 C4.588,5.257 4.694,5.287 4.731,5.25 C4.751,5.023 4.588,4.807 4.441,4.664 A0.983,0.983 0 0 0 3.515,4.437 C3.726,4.475 4.195,4.505 4.199,4.739 C4.199,4.826 4.097,4.951 4.07,5.019 C3.904,5.427 4.093,5.949 4.29,6.213 C4.403,6.365 4.57,6.508 4.471,6.788 C4.343,6.78 4.225,6.698 4.108,6.633 C3.942,6.538 3.768,6.448 3.685,6.304 C3.602,6.142 3.595,5.979 3.481,5.858 C3.197,5.537 2.585,5.314 2.139,5.586 C2.517,5.575 2.869,5.597 3.016,5.846 A1.119,1.119 0 0 1 3.136,6.3 C3.144,6.368 3.126,6.46 3.159,6.508 C3.216,6.606 3.394,6.591 3.499,6.652 C3.639,6.732 3.726,6.95 3.881,7.087 A1.02,1.02 0 0 0 4.014,7.189 C4.256,7.332 4.83,7.385 4.951,7.635 M7.997,17.692 C7.419,17.998 7.083,18.599 7.011,19.362 C7.124,19.06 7.441,18.902 7.778,18.747 C7.994,18.648 8.379,18.55 8.44,18.35 C8.493,18.195 8.477,17.945 8.402,17.843 C8.319,17.73 8.175,17.696 7.997,17.693 M9.403,20.376 A1.708,1.708 0 0 0 8.496,21.756 C8.613,21.476 8.92,21.358 9.23,21.226 C9.419,21.15 9.747,21.064 9.808,20.909 C9.853,20.784 9.853,20.583 9.785,20.493 C9.721,20.398 9.502,20.326 9.403,20.372 M11.104,21.997 C10.783,22.284 10.598,22.877 10.628,23.441 C10.708,23.12 10.953,22.995 11.233,22.81 C11.395,22.708 11.724,22.549 11.785,22.39 A0.469,0.469 0 0 0 11.667,21.929 C11.486,21.778 11.214,21.903 11.1,22.001 M13.727,22.568 C13.414,22.844 13.312,23.399 13.387,24 C13.463,23.698 13.625,23.55 13.841,23.365 C13.969,23.252 14.173,23.101 14.215,22.945 C14.283,22.689 14.007,22.435 13.724,22.568 M14.268,16.483 C14.442,16.505 14.608,16.596 14.744,16.641 C14.755,16.592 14.694,16.57 14.664,16.543 C14.279,16.214 13.387,16.347 13.191,16.751 C13.225,16.823 13.346,16.827 13.364,16.913 C13.38,17.004 13.247,17.136 13.179,17.208 C13.002,17.401 12.835,17.511 12.635,17.647 C12.537,17.715 12.45,17.828 12.333,17.817 C12.393,17.579 12.522,17.484 12.623,17.28 C12.699,17.144 12.873,16.781 12.775,16.634 C12.718,16.539 12.42,16.588 12.375,16.483 C12.336,16.396 12.405,16.286 12.454,16.233 C12.594,16.082 12.884,15.999 13.141,15.946 C12.748,15.946 12.038,16.078 11.871,16.403 C11.758,16.623 11.856,16.933 12.102,16.959 C12.197,17.265 11.951,17.643 11.769,17.783 A0.344,0.344 0 0 1 11.619,17.866 C11.316,17.904 11.399,17.556 11.323,17.336 C11.297,17.261 11.248,17.197 11.203,17.136 C11.119,17.919 11.289,18.69 11.467,19.306 C11.448,19.091 11.482,18.876 11.618,18.811 C11.928,18.66 12.344,18.886 12.707,18.909 C13.085,18.928 13.304,18.697 13.565,18.689 C13.701,18.689 13.799,18.781 13.924,18.75 C14.011,18.728 14.083,18.569 14.158,18.47 A1.017,1.017 0 0 1 14.423,18.214 C14.782,18.006 15.153,18.289 15.39,18.422 C15.179,18.032 14.476,17.734 13.939,17.994 C13.826,18.047 13.735,18.187 13.603,18.259 C13.398,18.38 13.123,18.346 12.858,18.335 C12.768,18.327 12.669,18.354 12.598,18.293 C12.665,17.953 12.99,17.942 13.232,17.794 C13.58,17.586 13.912,17.269 13.95,16.774 C13.95,16.706 13.924,16.611 13.977,16.547 C14.026,16.479 14.151,16.471 14.267,16.487 M17.405,21.691 C17.269,21.521 16.959,21.566 16.917,21.778 C16.879,21.993 17.068,22.216 17.201,22.352 A1.126,1.126 0 0 0 17.715,22.712 C17.726,22.712 17.734,22.73 17.737,22.712 A1.01,1.01 0 0 1 17.522,22.235 C17.484,22.024 17.496,21.805 17.402,21.687 M17.987,12.344 C18.346,12.37 18.834,12.484 18.966,12.692 C18.879,12.408 18.335,10.825 15.81,10.934 C16.313,11.085 16.887,11.255 17.322,11.531 C17.454,11.611 17.647,11.735 17.624,11.936 C17.598,12.159 17.178,12.37 16.876,12.393 C16.551,12.416 16.301,12.265 16.112,12.166 C16.433,12.575 16.959,12.881 17.703,12.801 C17.685,12.707 17.56,12.597 17.613,12.454 C17.651,12.355 17.813,12.329 17.987,12.34 M20.073,18.38 C19.975,18.403 19.854,18.543 19.865,18.682 C19.885,18.872 20.119,18.962 20.33,18.947 A1.175,1.175 0 0 0 21.048,18.656 C20.652,18.758 20.376,18.316 20.073,18.38 M20.413,17.458 C20.648,17.118 20.723,16.562 20.806,16.044 C20.848,15.768 20.886,15.515 20.966,15.311 C21.056,15.091 21.207,14.918 21.26,14.695 C21.31,14.479 21.222,14.325 21.147,14.147 C20.973,13.747 20.799,13.349 20.474,13.145 C20.088,12.9 19.487,12.968 18.939,13.013 A18.282,18.282 0 0 0 18.172,13.089 A5.216,5.216 0 0 1 17.378,13.153 C16.282,13.133 15.651,12.605 15.53,11.611 C15.53,11.611 15.53,11.599 15.519,11.603 C15.368,12.593 15.927,13.179 16.729,13.353 C16.793,13.489 16.939,13.61 16.891,13.799 C16.838,14.026 16.467,14.033 16.207,13.999 A1.425,1.425 0 0 1 15.549,13.719 A3.383,3.383 0 0 1 14.695,12.719 A2.699,2.699 0 0 0 17.416,14.555 C17.896,14.521 18.335,14.415 18.716,14.268 C18.161,14.268 17.424,14.287 17.265,13.901 A0.503,0.503 0 0 1 17.325,13.463 C17.795,13.519 18.214,13.417 18.607,13.395 A2.744,2.744 0 0 1 19.567,13.512 A1.22,1.22 0 0 1 20.209,13.95 C20.481,14.35 20.512,14.937 20.413,15.511 A7.181,7.181 0 0 1 19.96,16.921 C19.59,17.843 18.849,19.238 18.263,19.756 C17.56,20.349 16.679,20.693 15.655,20.958 A6.66,6.66 0 0 1 14.332,21.166 C13.278,21.211 12.431,21.064 11.872,20.568 A2.445,2.445 0 0 1 11.267,19.654 A6.474,6.474 0 0 1 10.904,16.614 C10.866,16.607 10.84,16.649 10.821,16.66 C10.791,16.69 10.764,16.725 10.731,16.751 C10.36,17.084 9.585,17.564 8.897,17.239 A0.635,0.635 0 0 1 8.583,16.951 C8.394,16.588 8.678,16.275 8.897,16.105 C9.059,15.98 9.279,15.821 9.551,15.889 C9.713,15.927 9.967,16.135 9.967,16.305 C9.967,16.403 9.744,16.585 9.573,16.585 C9.396,16.585 9.283,16.441 9.196,16.358 C9.18,16.331 9.15,16.271 9.109,16.298 C8.919,17.128 10.095,17.098 10.499,16.702 C10.847,16.362 10.979,15.64 10.662,15.182 C10.473,14.918 10.122,14.816 9.732,14.872 C9.385,14.925 8.92,15.024 8.704,15.186 C8.402,15.421 8.364,15.912 8.244,16.297 A3.651,3.651 0 0 1 7.79,17.269 C7.763,17.307 7.718,17.333 7.725,17.379 C8.19,17.409 8.587,17.529 8.727,17.866 A0.907,0.907 0 0 1 8.765,18.331 C8.7,18.633 8.527,18.886 8.663,19.246 C8.889,19.843 9.755,19.956 10.023,20.5 C10.137,20.723 10.114,21.037 10.258,21.256 C10.435,21.525 10.855,21.494 11.244,21.559 C11.464,21.604 11.683,21.649 11.849,21.751 C12.17,21.941 12.181,22.383 12.567,22.519 C12.797,22.594 12.997,22.481 13.191,22.428 C13.341,22.386 13.501,22.364 13.644,22.338 C13.981,22.284 14.226,22.364 14.544,22.458 A1.406,1.406 0 0 0 15.439,22.458 C15.696,22.36 15.882,22.182 16.082,22.02 C16.49,21.695 16.891,21.389 17.435,21.215 C17.987,21.041 18.645,20.954 18.947,20.572 A2.124,2.124 0 0 0 19.249,19.733 C19.389,19.102 19.593,18.531 19.888,18.081 C20.039,17.855 20.258,17.681 20.413,17.458 M21.653,13.338 C21.566,13.455 21.373,13.47 21.245,13.55 C21.218,14.01 21.721,13.53 21.653,13.334 M21.843,15.526 C21.657,15.647 21.29,15.462 21.132,15.621 C21.048,16.226 21.785,15.78 21.861,15.553 C21.861,15.538 21.861,15.523 21.838,15.526'
    'OBSProject.OBSStudio' = 'F1 M12,24 C5.383,24 0,18.617 0,12 C0,5.383 5.383,0 12,0 C18.617,0 24,5.383 24,12 C24,18.617 18.617,24 12,24 Z M12,1.109 C5.995,1.109 1.11,5.995 1.11,12 C1.11,18.005 5.995,22.89 12,22.89 C18.005,22.89 22.89,18.005 22.89,12 C22.89,5.995 18.005,1.109 12,1.109 Z M6.182,5.99 C6.534,4.292 7.685,2.761 9.232,1.994 C8.963,2.267 8.637,2.477 8.388,2.774 C7.368,3.874 6.908,5.466 7.189,6.93 C7.544,9.165 9.644,10.99 11.921,10.958 C13.686,11.037 15.406,10.021 16.269,8.49 C18.117,8.553 19.914,9.507 20.969,11.038 C21.509,11.837 21.931,12.774 21.96,13.749 C21.618,12.454 20.758,11.303 19.585,10.654 C18.45,10.015 17.056,9.852 15.813,10.229 C14.253,10.677 12.964,11.952 12.52,13.522 C12.143,14.772 12.304,16.15 12.897,17.294 C12.072,18.723 10.582,19.743 8.965,20.05 C7.721,20.311 6.414,20.109 5.256,19.586 C6.292,19.888 7.417,19.941 8.447,19.575 C9.828,19.118 10.969,18.008 11.471,16.64 C12.027,15.15 11.816,13.379 10.88,12.1 C10.18,11.093 9.077,10.383 7.878,10.131 C7.498,10.063 7.114,10.033 6.73,9.997 C6.119,8.766 5.896,7.337 6.202,6.001 L6.182,5.99 Z'
    'VideoLAN.VLC' = 'F1 M12.032,0 C11.15,0 10.977,0.136 10.977,0.136 C10.804,0.192 10.622,0.391 10.567,0.566 L9.683,3.381 C10.156,3.554 11.005,3.807 11.917,3.807 C13.015,3.807 13.934,3.458 14.293,3.3 L13.435,0.566 C13.38,0.39 13.198,0.195 13.028,0.129 C13.028,0.129 12.914,0 12.032,0 Z M15.596,7.455 C15.236,7.795 14.269,8.392 11.917,8.392 C9.624,8.392 8.728,7.825 8.395,7.481 L7.007,11.904 C7.234,12.265 8.261,13.463 11.891,13.463 C15.648,13.463 16.745,12.116 16.956,11.789 Z M7.007,11.904 L6.004,15.096 L4.343,15.096 C4.094,15.096 3.833,15.289 3.76,15.527 L1.426,23.159 A0.396,0.396 0 0 0 1.409,23.313 C1.409,23.318 1.407,23.323 1.407,23.329 C1.407,23.413 1.431,23.555 1.431,23.555 C1.463,23.8 1.692,24 1.94,24 L22.06,24 C22.308,24 22.536,23.801 22.569,23.555 C22.569,23.555 22.593,23.413 22.593,23.329 A0.025,0.025 0 0 0 22.59,23.319 A0.32,0.32 0 0 0 22.593,23.287 A0.41,0.41 0 0 0 22.574,23.159 L20.24,15.527 C20.167,15.289 19.906,15.096 19.657,15.096 L17.994,15.096 L18.194,15.735 C17.953,16.22 16.706,18.115 11.891,18.115 C7.291,18.115 6.063,16.385 5.781,15.808 Z'
    '9NCBCSZSJRSB' = 'F1 M12,0 C5.4,0 0,5.4 0,12 C0,18.6 5.4,24 12,24 C18.6,24 24,18.6 24,12 C24,5.4 18.66,0 12,0 Z M17.521,17.34 C17.281,17.699 16.861,17.82 16.5,17.58 C13.68,15.84 10.14,15.479 5.939,16.439 C5.521,16.561 5.16,16.26 5.04,15.9 C4.92,15.479 5.22,15.12 5.58,15 C10.14,13.979 14.1,14.4 17.22,16.32 C17.64,16.5 17.699,16.979 17.521,17.34 Z M18.961,14.04 C18.66,14.46 18.12,14.64 17.699,14.34 C14.46,12.36 9.54,11.76 5.76,12.96 C5.281,13.08 4.74,12.84 4.62,12.36 C4.5,11.88 4.74,11.339 5.22,11.219 C9.6,9.9 15,10.561 18.72,12.84 C19.081,13.021 19.26,13.62 18.961,14.04 Z M19.081,10.68 C15.24,8.4 8.82,8.16 5.16,9.301 C4.56,9.48 3.96,9.12 3.78,8.58 C3.6,7.979 3.96,7.38 4.5,7.199 C8.76,5.939 15.78,6.179 20.221,8.82 C20.76,9.12 20.94,9.84 20.64,10.38 C20.341,10.801 19.62,10.979 19.081,10.68 Z'
    '7zip.7zip' = 'F1 M0,18.858 L24,18.858 L24,8.181 L10.717,8.181 L10.717,5.142 L0,5.142 Z M2.021,7.271 L8.678,7.271 L8.678,9.265 C6.938,11.355 5.838,13.767 5.73,16.669 L3.477,16.669 C3.567,14.168 3.83,11.715 5.76,9.675 L5.793,9.642 L2.021,9.642 Z M10.471,8.524 L23.686,8.524 L23.686,18.667 L10.47,18.667 Z M16.481,9.737 L16.481,16.608 L17.963,16.608 L17.963,9.738 Z M19.236,9.78 L19.236,16.692 L20.852,16.692 L20.852,14.272 L21.881,14.272 C22.311,14.271 22.635,13.982 22.85,13.556 C23.277,12.708 23.279,11.299 22.826,10.464 C22.599,10.045 22.255,9.767 21.793,9.78 Z M11.312,9.782 L11.312,11.378 L13.529,11.378 L11.225,15.114 L11.225,16.654 L15.512,16.654 L15.512,15.1 L12.814,15.1 L15.6,11.191 L15.6,9.781 Z M20.764,11.294 L21.359,11.294 C21.523,11.288 21.646,11.375 21.73,11.511 C21.9,11.784 21.902,12.247 21.734,12.501 A0.364,0.364 0 0 1 21.361,12.677 L20.811,12.724 Z'
    'Bitwarden.Bitwarden' = 'F1 M21.722,0.296 A0.964,0.964 0 0 0 21.018,0 L2.982,0 A0.959,0.959 0 0 0 2.279,0.296 A0.96,0.96 0 0 0 1.982,0.998 L1.982,12.998 C1.982,13.893 2.156,14.781 2.505,15.663 C2.854,16.543 3.288,17.323 3.805,18.008 C4.322,18.688 4.937,19.354 5.653,20.001 A21.807,21.807 0 0 0 7.633,21.61 C8.238,22.037 8.868,22.44 9.526,22.822 C10.183,23.203 10.651,23.46 10.926,23.594 C11.202,23.728 11.426,23.835 11.59,23.905 A0.916,0.916 0 0 0 12.404,23.905 C12.572,23.832 12.793,23.728 13.071,23.594 C13.346,23.46 13.814,23.2 14.472,22.822 A25.305,25.305 0 0 0 16.366,21.61 A21.891,21.891 0 0 0 18.348,20 C19.064,19.353 19.678,18.69 20.195,18.007 C20.712,17.324 21.144,16.544 21.495,15.662 C21.845,14.783 22.019,13.895 22.019,12.997 L22.019,1.001 A0.95,0.95 0 0 0 21.722,0.296 Z M19.397,13.111 C19.397,17.455 12,21.198 12,21.198 L12,2.57 L19.397,2.57 L19.397,13.11 Z'
    'Malwarebytes.Malwarebytes' = 'F1 M10.87,22.903 C11.027,22.903 11.15,22.779 11.15,22.62 C11.15,22.496 11.062,22.337 10.905,22.337 L10.817,22.337 L10.624,22.302 C7.386,21.666 4.989,18.752 4.989,15.342 C4.989,13.894 5.426,12.517 6.179,11.404 C6.302,11.245 6.494,11.121 6.704,11.316 L11.815,16.544 C11.85,16.579 11.937,16.632 12.008,16.632 C12.095,16.632 12.165,16.597 12.2,16.544 L17.346,11.351 C17.539,11.157 17.714,11.192 17.819,11.386 A7.1,7.1 0 0 1 19.009,15.325 C19.009,17.144 18.326,18.787 17.206,20.041 C17.171,20.077 17.119,20.13 17.084,20.165 C17.084,20.2 17.049,20.253 17.049,20.288 C17.049,20.448 17.171,20.571 17.329,20.571 L17.364,20.571 C17.399,20.571 17.451,20.536 17.486,20.536 C24.312,17.639 23.998,10.786 23.998,10.786 C23.998,6.882 22.159,3.368 19.324,1.16 C19.202,1.071 19.009,1.071 18.921,1.195 L12.218,8.048 C12.095,8.172 11.902,8.172 11.78,8.048 L5.023,1.195 C4.901,1.071 4.744,1.071 4.621,1.16 C1.838,3.368 0,6.829 0,10.786 C0,17.073 4.709,22.267 10.783,22.903 Z'
    'Notepad++.Notepad++' = 'F1 M14.443,2.285 C14.138,2.29 13.843,2.345 13.59,2.533 C13.334,2.701 13.044,2.853 12.867,3.111 A6.273,6.273 0 0 0 12.157,5.574 C11.148,5.161 10.077,4.858 8.98,4.898 A8.602,8.602 0 0 0 7.05,5.502 C5.79,6.159 4.992,7.445 4.52,8.748 A6.84,6.84 0 0 0 3.916,10.553 C3.809,11.121 3.594,11.668 3.559,12.248 C3.557,12.642 3.588,13.036 3.582,13.43 C3.16,13.693 2.656,13.675 2.184,13.758 C1.844,13.75 1.514,13.578 1.17,13.688 C0.81,13.86 0.42,13.957 0.059,14.125 C-0.028,14.635 -0.107,15.35 0.516,15.549 C1.58,15.547 2.648,15.551 3.711,15.57 C3.903,16.55 4.091,17.56 4.609,18.43 C5.222,19.417 5.822,20.455 6.756,21.18 C7.644,21.773 8.776,21.797 9.795,21.621 C10.182,21.578 10.451,21.271 10.799,21.129 C11.011,21.003 11.326,20.973 11.406,20.701 C12.104,19.571 11.569,18.17 10.936,17.141 C10.533,16.434 9.661,16.288 8.918,16.321 C8.482,16.386 8.206,16.761 7.855,16.988 C7.467,17.223 7.094,17.723 7.387,18.174 C7.638,18.647 7.948,19.281 8.58,19.248 C8.979,19.202 9.512,19.112 9.686,18.695 C9.763,18.19 9.167,17.947 8.766,17.857 C8.785,18.104 8.811,18.351 8.836,18.6 C8.629,18.457 8.421,18.32 8.211,18.182 C8.339,17.515 9.081,17.532 9.591,17.328 C10.111,18.138 10.659,19.18 10.236,20.143 C9.747,20.755 8.866,20.678 8.182,20.518 C7.288,20.381 6.695,19.585 6.301,18.836 C5.707,17.801 4.978,16.691 5.105,15.449 C5.522,15.428 5.939,15.429 6.355,15.453 C6.753,15.547 7.107,15.891 7.537,15.723 C8.459,15.471 9.418,15.623 10.359,15.613 C11.099,15.561 11.843,15.551 12.584,15.582 C12.852,15.655 12.995,15.982 13.304,15.962 C13.662,16.082 13.862,15.716 14.131,15.562 A17.954,17.954 0 0 1 15.921,15.564 C16.204,16.058 16.627,16.586 17.231,16.656 C17.965,16.683 18.587,16.163 18.984,15.592 C19.504,15.709 20.066,15.874 20.57,15.613 C21.665,15.149 22.87,15.149 24,14.828 L24,14.506 C23.093,13.896 21.973,14.065 20.957,13.811 C20.182,13.678 19.395,13.799 18.617,13.789 C18.272,13.553 17.934,13.28 17.498,13.252 C17.364,13.311 17.228,13.365 17.094,13.42 C17.45,13.46 17.822,13.54 18.088,13.8 C17.752,13.78 17.404,13.796 17.086,13.674 C16.658,13.831 16.251,14.074 16.184,14.568 C16.002,14.313 16.267,14.075 16.373,13.848 C16.133,13.341 15.547,13.08 15.379,12.533 A0.289,0.289 0 0 1 15.859,12.525 C16.093,12.87 16.285,13.24 16.432,13.629 C16.649,13.642 16.867,13.656 17.086,13.674 L17.086,13.424 C16.977,13.469 16.87,13.514 16.764,13.566 C16.575,13.154 16.413,12.729 16.279,12.295 C16.537,12.357 16.785,12.45 17.045,12.502 C18.221,12.318 19.484,12.09 20.405,11.27 C20.599,11.07 20.947,10.9 20.889,10.572 C20.832,10.098 20.487,9.731 20.316,9.295 C20.583,9.194 20.851,9.095 21.109,8.975 C22.027,8.076 22.486,6.79 22.586,5.527 C22.494,4.854 22.304,4.114 21.783,3.641 C20.833,3.161 19.713,3.317 18.748,3.666 C18.311,3.84 17.988,4.193 17.625,4.479 C17.329,4.413 17.148,4.069 16.953,3.846 C16.578,3.206 16.063,2.611 15.357,2.336 C15.064,2.325 14.749,2.281 14.443,2.286 Z M14.838,2.801 C15.428,2.821 15.947,3.307 16.281,3.773 C16.503,4.143 16.805,4.455 17.166,4.689 A5.218,5.218 0 0 1 16.889,8.48 C16.722,8.855 16.37,9.085 16.025,9.275 C15.115,9.542 14.151,9.142 13.504,8.492 L13.516,8.398 C13.058,8.184 12.979,7.631 12.9,7.188 C12.51,6.295 12.607,5.272 12.894,4.365 C13.106,3.655 13.65,2.975 14.42,2.867 A1.12,1.12 0 0 1 14.838,2.801 Z M20.43,3.826 C21.046,3.828 21.72,4.106 21.87,4.752 C22.35,5.864 21.818,7.096 21.182,8.025 C20.814,8.37 20.39,8.652 20.045,9.025 C19.62,8.181 18.686,7.806 17.822,7.588 C17.982,6.78 17.862,5.96 17.844,5.148 C18.312,4.313 19.284,3.994 20.17,3.844 C20.254,3.833 20.342,3.826 20.43,3.826 Z M21.205,5.446 A7.73,7.73 0 0 1 20.682,5.584 C20.557,5.765 20.43,5.947 20.301,6.129 C20.442,6.501 20.937,6.847 21.285,6.509 A1.297,1.297 0 0 0 21.205,5.445 C21.027,5.127 21.205,5.445 21.205,5.445 Z M9.217,5.492 C10.117,5.481 11.01,5.764 11.818,6.145 C12.198,6.298 12.171,6.745 12.256,7.078 C12.321,7.338 12.396,7.594 12.473,7.852 C12.599,8.235 12.765,8.632 13.093,8.889 C13.639,9.307 14.201,9.756 14.887,9.914 A2.425,2.425 0 0 0 16.674,9.611 C17.124,9.207 17.342,8.604 17.811,8.215 C18.251,8.43 18.738,8.533 19.162,8.783 C19.602,9.061 19.815,9.56 20.074,9.99 C20.164,10.184 20.238,10.382 20.316,10.578 C19.53,11.36 18.38,11.566 17.342,11.808 C16.912,11.936 16.513,11.712 16.156,11.504 C15.972,11.605 15.789,11.713 15.604,11.813 A3.718,3.718 0 0 1 13.459,12.263 A32.773,32.773 0 0 1 12.909,12.191 C12.993,11.815 13.091,11.442 13.168,11.064 C13.076,11.072 12.891,11.084 12.798,11.09 C12.488,11.566 12.473,12.142 12.535,12.687 C12.55,12.894 12.563,13.1 12.572,13.307 A1.573,1.573 0 0 1 12.164,12.375 C12.18,11.984 12.229,11.597 12.264,11.207 C11.854,11.03 11.693,11.499 11.617,11.803 C11.617,11.971 11.629,12.138 11.641,12.305 C10.927,12.468 10.161,12.551 9.453,12.316 C8.939,12.148 8.378,12.134 7.896,11.871 C7.88,11.671 7.863,11.473 7.842,11.275 C7.701,11.249 7.56,11.224 7.42,11.195 C7.231,11.702 6.968,12.216 6.996,12.77 C7.091,13.135 7.397,13.404 7.625,13.695 C7.29,13.793 6.834,13.717 6.609,14.029 C6.474,14.63 7.022,14.977 7.381,15.348 C6.865,15.158 6.292,14.885 6.115,14.318 C6.375,14.016 6.669,13.748 6.996,13.521 C6.525,12.823 6.32,11.778 6.93,11.1 C6.812,10.957 6.673,10.71 6.453,10.832 C6.281,10.994 6.135,11.182 5.969,11.352 C5.269,11.885 4.993,12.738 4.57,13.472 C4.365,13.465 4.16,13.459 3.955,13.459 L3.945,13.205 A4.621,4.621 0 0 1 3.922,12.191 C4.075,11.595 4.34,11.033 4.49,10.436 L4.541,10.242 L4.627,9.949 C5.079,8.718 5.635,7.455 6.639,6.57 C7.281,5.934 8.202,5.76 9.035,5.5 C9.095,5.497 9.157,5.493 9.217,5.492 Z M14.337,5.988 C13.957,5.976 13.599,6.133 13.662,6.584 C13.607,6.978 13.985,7.156 14.254,7.344 C14.856,7.341 15.126,6.658 14.961,6.166 A1.264,1.264 0 0 0 14.338,5.988 Z M6.273,11.778 A1.865,1.865 0 0 0 6.498,13.4 C6.107,13.603 5.672,13.613 5.242,13.611 C5.152,12.963 5.56,12.409 5.863,11.875 C6,11.845 6.138,11.813 6.273,11.777 Z M7.486,12.322 C7.839,12.423 8.259,12.412 8.537,12.68 C8.495,12.854 8.454,13.028 8.424,13.205 A5.16,5.16 0 0 0 7.77,13.67 A1.747,1.747 0 0 1 7.486,12.322 Z M14.654,12.646 C14.865,12.669 14.916,12.925 15.054,13.053 C15.29,13.359 15.627,13.565 15.906,13.828 C15.236,13.846 14.431,13.93 14.026,13.266 C13.755,13.34 13.483,13.449 13.342,13.711 L12.942,13.494 C12.937,13.244 12.946,12.992 12.967,12.742 L13.424,12.742 C13.836,12.745 14.248,12.714 14.654,12.646 Z M9.348,12.793 C9.368,13.129 9.528,13.523 9.278,13.813 C9.032,13.792 8.786,13.772 8.545,13.729 C8.871,13.534 9.112,13.224 9.219,12.859 Z M11.858,12.91 C12.173,13.15 12.303,13.544 12.449,13.896 C11.511,13.932 10.571,13.919 9.635,13.857 C9.699,13.547 9.805,13.247 9.887,12.941 C10.542,12.921 11.2,12.941 11.857,12.911 Z M12.684,13.445 C12.836,13.629 13.002,13.8 13.182,13.957 C13.422,13.68 13.957,13.23 14.18,13.764 C13.817,13.938 13.367,14.069 13.246,14.506 L13.234,14.559 C13.31,14.94 13.412,15.315 13.541,15.682 C12.768,15.177 13.15,14.134 12.684,13.445 Z M1.869,13.738 C1.849,14.033 1.447,14.158 1.496,14.465 C1.587,14.755 1.706,15.035 1.85,15.303 C1.359,15.28 0.861,15.306 0.375,15.215 C0.329,14.959 0.214,14.58 0.485,14.41 C0.744,14.25 0.955,14.021 1.1,13.752 C1.355,13.792 1.616,13.788 1.87,13.738 Z M2.529,13.891 C2.321,14.253 2.068,14.701 2.391,15.082 L2.215,15.16 A2.664,2.664 0 0 1 1.854,14.484 C1.956,14.3 2.049,14.11 2.134,13.918 C2.266,13.912 2.397,13.903 2.529,13.891 Z M3.047,13.977 L3.08,14.057 L3.19,14.01 C3.15,14.237 2.985,14.401 2.844,14.572 C3.077,14.586 3.14,15.336 2.803,15.129 A10.992,10.992 0 0 1 2.676,14.904 C2.7,14.677 2.664,14.424 2.857,14.256 L2.912,14.189 L2.998,14.094 L3.047,13.977 Z M6.99,14.051 C7.337,14.133 7.885,13.93 8.1,14.217 C8.41,14.267 8.703,14.414 9.02,14.422 C10.142,14.093 11.336,14.268 12.49,14.268 C12.496,14.368 12.51,14.566 12.518,14.666 C11.649,14.699 10.781,14.702 9.914,14.68 C9.462,14.677 9.033,14.373 8.576,14.51 C8.376,14.528 8.152,14.739 7.976,14.553 C7.696,14.55 7.414,14.541 7.133,14.535 C7.088,14.365 7.033,14.195 6.99,14.051 Z M4.562,14.068 C4.937,14.118 5.411,13.972 5.693,14.293 L5.573,14.563 C4.833,14.527 4.093,14.52 3.352,14.498 C3.503,14.003 4.152,14.094 4.562,14.068 Z M20.432,14.084 C20.934,14.062 21.412,14.25 21.91,14.299 C21.913,14.506 21.975,14.727 21.875,14.922 C21.267,15.038 20.69,15.305 20.065,15.32 C20.076,15.152 20.085,14.984 20.088,14.814 L20.375,14.627 L20.432,14.084 Z M18.822,14.098 C18.924,14.098 19.027,14.102 19.129,14.108 C19.358,14.152 19.525,14.335 19.717,14.455 C19.165,14.73 18.536,14.662 17.945,14.582 C17.489,14.52 17.015,14.604 16.568,14.467 L16.693,14.242 C17.401,14.182 18.109,14.091 18.823,14.098 Z M15.061,14.195 C15.278,14.197 15.495,14.201 15.713,14.201 C15.735,14.421 15.642,14.527 15.433,14.52 C14.916,14.534 14.399,14.532 13.883,14.502 C13.833,14.196 14.223,14.253 14.408,14.207 C14.625,14.194 14.843,14.193 15.061,14.195 Z M14.545,14.842 C15.087,14.842 15.628,14.893 16.16,14.994 C16.904,14.897 17.654,14.989 18.395,14.859 C18.701,14.883 19.345,14.744 19.271,15.23 C18.922,15.272 18.597,15.053 18.244,15.09 C17.55,15.133 16.851,15.197 16.164,15.045 C15.377,15.21 14.573,15.133 13.777,15.182 A17.27,17.27 0 0 0 13.756,14.877 C14.024,14.847 14.302,14.853 14.545,14.842 Z M4.127,14.854 C4.727,14.854 5.33,14.965 5.93,14.986 L6.055,15.129 C5.247,15.127 4.433,15.191 3.629,15.107 A13.543,13.543 0 0 1 3.525,14.898 C3.725,14.866 3.927,14.854 4.127,14.854 Z M7.553,14.973 C7.893,14.976 8.236,14.981 8.578,14.975 C9.915,14.991 11.25,15.01 12.584,15.1 A6.16,6.16 0 0 0 12.486,15.268 C11.182,15.311 9.88,15.288 8.576,15.283 L7.754,15.254 C7.687,15.16 7.62,15.064 7.553,14.973 Z M16.195,15.363 C16.625,15.555 17.052,15.756 17.5,15.906 C17.759,15.802 18.115,15.235 18.326,15.646 C17.998,15.951 17.535,16.26 17.066,16.156 C16.706,15.986 16.476,15.636 16.196,15.363 Z M4.211,15.433 L4.541,15.483 C4.904,16.324 4.921,17.293 5.414,18.082 C5.698,18.549 5.932,19.042 6.207,19.514 C6.494,20.006 6.969,20.338 7.414,20.676 C8.369,21.378 9.934,21.272 10.611,20.238 C11.038,19.316 10.507,18.34 10.137,17.498 C9.503,16.502 7.847,17.26 7.895,18.346 C8.259,18.564 8.662,19.009 9.117,18.73 A10.497,10.497 0 0 1 9.104,18.197 C9.212,18.317 9.294,18.458 9.4,18.58 C9.145,18.909 8.73,18.894 8.355,18.842 C8.204,18.674 8.048,18.511 7.895,18.346 C7.707,17.263 9.088,16.352 10.005,16.9 C10.66,17.32 10.843,18.128 11.104,18.81 C11.405,19.631 10.96,20.603 10.18,20.969 C9.579,21.357 8.834,21.203 8.162,21.203 C7.245,21.159 6.647,20.41 6.045,19.816 C5.465,19.104 5.087,18.259 4.635,17.465 A7.712,7.712 0 0 1 4.211,15.434 Z'
}

# Iconos oficiales (PNG de 48 px) sacados del código fuente abierto de cada programa:
#   Playnite (github.com/JosefNemec/Playnite, licencia MIT)
#   PowerToys (github.com/microsoft/PowerToys, licencia MIT)
#   CrystalDiskInfo (github.com/hiyohiyo/CrystalDiskInfo, licencia MIT)
# y los de Everything, GPU-Z, HWiNFO y CPU-Z, sacados de los propios programas.
$script:AppImage = @{
    'CPUID.CPU-Z' = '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'
    'voidtools.Everything' = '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'
    'TechPowerUp.GPU-Z' = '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'
    'REALiX.HWiNFO' = 'iVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAYAAABXAvmHAAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAJcEhZcwAADsMAAA7DAcdvqGQAAAR8SURBVGhD7VpdTFtlGD62XFBDMdH2O01FrHYDQswkpEoXQwyJCQkXspqqXLmEEG/JsoTIzX5MsRs6jdQsQbzCtN3NdtUW7UwpgoRgNrZlmeDMzNjGNlCWLUrCtN8x79FDvvP9rN+R/4U3eb7vec95eM/78H79uaiiEGF/2mtzth4IuT44fQpFctMokpvbIph2dZ855dx3MGR/psJG9rwSjlff3IWOfDup9gxrKJLDsNOczEUaq5zOi3F0NDvp2PvWLnPzwX1VKJK7C6JtgrtPvvZ2ld683f18CTqavQg3aLck3/P5D9rekxMATO4vfTbG1ctyOpfl6MOzF0s8L5Yo5eHu/TwBzYdmFjQIjDEm9/jUHFcvy+ncCn/q3UP7FfehdFZ3VARDMwvQMxPxqTlGu2E4PJRV1J7hRZFDkm/FCaBIbhEMGAkjIPkWNYAVWGQge4Re6B3Br385iYMnJ7D3o2GmzloDJiB0SHLZCYTjU/p1iHtLD/Gno79qzx3Lc2vycit83Q0Ymvy137Vno3mmJi+3wnUDsMhA9giBAV4c+e4qU3MtsCETgPjltz+ZmrzcCt9QA8AronmmPp1b4boBWGSw2iME4Ts+wtRdLTZ0Ar7jI0x9OrfCdwyslYHqE6P4ja9+1HZ/Msp9tojrBmCRwXq8Bjw9wzg2fh0//Lug31/+qwAffNAc83wRNnUC3d/McHUHUj8J+yD5phuYunWfq5uYvSfsg+S6AVhksB5H6OeFP2iJHpduP2CeL8KmTmBg8gZX98X4dWEfJN90A1UnRrVLtx+YdOdu3sf+j78X9kFy3QAsMngncQEfTE8zaB08b9LVx8bx4bNXuYBvpHTdimgev3/mMj6Wv4Y7Tl/mah4F6QnQuUhjldO5Ff54GEBVL+PtDEVVVQ2AEMLFOJmLNFY5nVvhsEsbCAaDWnNzMwCTeyAQMOn9fr9xn9Tq3OPxmGo2NDRwda8EAsI+SK4bgEUGmUzG+JwxRTweN+nC4TAtWQmfz2fSplIpWqJHMplkni+C9AQymYzpvd3Y4/G4SQ8GyPd+kvt8PlPNVCrF1SWTSWEfJH88DMAig50jtDMBPrb/BOiLIr5jYL0MwCKDrfwaWHFDOyR5Op02/beM3coEKisrpSaQSCSEfTATUFV1USQgeX9/v+lhVg3Mz88zNUUGent7hX2QHCG0qLjd7ixcKIaWlhZjwqaQPUIDAwNMTd4RKhQKuLGxkdEKkFXKy8vfEzmk+deDg/9rArOzs1pNTQ1TkzeBWCzG6EQcelfsdnsJQugCT0Bzr9er9fX14eXlZWkDY2NjWn19PbcmaWBpaUmLRqOax+NhdDwOPUPv//7UwOHYjRC689+NoqitrcUdHR24q6sLh0Ih0726ujr9emdnJ25qaoKHMn9voK2tTde2t7fj6upq5v4jcAd6Nv1eorS01I8QmuC5NTiZizRWOZ0X49Cjw+Hwm5o3wmazPVFWVtbqcrkSCKErqqreRAjdUlV1BUZOXl8Np3MOhx6uQE9Op7MVeiR7/gcdzh3mlY/T7AAAAABJRU5ErkJggg=='
    'Playnite.Playnite' = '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'
    'Microsoft.PowerToys' = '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'
    'CrystalDewWorld.CrystalDiskInfo' = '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'
}

function New-LogoTile([string]$Data, [string]$Bg, [double]$Size = 38) {
    # Logotipo vectorial en blanco sobre el color del programa (lienzo de 24 x 24 como en Simple Icons).
    $b = New-Tile $Size $Bg
    $path = New-Object System.Windows.Shapes.Path
    $path.Data = [System.Windows.Media.Geometry]::Parse($Data)
    $path.Fill = New-Brush '#FFFFFF'
    $canvas = New-Object System.Windows.Controls.Canvas
    $canvas.Width = 24; $canvas.Height = 24
    [void]$canvas.Children.Add($path)
    $vb = New-Object System.Windows.Controls.Viewbox
    $vb.Width = [Math]::Round($Size * 0.55); $vb.Height = $vb.Width
    $vb.Child = $canvas
    $b.Child = $vb
    return $b
}

function New-ImageTile($Source, [double]$Size = 38) {
    $b = New-Tile $Size '#F2F5F7'
    $img = New-Object System.Windows.Controls.Image
    $img.Source = $Source
    $img.Width = [Math]::Round($Size * 0.68); $img.Height = $img.Width
    [System.Windows.Media.RenderOptions]::SetBitmapScalingMode($img, [System.Windows.Media.BitmapScalingMode]::HighQuality)
    $b.Child = $img
    return $b
}

function ConvertFrom-Base64Image([string]$Data) {
    $ms = New-Object System.IO.MemoryStream(,[Convert]::FromBase64String($Data))
    $bi = New-Object System.Windows.Media.Imaging.BitmapImage
    $bi.BeginInit()
    $bi.StreamSource = $ms
    $bi.CacheOption = [System.Windows.Media.Imaging.BitmapCacheOption]::OnLoad
    $bi.EndInit()
    $bi.Freeze()
    return $bi
}

function New-AppTile($App) {
    $m = $script:AppMono[$App.Id]
    if (-not $m) { $m = @($App.Nombre.Substring(0, 1), '#3B4A5A') }
    try {
        if ($script:AppImage.ContainsKey($App.Id)) {
            $t = New-ImageTile (ConvertFrom-Base64Image $script:AppImage[$App.Id])
            $t.Tag = 'oficial'
            return $t
        }
        if ($script:AppLogo.ContainsKey($App.Id)) { return (New-LogoTile $script:AppLogo[$App.Id] $m[1]) }
    } catch { }
    if ($App.Id -eq '9MV0B5HZVK9Z') { return (New-IconTile 0xE7FC '#FFFFFF' $m[1]) }
    return (New-MonoTile $m[0] $m[1])
}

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
    $script:AppTiles = @{}
    $first = $true
    foreach ($cat in $script:AppCategories) {
        $hdr = New-SectionHeader $cat.Nombre $cat.Desc $script:CategoryGlyph[$cat.Id]
        if ($first) { $hdr.Margin = [System.Windows.Thickness]::new(0, 0, 0, 10); $first = $false }
        [void]$panel.Children.Add($hdr)
        $wrap = New-Object System.Windows.Controls.WrapPanel
        foreach ($app in @($script:AppCatalog | Where-Object { $_.Cat -eq $cat.Id })) {
            $chips = @()
            if ($app.Recomendado) { $chips += New-Chip 'Selección recomendada' $script:Colors.AccentInk $script:Colors.AccentSoft }
            $c = New-OptionCard -Title $app.Nombre -Desc $app.Desc -Tile (New-AppTile $app) -Chips $chips -Width 300 -OnChange { Invoke-Safe { Update-AppCount } }
            [void]$wrap.Children.Add($c.Card)
            $script:AppChecks[$app.Id] = $c.Check
            $script:AppStatus[$app.Id] = $c.Pill
            $script:AppTiles[$app.Id] = $c.Tile
        }
        [void]$panel.Children.Add($wrap)
    }
    Update-AppCount
}

function Get-ArpIconSource([string]$Raw) {
    # DisplayIcon del registro: "C:\ruta\programa.exe",0  o  C:\ruta\icono.ico
    if (-not $Raw) { return $null }
    $p = $Raw.Trim()
    if ($p -match '^"([^"]+)"') { $p = $Matches[1] } else { $p = ($p -split ',')[0] }
    $p = [Environment]::ExpandEnvironmentVariables($p.Trim().Trim('"'))
    if (-not $p -or -not (Test-FileQuiet $p)) { return $null }
    try {
        Add-Type -AssemblyName System.Drawing -ErrorAction Stop
        $ico = [System.Drawing.Icon]::ExtractAssociatedIcon($p)
        if (-not $ico) { return $null }
        $src = [System.Windows.Interop.Imaging]::CreateBitmapSourceFromHIcon($ico.Handle, [System.Windows.Int32Rect]::Empty, [System.Windows.Media.Imaging.BitmapSizeOptions]::FromEmptyOptions())
        $src.Freeze()
        return $src
    } catch { return $null }
}

function Get-AppxLogoSource([string]$Name) {
    # Logotipo que trae el propio paquete de la Microsoft Store instalado.
    try {
        $loc = $script:LocalAppxPaths[$Name]
        if (-not $loc) { return $null }
        [xml]$m = [IO.File]::ReadAllText((Join-Path $loc 'AppxManifest.xml'))
        $logo = "$($m.Package.Properties.Logo)"
        if (-not $logo) { return $null }
        $dir = Join-Path $loc ([IO.Path]::GetDirectoryName($logo))
        $base = [IO.Path]::GetFileNameWithoutExtension($logo)
        $f = Get-ChildItem -LiteralPath $dir -Filter ($base + '*.png') -ErrorAction Stop | Sort-Object Length -Descending | Select-Object -First 1
        if (-not $f) { return $null }
        $bi = New-Object System.Windows.Media.Imaging.BitmapImage
        $bi.BeginInit()
        $bi.UriSource = [Uri]$f.FullName
        $bi.CacheOption = [System.Windows.Media.Imaging.BitmapCacheOption]::OnLoad
        $bi.DecodePixelWidth = 48
        $bi.EndInit()
        $bi.Freeze()
        return $bi
    } catch { return $null }
}

function Get-AppIconImage($App) {
    $d = $script:AppDetect[$App.Id]
    if (-not $d) { return $null }
    if ($d.Appx -and $null -ne $script:LocalAppx -and $script:LocalAppx.Contains($d.Appx)) {
        $src = Get-AppxLogoSource $d.Appx
        if ($src) { return $src }
    }
    if ($d.Arp) {
        foreach ($e in $script:LocalArpEntries) {
            if ($e.Icon -and $e.Name -match $d.Arp) {
                $src = Get-ArpIconSource $e.Icon
                if ($src) { return $src }
            }
        }
    }
    return $null
}

function Set-AppTileIcon($App) {
    $tile = $script:AppTiles[$App.Id]
    if (-not $tile -or $tile.Tag -eq 'icono' -or $tile.Tag -eq 'oficial') { return }
    $src = Get-AppIconImage $App
    if (-not $src) { return }
    $img = New-Object System.Windows.Controls.Image
    $img.Source = $src
    $img.Width = 26; $img.Height = 26
    [System.Windows.Media.RenderOptions]::SetBitmapScalingMode($img, [System.Windows.Media.BitmapScalingMode]::HighQuality)
    $tile.Background = New-Brush '#F2F5F7'
    $tile.Child = $img
    $tile.Tag = 'icono'
}

function Update-AppsInstalledView {
    $n = 0
    foreach ($a in $script:AppCatalog) {
        if (Test-AppInstalled $a) {
            $n++
            Set-Pill $script:AppStatus[$a.Id] 'ok' 'Ya instalado'
            $script:AppChecks[$a.Id].IsChecked = $false
            Set-AppTileIcon $a
        } else {
            $script:AppStatus[$a.Id].Visibility = [System.Windows.Visibility]::Collapsed
        }
    }
    Update-AppCount
    return $n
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
$script:TweakActions = @{}
$script:LocalArpEntries = @()
$script:LocalAppxPaths = @{}
$script:AppTiles = @{}
$script:LocalAppx = $null

function Update-LocalAppInventory {
    $names = New-Object 'System.Collections.Generic.List[string]'
    $entries = New-Object 'System.Collections.Generic.List[object]'
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                     'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                     'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        foreach ($e in @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)) {
            if ($e.DisplayName) {
                $names.Add(("$($e.DisplayName)").Trim())
                $entries.Add([pscustomobject]@{ Name = ("$($e.DisplayName)").Trim(); Icon = "$($e.DisplayIcon)" })
            }
        }
    }
    $script:LocalArpNames = $names.ToArray()
    $script:LocalArpEntries = $entries.ToArray()
    $script:LocalAppxPaths = @{}
    $script:LocalAppx = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    try { foreach ($a in @(Get-AppxPackage -ErrorAction Stop)) { [void]$script:LocalAppx.Add([string]$a.Name); if ($a.InstallLocation) { $script:LocalAppxPaths[[string]$a.Name] = [string]$a.InstallLocation } } } catch { }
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
    Start-Background 'Comprobando qué programas tienes instalados (puede tardar hasta un minuto)...' { param($w) Get-InstalledAppIds $w } {
        param($r)
        $ids = New-Object 'System.Collections.Generic.List[string]'
        foreach ($x in @($r)) { foreach ($y in @($x)) { if ($y) { $ids.Add([string]$y) } } }
        $script:InstalledApps = [System.Collections.Generic.HashSet[string]]::new([string[]]$ids.ToArray(), [System.StringComparer]::OrdinalIgnoreCase)
        Update-LocalAppInventory
        $n = Update-AppsInstalledView
        Clear-Busy "Programas: tienes instalados $n de los $($script:AppCatalog.Count) del catálogo."
    } @($w)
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
$script:CpuName       = ''
$script:HasNvidia     = $false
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
        Desc = 'La tarjeta gráfica gestiona su propia memoria, lo que reduce algo el retraso. Necesaria para la Generación de fotogramas de NVIDIA (DLSS, en las RTX 40 y 50).'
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
    try {
        # Otros discos internos: solo se avisa si están casi llenos.
        foreach ($d in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop)) {
            if ($d.DeviceID -eq $env:SystemDrive -or -not $d.Size -or [double]$d.Size -lt 8GB) { continue }
            $pct = [math]::Round($d.FreeSpace / $d.Size * 100)
            $free = [math]::Round($d.FreeSpace / 1GB)
            if ($pct -lt 5 -or $free -lt 10) {
                $r += [pscustomobject]@{ Ok = $false; Texto = "Disco $($d.DeviceID) casi lleno: $free GB libres ($pct %)"; Consejo = 'Si tienes juegos o descargas en esta unidad, pueden fallar al actualizarse o al guardar. Libera espacio o mueve cosas a otro disco.' }
            }
        }
    } catch { }
    return $r
}

function Show-GamingChecks {
    $panel = $script:UI.PanelGameChecks
    $panel.Children.Clear()
    $checks = @(Get-GamingChecks)
    if ($checks.Count -eq 0) {
        $tb = New-Object System.Windows.Controls.TextBlock
        $tb.Text = 'No se ha podido leer la información del equipo.'
        [void]$panel.Children.Add($tb)
        return
    }
    $i = 0
    foreach ($c in $checks) {
        $code = 0xE946
        if ($c.Texto -match '^Memoria') { $code = 0xE950 }
        elseif ($c.Texto -match '^Gr') { $code = 0xE7FC }
        elseif ($c.Texto -match '^Pantalla') { $code = 0xE7F4 }
        elseif ($c.Texto -match '^Disco') { $code = 0xEDA2 }
        if ($c.Ok) { $tile = New-IconTile $code $script:Colors.Ok $script:Colors.OkSoft 34 }
        else { $tile = New-IconTile $code $script:Colors.Warn $script:Colors.WarnSoft 34 }

        $g = New-Object System.Windows.Controls.Grid
        foreach ($w in @('Auto', '*', 'Auto')) {
            $cd = New-Object System.Windows.Controls.ColumnDefinition
            if ($w -eq '*') { $cd.Width = [System.Windows.GridLength]::new(1, [System.Windows.GridUnitType]::Star) } else { $cd.Width = [System.Windows.GridLength]::Auto }
            [void]$g.ColumnDefinitions.Add($cd)
        }
        if ($i -gt 0) {
            $g.Margin = [System.Windows.Thickness]::new(0, 12, 0, 0)
        }
        $tile.Margin = [System.Windows.Thickness]::new(0, 0, 12, 0)
        [void]$g.Children.Add($tile)
        $sp = New-Object System.Windows.Controls.StackPanel
        [System.Windows.Controls.Grid]::SetColumn($sp, 1)
        $t = New-Object System.Windows.Controls.TextBlock
        $t.Text = $c.Texto
        $t.TextWrapping = 'Wrap'
        $t.FontWeight = [System.Windows.FontWeights]::SemiBold
        [void]$sp.Children.Add($t)
        $a = New-Object System.Windows.Controls.TextBlock
        $a.Text = $c.Consejo
        $a.TextWrapping = 'Wrap'
        $a.FontSize = 12.5
        $a.Foreground = New-Brush $script:Colors.Muted
        $a.Margin = [System.Windows.Thickness]::new(0, 2, 0, 0)
        [void]$sp.Children.Add($a)
        [void]$g.Children.Add($sp)
        $pill = New-Pill
        $pill.Margin = [System.Windows.Thickness]::new(12, 2, 0, 0)
        $pill.VerticalAlignment = 'Top'
        if ($c.Ok) { Set-Pill $pill 'ok' 'Correcto' } else { Set-Pill $pill 'warn' 'Mejorable' }
        [System.Windows.Controls.Grid]::SetColumn($pill, 2)
        [void]$g.Children.Add($pill)
        [void]$panel.Children.Add($g)
        $i++
    }
}

function Build-GamePanel {
    try { $script:IsLaptop = [bool](Get-CimInstance -ClassName Win32_Battery -ErrorAction Stop) } catch { $script:IsLaptop = $false }
    try { $script:HasNvidia = [bool](@(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop | Where-Object { $_.Name -match 'NVIDIA' }).Count) } catch { $script:HasNvidia = $false }
    try { $script:CpuName = "$((Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | Select-Object -First 1).Name)" } catch { $script:CpuName = '' }
    $panel = $script:UI.PanelGame
    $panel.Children.Clear()
    $script:GameChecks = @{}
    $script:GameStatus = @{}
    foreach ($t in $script:GameTweaks) {
        if ($t.Id -eq 'hags' -and -not $script:HasNvidia) {
            $t.Recomendado = $false
            $t.Aviso = 'En algunas gráficas AMD e Intel provoca tirones y caídas de FPS en ciertos juegos. Actívalo solo si un programa o juego te lo pide; si después notas tirones, desactívalo.'
        }
        if ($t.Id -eq 'power' -and $script:IsLaptop) { $t.Recomendado = $false; $t.Aviso = 'Este equipo es un portátil: con este plan gastará bastante más batería.' }
        if ($t.Id -eq 'power' -and $script:CpuName -match 'Ryzen 9 \d{4}X3D') {
            $t.Recomendado = $false
            $t.Aviso = "Tu procesador ($($script:CpuName.Trim())) tiene dos chips y solo uno con la caché 3D. AMD recomienda el plan Equilibrado: con Alto rendimiento Windows deja de mandar los juegos al chip con caché y puede haber tirones y bajadas de FPS."
        }
    }
    [void]$panel.Children.Add((New-TweakCards $script:GameTweaks $script:GameChecks $script:GameStatus { Invoke-Safe { Update-GameCount } } 'Mejora: ' $script:Colors.AccentInk $script:Colors.AccentSoft { Invoke-Safe { Update-GameStatus } }))
}

function Get-TweakState($Tweak) {
    $avail = $false; $active = $false
    try { $avail = [bool](& $Tweak.Available) } catch { $avail = $false }
    if ($avail) { try { $active = [bool](& $Tweak.Test) } catch { $active = $false } }
    return [pscustomobject]@{ Disponible = $avail; Activo = $active }
}

function Update-GameStatus {
    Update-TweakCards $script:GameTweaks $script:GameChecks $script:GameStatus 'Ya aplicado'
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
            $script:CurrentTweak = $t.Id
            try { & $t.Apply } finally { $script:CurrentTweak = $null }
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
# --- Deshacer un ajuste desde su tarjeta ---
$script:TweakDxName = @{ vrr = 'VRROptimizeEnable'; windowed = 'SwapEffectUpgradeEnable' }

function Get-TweakDescriptions($Tweak) {
    # Textos con los que el ajuste apunta sus cambios (para reconocer los cambios de versiones anteriores).
    $txt = $Tweak.Apply.ToString()
    $list = @()
    foreach ($m in [regex]::Matches($txt, "Set-RegValueLogged\s+'[^']*'\s+'([^']+)'")) { $list += $m.Groups[1].Value }
    foreach ($m in [regex]::Matches($txt, "Set-DxSetting\s+'[^']*'\s+'[^']*'\s+'([^']+)'")) { $list += $m.Groups[1].Value }
    foreach ($m in [regex]::Matches($txt, "Set-RegValuesLogged\s+'([^']+)'")) { $list += ($m.Groups[1].Value + ' (') }
    return $list
}

function Get-TweakChanges($Tweak) {
    # Cambios de este ajuste hechos por RigWarden y todavía sin deshacer, del más reciente al más antiguo.
    $descs = Get-TweakDescriptions $Tweak
    $found = @()
    $i = 0
    foreach ($c in @(Read-JsonList $script:LogFile)) {
        $i++
        if ($c.Deshecho -or ($script:ReversibleTypes -notcontains $c.Tipo)) { continue }
        $mine = $false
        if ($c.Ajuste) { $mine = ($c.Ajuste -eq $Tweak.Id) }
        elseif ($Tweak.Id -eq 'power' -and $c.Tipo -eq 'PlanEnergia') { $mine = $true }
        else {
            foreach ($d in $descs) {
                if ($d.EndsWith(' (')) { if ("$($c.Descripcion)".StartsWith($d)) { $mine = $true } }
                elseif ($c.Descripcion -eq $d) { $mine = $true }
            }
        }
        if ($mine) { $found += [pscustomobject]@{ Orden = $i; Cambio = $c } }
    }
    return @($found | Sort-Object Orden -Descending | ForEach-Object { $_.Cambio })
}

function Undo-TweakChange($Tweak, $Change) {
    $dx = $script:TweakDxName[$Tweak.Id]
    if ($dx -and $Change.Tipo -eq 'RegValor' -and $Change.Datos.Name -eq 'DirectXUserGlobalSettings') {
        # Varios ajustes comparten este valor: se quita solo la parte de este ajuste.
        $d = Get-DxSettings
        if ($d.Contains($dx)) { $d.Remove($dx) }
        if ($d.Count -gt 0) { New-ItemProperty -LiteralPath $script:DxKey -Name 'DirectXUserGlobalSettings' -Value (ConvertTo-DxString $d) -PropertyType String -Force | Out-Null }
        else { Remove-ItemProperty -LiteralPath $script:DxKey -Name 'DirectXUserGlobalSettings' -ErrorAction SilentlyContinue }
        $log = @(Read-JsonList $script:LogFile)
        foreach ($c in $log) { if ($c.Id -eq $Change.Id) { $c.Deshecho = $true } }
        Save-JsonList $script:LogFile $log
        return
    }
    Undo-Change $Change
}

function Start-TweakUndo($Tweak, [scriptblock]$Refresh) {
    $changes = @(Get-TweakChanges $Tweak)
    if ($changes.Count -eq 0) { Show-Info 'Este ajuste no lo cambió RigWarden, así que no hay nada que deshacer.'; & $Refresh; return }
    if (-not (Ask-YesNo "¿Deshacer `"$($Tweak.Nombre)`"?`n`nSe devolverá a como estaba antes de que RigWarden lo cambiara.")) { return }
    Set-Busy "Deshaciendo: $($Tweak.Nombre)..."
    $fail = @()
    $script:UndoNote = ''
    foreach ($c in $changes) {
        try { Undo-TweakChange $Tweak $c } catch { $fail += $_.Exception.Message }
    }
    Update-UndoGrid
    & $Refresh
    Clear-Busy "Deshecho: $($Tweak.Nombre)."
    if ($fail.Count -gt 0) { Show-Info ("No se ha podido deshacer todo:`n" + (($fail | ForEach-Object { '  - ' + $_ }) -join "`n")) }
    elseif ($Tweak.Reinicio -like '*reiniciar*') { Show-Info 'Hecho. Reinicia el PC para que el cambio se note.' }
    elseif ($Tweak.Reinicio -like '*sesión*') { Show-Info 'Hecho. Cierra sesión y vuelve a entrar para que el cambio se note.' }
}

function New-TweakCards([object[]]$Tweaks, [hashtable]$Checks, [hashtable]$Status, [scriptblock]$OnClick, [string]$MetaLabel, [string]$TileFg, [string]$TileBg, [scriptblock]$Refresh) {
    $wrap = New-Object System.Windows.Controls.WrapPanel
    foreach ($t in $Tweaks) {
        $chips = @()
        if ($t.Impacto) { $chips += New-Chip ($MetaLabel + $t.Impacto) $script:Colors.Muted $script:Colors.OffSoft }
        if ($t.Reinicio) { $chips += New-Chip (ConvertTo-Sentence $t.Reinicio) $script:Colors.Muted $script:Colors.OffSoft }
        if ($t.Recomendado) { $chips += New-Chip 'Recomendado' $script:Colors.AccentInk $script:Colors.AccentSoft }
        $fg = $TileFg; $bg = $TileBg
        if ($t.Aviso) { $fg = $script:Colors.Bad; $bg = $script:Colors.BadSoft }
        $code = $script:TweakGlyph[$t.Id]
        if (-not $code) { $code = 0xE713 }
        $warn = ''
        if ($t.Aviso) { $warn = 'Atención: ' + $t.Aviso }
        $c = New-OptionCard -Title $t.Nombre -Desc $t.Desc -Tile (New-IconTile $code $fg $bg) -Chips $chips -Warning $warn -Width 360 -OnChange $OnClick
        [void]$wrap.Children.Add($c.Card)
        $Checks[$t.Id] = $c.Check
        $Status[$t.Id] = $c.Pill
        $script:TweakActions[$t.Id] = $c.Action
        $c.Action.Tag = @{ Tweak = $t; Refresh = $Refresh }
        $c.Action.Add_Click({ param($s, $e) $tag = $s.Tag; Invoke-Safe { Start-TweakUndo $tag.Tweak $tag.Refresh } })
    }
    return $wrap
}

function Update-TweakCards([object[]]$Tweaks, [hashtable]$Checks, [hashtable]$Status, [string]$ActiveText) {
    foreach ($t in $Tweaks) {
        $s = Get-TweakState $t
        $cb = $Checks[$t.Id]
        $pill = $Status[$t.Id]
        $act = $script:TweakActions[$t.Id]
        if ($act) {
            if ($s.Disponible -and @(Get-TweakChanges $t).Count -gt 0) { $act.Visibility = 'Visible' } else { $act.Visibility = 'Collapsed' }
        }
        if (-not $s.Disponible) {
            Set-Pill $pill 'off' 'No disponible en tu versión de Windows'
            $cb.IsChecked = $false; $cb.IsEnabled = $false
        } elseif ($s.Activo) {
            $mine = @(Get-TweakChanges $t).Count -gt 0
            if ($mine) { Set-Pill $pill 'ok' 'Aplicado por RigWarden' } else { Set-Pill $pill 'ok' $ActiveText }
            $cb.IsChecked = $false; $cb.IsEnabled = $false
        } else {
            Set-Pill $pill 'warn' 'Sin aplicar'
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
        $row = New-Object System.Windows.Controls.StackPanel
        $row.Orientation = 'Horizontal'
        $row.Margin = [System.Windows.Thickness]::new(0, 0, 0, 10)
        $g = New-IconTile 0xE73E $script:Colors.Ok $script:Colors.OkSoft 30
        $g.Margin = [System.Windows.Thickness]::new(0, 0, 10, 0)
        [void]$row.Children.Add($g)
        $tb = New-Object System.Windows.Controls.TextBlock
        $tb.Text = 'No queda ninguna app preinstalada de la lista.'
        $tb.VerticalAlignment = 'Center'
        $tb.FontWeight = [System.Windows.FontWeights]::SemiBold
        [void]$row.Children.Add($tb)
        [void]$panel.Children.Add($row)
        return
    }
    $wrap = New-Object System.Windows.Controls.WrapPanel
    foreach ($it in $items) {
        $b = $it.Def
        if ($b.Recomendado) { $chip = New-Chip 'Recomendado quitarla' $script:Colors.AccentInk $script:Colors.AccentSoft }
        else { $chip = New-Chip 'Quítala solo si no la usas' $script:Colors.Muted $script:Colors.OffSoft }
        $code = $script:BloatGlyph[$b.Id]
        if (-not $code) { $code = 0xE71D }
        $c = New-OptionCard -Title $b.Nombre -Desc $b.Desc -Tile (New-IconTile $code $script:Colors.TileInk $script:Colors.TileSoft) -Chips @($chip) -Width 300 -OnChange { Invoke-Safe { Update-CleanCount } }
        [void]$wrap.Children.Add($c.Card)
        $script:BloatChecks[$b.Id] = $c.Check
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

function Get-TempSummary {
    $lines = @(); $total = 0
    foreach ($t in (Get-TempTargets)) {
        $sum = 0
        foreach ($f in (Get-OldFiles $t.Ruta)) { $sum += $f.Length }
        $total += $sum
        $lines += "  $($t.Nombre): $(Format-Size $sum)"
    }
    return [pscustomobject]@{ Total = $total; Lines = $lines }
}

function Show-TempInfo {
    Start-Background 'Calculando el espacio que ocupan los archivos temporales...' { Get-TempSummary } {
        param($r)
        $x = @($r)[0]
        $script:UI.TxtTempInfo.Text = "Se pueden liberar $(Format-Size $x.Total):`n" + ($x.Lines -join "`n")
        $script:UI.BtnTempClean.IsEnabled = ($x.Total -gt 0)
        Clear-Busy "Limpieza: se pueden liberar $(Format-Size $x.Total)."
    }
}

function Remove-TempFiles {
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
    return [pscustomobject]@{ Freed = $freed; Skipped = $skipped }
}

function Start-TempClean {
    $msg = "Se van a borrar los archivos temporales de más de un día de antigüedad (los más recientes se dejan por si algún programa los está usando).`n`nSon archivos que Windows y los programas crean para trabajar y ya no necesitan: no se borra nada tuyo. Esto no se puede deshacer, pero tampoco hace falta.`n`n¿Continuar?"
    if (-not (Ask-YesNo $msg)) { return }
    Start-Background 'Borrando archivos temporales...' { Remove-TempFiles } {
        param($r)
        $x = @($r)[0]
        Add-ChangeLog 'Limpieza' "Archivos temporales borrados: $(Format-Size $x.Freed) liberados." 'Info' @{}
        Update-UndoGrid
        Clear-Busy "Limpieza: $(Format-Size $x.Freed) liberados."
        $res = "Listo: se han liberado $(Format-Size $x.Freed)."
        if ($x.Skipped -gt 0) { $res += "`n`n$($x.Skipped) archivo(s) estaban en uso y se han dejado; es normal." }
        Show-Info $res
        Show-TempInfo
    }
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
    [void]$panel.Children.Add((New-TweakCards $script:PrivTweaks $script:PrivChecks $script:PrivStatus { Invoke-Safe { Update-CleanCount } } '' $script:Colors.TileInk $script:Colors.TileSoft { Invoke-Safe { Update-CleanStatus } }))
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
            $script:CurrentTweak = $t.Id
            try { & $t.Apply } finally { $script:CurrentTweak = $null }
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

# --- Pestaña: Informe del PC ------------------------------------------------------------------
# Resumen del equipo en una página HTML que se guarda en el Escritorio. No se envía a ningún sitio.
$script:LastReport = ''
$script:LastReportText = ''

function Get-PcHardware {
    $rows = New-Object 'System.Collections.Generic.List[object]'
    function Add-Row([string]$Grupo, [string]$Nombre, [string]$Valor) { $rows.Add([pscustomobject]@{ Grupo = $Grupo; Nombre = $Nombre; Valor = $Valor }) }

    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $ver = "$($os.Caption)"
        if ($cv.DisplayVersion) { $ver += " $($cv.DisplayVersion)" }
        if ($cv.CurrentBuild) { $ver += " (compilación $($cv.CurrentBuild).$($cv.UBR))" }
        Add-Row 'Sistema' 'Windows' $ver
        if ($os.InstallDate) { Add-Row 'Sistema' 'Instalado el' ([datetime]$os.InstallDate).ToString('dd/MM/yyyy') }
        if ($os.LastBootUpTime) {
            $up = (Get-Date) - [datetime]$os.LastBootUpTime
            Add-Row 'Sistema' 'Encendido desde' ("$(([datetime]$os.LastBootUpTime).ToString('dd/MM/yyyy HH:mm')) (hace $([int]$up.TotalDays) días y $($up.Hours) h)")
        }
    } catch { }
    try {
        foreach ($c in @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop)) {
            Add-Row 'Equipo' 'Procesador' ("$($c.Name)".Trim() + " ($($c.NumberOfCores) núcleos, $($c.NumberOfLogicalProcessors) hilos)")
        }
    } catch { }
    try {
        $b = Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction Stop | Select-Object -First 1
        if ($b) { Add-Row 'Equipo' 'Placa base' ("$($b.Manufacturer) $($b.Product)".Trim()) }
        $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop | Select-Object -First 1
        if ($bios) {
            $t = "$($bios.SMBIOSBIOSVersion)"
            if ($bios.ReleaseDate) { $t += " (del $(([datetime]$bios.ReleaseDate).ToString('dd/MM/yyyy')))" }
            Add-Row 'Equipo' 'BIOS' $t
        }
    } catch { }
    try {
        $mods = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction Stop)
        if ($mods.Count -gt 0) {
            $total = 0; foreach ($m in $mods) { $total += [double]$m.Capacity }
            $sizes = @($mods | ForEach-Object { [int]([double]$_.Capacity / 1GB) })
            $t = "$([int]($total / 1GB)) GB"
            if (@($sizes | Select-Object -Unique).Count -eq 1) { $t += " ($($mods.Count) x $($sizes[0]) GB)" } else { $t += " (" + (($sizes | ForEach-Object { "$_ GB" }) -join ' + ') + ')' }
            $cfg = @($mods | ForEach-Object { [int]$_.ConfiguredClockSpeed } | Where-Object { $_ -gt 0 } | Sort-Object -Unique)
            $max = @($mods | ForEach-Object { [int]$_.Speed } | Where-Object { $_ -gt 0 } | Sort-Object -Unique)
            if ($cfg.Count -gt 0) { $t += " a $($cfg[0]) MHz" }
            if ($max.Count -gt 0 -and $cfg.Count -gt 0 -and $max[-1] -gt $cfg[0]) { $t += " (los módulos admiten $($max[-1]) MHz)" }
            $part = @($mods | ForEach-Object { "$($_.Manufacturer) $($_.PartNumber)".Trim() } | Where-Object { $_ } | Sort-Object -Unique)
            if ($part.Count -gt 0) { $t += ' · ' + ($part -join ', ') }
            Add-Row 'Equipo' 'Memoria RAM' $t
        }
    } catch { }
    try {
        foreach ($g in @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop | Where-Object { $_.Name -notmatch 'Basic|Remote|Virtual|Parsec|Meta|Mirror|DisplayLink|Indirect' })) {
            $t = "$($g.Name) · driver $($g.DriverVersion)"
            if ($g.DriverDate) { $t += " (del $(([datetime]$g.DriverDate).ToString('dd/MM/yyyy')))" }
            if ($g.CurrentRefreshRate) { $t += " · pantalla a $($g.CurrentHorizontalResolution) x $($g.CurrentVerticalResolution) y $($g.CurrentRefreshRate) Hz" }
            Add-Row 'Equipo' 'Gráfica' $t
        }
    } catch { }
    try {
        foreach ($d in @(Get-PhysicalDisk -ErrorAction Stop | Sort-Object DeviceId)) {
            $t = "$($d.FriendlyName)".Trim() + " · $([math]::Round([double]$d.Size / 1GB)) GB"
            if ($d.MediaType -and "$($d.MediaType)" -ne 'Unspecified') { $t += " · $($d.MediaType)" }
            if ($d.BusType) { $t += " ($($d.BusType))" }
            $h = "$($d.HealthStatus)"
            if ($h -eq 'Healthy') { $t += ' · salud: buena' } elseif ($h) { $t += " · salud: $h" }
            Add-Row 'Discos' 'Disco' $t
        }
    } catch { }
    try {
        foreach ($v in @(Get-Volume -ErrorAction Stop | Where-Object { $_.DriveLetter -and $_.Size -ge 1GB -and "$($_.DriveType)" -ne 'CD-ROM' } | Sort-Object DriveLetter)) {
            $free = [double]$v.SizeRemaining; $size = [double]$v.Size
            Add-Row 'Discos' "Unidad $($v.DriveLetter):" ("$([math]::Round($free / 1GB)) GB libres de $([math]::Round($size / 1GB)) GB ($([int](100 * $free / $size)) %)")
        }
    } catch { }
    return $rows.ToArray()
}

function Get-PcReportData([bool]$IncludeProcesses) {
    Set-Busy 'Informe: leyendo el equipo...'
    $hw = @(Get-PcHardware)
    Set-Busy 'Informe: comprobando la seguridad...'
    $sec = @(Get-SecurityChecks)
    Set-Busy 'Informe: comprobando el estado para jugar...'
    $game = @(Get-GamingChecks)
    Set-Busy 'Informe: revisando lo que arranca solo...'
    $auto = @(Get-AutostartEntries { param($m) Set-Busy "Informe: $m" })
    $proc = @()
    if ($IncludeProcesses) {
        Set-Busy 'Informe: midiendo los procesos durante 5 segundos...'
        $proc = @(Get-ProcessScan 5)
    }
    return [pscustomobject]@{ Fecha = Get-Date; Equipo = $hw; Seguridad = $sec; Juego = $game; Inicio = $auto; Procesos = $proc; ConProcesos = $IncludeProcesses }
}

function Protect-ReportText([string]$Text, [bool]$Private) {
    # Sin marcar "Datos que te identifican", el nombre de usuario y el del equipo se sustituyen.
    if ($Private -or -not $Text) { return $Text }
    $t = $Text
    if ($env:USERNAME) { $t = [regex]::Replace($t, '(?i)(\\Users\\)' + [regex]::Escape($env:USERNAME) + '(?=\\|$|\s|")', '$1<usuario>') }
    if ($env:COMPUTERNAME) { $t = [regex]::Replace($t, '(?i)\b' + [regex]::Escape($env:COMPUTERNAME) + '\b', '<equipo>') }
    return $t
}

function Get-ReportTweaks {
    # Estado de los ajustes de Gaming y Limpieza (se calcula en la ventana: son lecturas rápidas del registro).
    $out = @()
    foreach ($group in @(@{ N = 'Gaming'; L = $script:GameTweaks }, @{ N = 'Limpieza'; L = $script:PrivTweaks })) {
        foreach ($t in @($group.L)) {
            $s = Get-TweakState $t
            if (-not $s.Disponible) { continue }
            $estado = 'Sin aplicar'
            if ($s.Activo) { if (@(Get-TweakChanges $t).Count -gt 0) { $estado = 'Aplicado por RigWarden' } else { $estado = 'Ya estaba así' } }
            $out += [pscustomobject]@{ Seccion = $group.N; Nombre = $t.Nombre; Estado = $estado }
        }
    }
    return $out
}

function Join-Counts([object[]]$Parts, [string]$None) {
    # Join-Counts @(@(1, 'problema', 'problemas'), @(2, 'aviso', 'avisos')) 'Todo correcto' -> "1 problema y 2 avisos"
    $t = @()
    foreach ($p in $Parts) { if ([int]$p[0] -gt 0) { if ([int]$p[0] -eq 1) { $t += "1 $($p[1])" } else { $t += "$($p[0]) $($p[2])" } } }
    if ($t.Count -eq 0) { return $None }
    if ($t.Count -eq 1) { return $t[0] }
    return (($t[0..($t.Count - 2)] -join ', ') + ' y ' + $t[-1])
}

function ConvertTo-HtmlText([string]$Text) { return [System.Net.WebUtility]::HtmlEncode($Text) }

function ConvertTo-PcReportHtml($Data, [object[]]$Tweaks, [object[]]$Changes, [bool]$Private) {
    $e = { param($s) ConvertTo-HtmlText (Protect-ReportText "$s" $Private) }
    $sb = New-Object System.Text.StringBuilder
    function W([string]$s) { [void]$sb.Append($s) }
    $pill = @{ 'Problema' = 'bad'; 'Sospechoso' = 'bad'; 'Atención' = 'warn'; 'Revisar' = 'warn'; 'Mejorable' = 'warn'; 'Correcto' = 'ok'; 'Normal' = 'ok'; 'Aplicado por RigWarden' = 'ok'; 'Ya estaba así' = 'off'; 'Sin aplicar' = 'off'; 'Info' = 'off' }

    $secBad = @($Data.Seguridad | Where-Object { $_.Estado -eq 'Problema' }).Count
    $secWarn = @($Data.Seguridad | Where-Object { $_.Estado -eq 'Atención' }).Count
    $isRev = { param($x) $script:Reviewed -and $script:Reviewed.Contains([string]$x.Id) }
    $autoSus = @($Data.Inicio | Where-Object { $_.Riesgo -eq 'Sospechoso' })
    $autoRev = @($Data.Inicio | Where-Object { $_.Riesgo -eq 'Revisar' })
    $autoDone = @(@($autoSus + $autoRev) | Where-Object { & $isRev $_ }).Count
    $autoSusP = @($autoSus | Where-Object { -not (& $isRev $_) }).Count
    $autoRevP = @($autoRev | Where-Object { -not (& $isRev $_) }).Count
    $procSus = @($Data.Procesos | Where-Object { $_.Riesgo -eq 'Sospechoso' })
    $procRev = @($Data.Procesos | Where-Object { $_.Riesgo -eq 'Revisar' })
    $gameBad = @($Data.Juego | Where-Object { -not $_.Ok }).Count

    W '<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
    W ("<title>Informe de RigWarden · " + $Data.Fecha.ToString('dd/MM/yyyy HH:mm') + '</title><style>')
    W @'
:root{--ink:#17212B;--muted:#5A6876;--line:#D9E0E6;--bg:#EDF1F4;--slate:#18232E;--accent:#0E9C78;--accent2:#2FD6A6}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 "Segoe UI Variable Text","Segoe UI",system-ui,sans-serif}
header{background:var(--slate);color:#fff;padding:28px 0 24px}header .in,main{max-width:1000px;margin:0 auto;padding:0 28px}
header .brand{color:var(--accent2);font-weight:600;letter-spacing:.2px}h1{font:600 28px/1.2 "Segoe UI Variable Display","Segoe UI",system-ui,sans-serif;margin:6px 0 4px}
header p{margin:0;color:#B3C0CB}main{padding-top:24px;padding-bottom:40px}
.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:20px}
.stat{background:#fff;border:1px solid var(--line);border-radius:8px;padding:14px 16px}.stat b{display:block;font-size:22px;line-height:1.2}.stat span{color:var(--muted)}
.stat.bad b{color:#B4232F}.stat.warn b{color:#9A5B00}.stat.ok b{color:#1E7F4F}
section{background:#fff;border:1px solid var(--line);border-radius:8px;padding:18px 20px;margin-bottom:16px}
h2{font:600 18px/1.3 "Segoe UI Variable Display","Segoe UI",system-ui,sans-serif;margin:0 0 4px}section>p.note{margin:0 0 12px;color:var(--muted)}
table{width:100%;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:8px 10px;border-top:1px solid #E6EBEF}
th{color:var(--muted);font-weight:600;font-size:12px;border-top:0;background:#F5F7F9}td.k{color:var(--muted);width:170px;white-space:nowrap}
.pill{display:inline-block;padding:1px 9px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.ok{background:#E3F4EB;color:#1E7F4F}.warn{background:#FDF1DC;color:#9A5B00}.bad{background:#FBE4E6;color:#B4232F}.off{background:#EEF1F4;color:#6B7682}
.why{color:var(--muted);font-size:13px;margin-top:4px}.cmd{font:12px/1.4 Consolas,"Cascadia Mono",monospace;color:#45525E;word-break:break-all}
.empty{color:#1E7F4F;font-weight:600}footer{color:var(--muted);font-size:12px;text-align:center;margin-top:24px}
@media print{body{background:#fff}header{background:#fff;color:var(--ink);border-bottom:2px solid var(--ink)}header p{color:var(--muted)}section,.stat{break-inside:avoid}}
'@
    W '</style></head><body><header><div class="in"><div class="brand">RigWarden</div>'
    W '<h1>Informe del PC</h1>'
    W ('<p>Creado el ' + $Data.Fecha.ToString('dd/MM/yyyy') + ' a las ' + $Data.Fecha.ToString('HH:mm') + " con RigWarden $AppVersion")
    if ($Private -and $env:COMPUTERNAME) { W (' · equipo ' + (ConvertTo-HtmlText $env:COMPUTERNAME) + ', usuario ' + (ConvertTo-HtmlText $env:USERNAME)) }
    W '</p></div></header><main>'

    # Resumen
    W '<div class="summary">'
    $c = 'ok'; if ($secBad -gt 0) { $c = 'bad' } elseif ($secWarn -gt 0) { $c = 'warn' }
    W ("<div class=`"stat $c`"><b>" + (Join-Counts @(@($secBad, 'problema', 'problemas'), @($secWarn, 'aviso', 'avisos')) 'Todo correcto') + '</b><span>Seguridad</span></div>')
    $c = 'ok'; if ($autoSusP -gt 0) { $c = 'bad' } elseif ($autoRevP -gt 0) { $c = 'warn' }
    $none = 'Nada pendiente'; if ($autoDone -eq 0) { $none = 'Nada sospechoso' }
    $sub = "Lo que arranca solo ($(@($Data.Inicio).Count) elementos"
    if ($autoDone -gt 0) { $sub += "; $autoDone ya revisado(s) por ti" }
    W ("<div class=`"stat $c`"><b>" + (Join-Counts @(@($autoSusP, 'sospechoso sin revisar', 'sospechosos sin revisar'), @($autoRevP, 'a revisar', 'a revisar')) $none) + "</b><span>$sub)</span></div>")
    if ($Data.ConProcesos) {
        $c = 'ok'; if ($procSus.Count -gt 0) { $c = 'bad' } elseif ($procRev.Count -gt 0) { $c = 'warn' }
        W ("<div class=`"stat $c`"><b>" + (Join-Counts @(@($procSus.Count, 'sospechoso', 'sospechosos'), @($procRev.Count, 'a revisar', 'a revisar')) 'Nada sospechoso') + "</b><span>Procesos en marcha ($(@($Data.Procesos).Count))</span></div>")
    }
    $c = 'ok'; if ($gameBad -gt 0) { $c = 'warn' }
    W ("<div class=`"stat $c`"><b>" + (Join-Counts @(,@($gameBad, 'punto mejorable', 'puntos mejorables')) 'Todo correcto') + '</b><span>Estado para jugar</span></div>')
    W '</div>'

    # Equipo
    W '<section><h2>Equipo</h2><p class="note">Componentes y versión de Windows.</p><table>'
    foreach ($r in $Data.Equipo) { W ('<tr><td class="k">' + (& $e $r.Nombre) + '</td><td>' + (& $e $r.Valor) + '</td></tr>') }
    W '</table></section>'

    # Seguridad
    W '<section><h2>Seguridad</h2><p class="note">Antivirus, protecciones de Windows y ajustes que suele tocar el malware.</p><table><tr><th>Estado</th><th>Comprobación</th><th>Resultado</th></tr>'
    foreach ($s in @($Data.Seguridad | Sort-Object { Get-StateOrder $_.Estado })) {
        $p = $pill[$s.Estado]; if (-not $p) { $p = 'off' }
        W ("<tr><td><span class=`"pill $p`">" + (& $e $s.Estado) + '</span></td><td>' + (& $e $s.Nombre) + '</td><td>' + (& $e $s.Detalle) + '</td></tr>')
    }
    W '</table></section>'

    # Arranque automático
    W '<section><h2>Lo que arranca solo</h2><p class="note">Solo se muestran los elementos marcados para revisar o sospechosos; el resto es normal.</p>'
    $list = @(@($autoSus + $autoRev) | Sort-Object { [int](& $isRev $_) })
    if ($list.Count -eq 0) { W '<p class="empty">Nada sospechoso ni para revisar.</p>' }
    else {
        W '<table><tr><th>Riesgo</th><th>Elemento</th><th>Qué ejecuta y por qué está marcado</th></tr>'
        foreach ($a in $list) {
            $rev = ''; if ($script:Reviewed -and $script:Reviewed.Contains([string]$a.Id)) { $rev = ' <span class="pill off">Revisado por ti</span>' }
            W ("<tr><td><span class=`"pill $($pill[$a.Riesgo])`">" + (& $e $a.Riesgo) + '</span></td><td>' + (& $e $a.Nombre) + '<div class="why">' + (& $e $a.Tipo) + ' · ' + (& $e $a.Estado) + '</div>' + $rev + '</td>')
            W ('<td><div class="cmd">' + (& $e $a.Comando) + '</div><div class="why">' + ((@($a.Motivos) | ForEach-Object { & $e $_ }) -join '<br>') + '</div></td></tr>')
        }
        W '</table>'
    }
    W '</section>'

    # Procesos
    if ($Data.ConProcesos) {
        W '<section><h2>Procesos en marcha</h2><p class="note">Los marcados para revisar o sospechosos, y los cinco que más CPU usaban durante la medición.</p>'
        $list = @($procSus + $procRev)
        if ($list.Count -eq 0) { W '<p class="empty">Ningún proceso sospechoso ni para revisar.</p>' }
        else {
            W '<table><tr><th>Riesgo</th><th>Proceso</th><th>Archivo y por qué está marcado</th></tr>'
            foreach ($p in $list) {
                W ("<tr><td><span class=`"pill $($pill[$p.Riesgo])`">" + (& $e $p.Riesgo) + '</span></td><td>' + (& $e $p.Proceso) + '<div class="why">' + (& $e $p.Firma) + '</div></td>')
                W ('<td><div class="cmd">' + (& $e $p.Ruta) + '</div><div class="why">' + ((@($p.Motivos) | ForEach-Object { & $e $_ }) -join '<br>') + '</div></td></tr>')
            }
            W '</table>'
        }
        W '<table style="margin-top:12px"><tr><th>Más CPU</th><th>CPU</th><th>RAM</th><th>Fabricante</th></tr>'
        foreach ($p in @($Data.Procesos | Sort-Object { [double]$_.CPU } -Descending | Select-Object -First 5)) {
            W ('<tr><td>' + (& $e $p.Proceso) + '</td><td>' + (& $e "$($p.CPU) %") + '</td><td>' + (& $e "$($p.RAM) MB") + '</td><td>' + (& $e $p.Editor) + '</td></tr>')
        }
        W '</table></section>'
    }

    # Juego
    W '<section><h2>Estado para jugar</h2><p class="note">RAM, gráfica, pantalla y espacio en disco.</p><table>'
    foreach ($g in $Data.Juego) {
        $p = 'ok'; $t = 'Correcto'; if (-not $g.Ok) { $p = 'warn'; $t = 'Mejorable' }
        W ("<tr><td style=`"width:110px`"><span class=`"pill $p`">$t</span></td><td>" + (& $e $g.Texto) + '<div class="why">' + (& $e $g.Consejo) + '</div></td></tr>')
    }
    W '</table></section>'

    # Ajustes
    W '<section><h2>Ajustes de Gaming y Limpieza</h2><p class="note">"Aplicado por RigWarden" se puede deshacer desde su tarjeta.</p><table><tr><th>Sección</th><th>Ajuste</th><th>Estado</th></tr>'
    foreach ($t in $Tweaks) { W ('<tr><td>' + (& $e $t.Seccion) + '</td><td>' + (& $e $t.Nombre) + "</td><td><span class=`"pill $($pill[$t.Estado])`">" + (& $e $t.Estado) + '</span></td></tr>') }
    W '</table></section>'

    # Cambios
    W '<section><h2>Cambios hechos con RigWarden</h2><p class="note">Los últimos 30 que siguen aplicados, del más reciente al más antiguo.</p>'
    if (@($Changes).Count -eq 0) { W '<p class="empty">RigWarden no ha cambiado nada en este equipo.</p>' }
    else {
        W '<table><tr><th>Fecha</th><th>Sección</th><th>Cambio</th></tr>'
        foreach ($ch in $Changes) { W ('<tr><td style="white-space:nowrap">' + (& $e $ch.Fecha) + '</td><td>' + (& $e $ch.Modulo) + '</td><td>' + (& $e $ch.Descripcion) + '</td></tr>') }
        W '</table>'
    }
    W '</section>'
    W '<footer>Informe creado en este PC con RigWarden (github.com/Jvillado29/rigwarden). No se ha enviado a ningún sitio.</footer></main></body></html>'
    return $sb.ToString()
}

function ConvertTo-PcReportText($Data, [bool]$Private) {
    # Versión corta en texto, para pegarla en un chat o un correo.
    $l = New-Object 'System.Collections.Generic.List[string]'
    $l.Add("Informe de RigWarden $AppVersion · $($Data.Fecha.ToString('dd/MM/yyyy HH:mm'))")
    $l.Add('')
    foreach ($r in $Data.Equipo) { $l.Add("$($r.Nombre.TrimEnd(':')): $($r.Valor)") }
    $l.Add('')
    $sec = @($Data.Seguridad | Where-Object { $_.Estado -in @('Problema', 'Atención') })
    if ($sec.Count -eq 0) { $l.Add('Seguridad: todo correcto.') } else { $l.Add('Seguridad:'); foreach ($s in $sec) { $l.Add("  [$($s.Estado)] $($s.Nombre): $($s.Detalle)") } }
    $auto = @($Data.Inicio | Where-Object { $_.Riesgo -in @('Sospechoso', 'Revisar') })
    if ($auto.Count -eq 0) { $l.Add('Arranque automático: nada sospechoso.') } else { $l.Add('Arranque automático:'); foreach ($a in $auto) { $l.Add("  [$($a.Riesgo)] $($a.Nombre): $($a.Comando)") } }
    if ($Data.ConProcesos) {
        $pr = @($Data.Procesos | Where-Object { $_.Riesgo -in @('Sospechoso', 'Revisar') })
        if ($pr.Count -eq 0) { $l.Add('Procesos: nada sospechoso.') } else { $l.Add('Procesos:'); foreach ($p in $pr) { $l.Add("  [$($p.Riesgo)] $($p.Proceso): $($p.Ruta)") } }
    }
    $g = @($Data.Juego | Where-Object { -not $_.Ok })
    if ($g.Count -gt 0) { $l.Add('Mejorable para jugar:'); foreach ($x in $g) { $l.Add("  $($x.Texto)") } }
    return (Protect-ReportText ($l -join "`r`n") $Private)
}

function Get-ReportChanges {
    return @(@(Read-JsonList $script:LogFile) | Where-Object { $_.Id -and -not $_.Deshecho -and $_.Tipo -ne 'Info' } | Sort-Object Fecha -Descending | Select-Object -First 30)
}

function Start-PcReport {
    $withProc = [bool]$script:UI.ChkRepProc.IsChecked
    $private = [bool]$script:UI.ChkRepPrivate.IsChecked
    Start-Background 'Creando el informe...' { param($p) Get-PcReportData $p } {
        param($r)
        $data = @($r)[0]
        $private = [bool]$script:UI.ChkRepPrivate.IsChecked
        $html = ConvertTo-PcReportHtml $data @(Get-ReportTweaks) @(Get-ReportChanges) $private
        $dir = [Environment]::GetFolderPath('Desktop')
        if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { $dir = $script:DataDir }
        $file = Join-Path $dir ('Informe RigWarden ' + $data.Fecha.ToString('yyyy-MM-dd HHmm') + '.html')
        [IO.File]::WriteAllText($file, $html, (New-Object Text.UTF8Encoding($true)))
        $script:LastReport = $file
        $script:LastReportText = ConvertTo-PcReportText $data $private
        $script:UI.BtnReportOpen.IsEnabled = $true
        $script:UI.BtnReportCopy.IsEnabled = $true
        $script:UI.TxtReportResult.Text = "Informe guardado en tu Escritorio: $([IO.Path]::GetFileName($file))"
        Clear-Busy 'Informe creado.'
        Start-Process $file
    } @($withProc)
}

# --- Pestaña: Deshacer ------------------------------------------------------------------------
function Update-UndoGrid {
    $t = New-Table @('Id', 'Fecha', 'Modulo', 'Descripcion', 'Estado')
    $script:UndoList = @(Read-JsonList $script:LogFile)
    $script:UndoById = @{}
    $script:UndoList = @($script:UndoList | Where-Object { $_.Id })
    foreach ($c in $script:UndoList) {
        $script:UndoById[[string]$c.Id] = $c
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
    $window.Tag = "Versión $AppVersion"
    $intro = Get-IntroTexts
    $script:UI.TxtAutoIntro.Text = $intro.Auto
    $script:UI.TxtProcIntro.Text = $intro.Proc
    $script:UI.TxtSecIntro.Text  = $intro.Sec
    $script:UI.TxtCleanIntro.Text = $intro.Clean
    $script:UI.TxtReportIntro.Text = $intro.Report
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

    # Informe
    $script:UI.BtnReport.Add_Click({ Invoke-Safe { Start-PcReport } })
    $script:UI.BtnReportOpen.Add_Click({ Invoke-Safe { if ($script:LastReport -and (Test-Path -LiteralPath $script:LastReport)) { Start-Process $script:LastReport } else { Show-Info 'No se encuentra el último informe. Crea uno nuevo.' } } })
    $script:UI.BtnReportCopy.Add_Click({ Invoke-Safe { [System.Windows.Clipboard]::SetText($script:LastReportText); $script:UI.TxtStatus.Text = 'Resumen copiado: pégalo donde quieras con Ctrl+V.' } })

    # Gaming
    Build-GamePanel
    $script:UI.BtnGameAuto.Add_Click({ Invoke-Safe { Start-GameAuto } })
    $script:UI.BtnGameApply.Add_Click({ Invoke-Safe { Start-GameApplySelected } })
    $script:UI.BtnGameRec.Add_Click({ Invoke-Safe { Select-RecommendedTweaks } })
    $script:UI.BtnGameRefresh.Add_Click({ Invoke-Safe { Start-GameRefresh } })
    Invoke-Safe { Update-GameStatus; Show-GamingChecks }

    # Programas
    Build-AppsPanel
    Invoke-Safe { Update-LocalAppInventory; [void](Update-AppsInstalledView) }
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

# Las pruebas automáticas (tests\Pruebas.ps1) cargan las funciones sin abrir la ventana.
if ($env:RIGWARDEN_TEST -eq '1') { return }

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
