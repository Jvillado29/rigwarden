# Pruebas automáticas de RigWarden.
# Se ejecutan en Windows PowerShell 5.1 (el que trae Windows) en una máquina de GitHub cada vez que
# se sube un cambio. Cargan las funciones de RigWarden.ps1 sin abrir la ventana y comprueban que lo
# importante funciona: el registro de cambios, deshacer, la detección de cosas sospechosas, los
# ajustes de Gaming y Limpieza y la construcción de la ventana.

$ErrorActionPreference = 'Continue'
if ($env:RIGWARDEN_RESULT) { Start-Transcript -LiteralPath $env:RIGWARDEN_RESULT -Force | Out-Null }
$script:Total = 0
$script:Fallos = New-Object 'System.Collections.Generic.List[string]'

function Test-That([bool]$Condition, [string]$Name, [string]$Detail = '') {
    $script:Total++
    if ($Condition) { Write-Host "  OK     $Name" -ForegroundColor Green }
    else {
        $script:Fallos.Add($Name)
        Write-Host "  FALLO  $Name  $Detail" -ForegroundColor Red
    }
}
function Write-Section([string]$Name) { Write-Host "`n== $Name ==" -ForegroundColor Cyan }

# --- Cargar RigWarden sin abrir la ventana ---
Write-Section 'Carga del script'
Write-Host "  PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
$root = Split-Path -Parent $PSScriptRoot
$code = [IO.File]::ReadAllText((Join-Path $root 'RigWarden.ps1'), [Text.Encoding]::UTF8)
$env:RIGWARDEN_UTF8 = '1'
$env:RIGWARDEN_TEST = '1'
$loaded = $true
try { . ([scriptblock]::Create($code)) } catch { $loaded = $false; Write-Host $_ -ForegroundColor Red }
Test-That $loaded 'El script se carga sin errores de sintaxis'
if (-not $loaded) { if ($env:RIGWARDEN_RESULT) { Stop-Transcript | Out-Null }; exit 1 }
Test-That ($PSVersionTable.PSVersion.Major -eq 5) 'Se prueba con Windows PowerShell 5.1'

$tmp = Join-Path $env:TEMP ('rigwarden-pruebas-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$script:DataDir = $tmp
$script:BackupDir = Join-Path $tmp 'Copias'
$script:LogFile = Join-Path $tmp 'cambios.json'
$script:ReviewFile = Join-Path $tmp 'revisados.json'
$script:PowerPlanFile = Join-Path $tmp 'plan-energia.txt'
New-Item -ItemType Directory -Path $script:BackupDir -Force | Out-Null

# --- Registro de cambios ---
Write-Section 'Registro de cambios'
Add-ChangeLog 'Prueba' 'Primero' 'Info' @{ A = 1 }
Add-ChangeLog 'Prueba' 'Segundo' 'Info' @{ B = 2 }
Add-ChangeLog 'Prueba' 'Tercero' 'Info' @{ C = 3 }
$l = @(Read-JsonList $script:LogFile)
Test-That ($l.Count -eq 3) 'Se guardan y se leen tres cambios por separado' "leídos: $($l.Count)"
Test-That (@($l | Where-Object { $_.Id }).Count -eq 3) 'Cada cambio tiene su identificador'
Test-That ((Get-Content -LiteralPath $script:LogFile -Raw) -notmatch '"value"\s*:') 'El archivo se guarda sin envoltorios de PowerShell 5.1'

$bad = '[ {"value":[ {"value":[{"Id":"1","Descripcion":"a"}],"Count":1}, {"Id":"2","Descripcion":"b"} ],"Count":2}, [{"Id":"3","Descripcion":"c"}] ]'
[IO.File]::WriteAllText((Join-Path $tmp 'roto.json'), $bad)
$r = @(Read-JsonList (Join-Path $tmp 'roto.json'))
Test-That (($r | ForEach-Object { $_.Id }) -join ',' -eq '1,2,3') 'Un registro dañado (anidado) se repara al leerlo' "leídos: $(($r | ForEach-Object { $_.Id }) -join ',')"

Save-JsonList $script:ReviewFile @('uno', 'dos')
Test-That ((@(Read-JsonList $script:ReviewFile) -join ',') -eq 'uno,dos') 'La lista de revisados se guarda y se lee'
Remove-Item -LiteralPath $script:LogFile -Force

# --- Detección de cosas sospechosas ---
Write-Section 'Detección de riesgos'
$unsigned = [pscustomobject]@{ Estado = 'Sin firma'; Editor = ''; EsMicrosoft = $false; Existe = $true }
$signed = [pscustomobject]@{ Estado = 'Firmado'; Editor = 'Valve Corp.'; EsMicrosoft = $false; Existe = $true }
$msSigned = [pscustomobject]@{ Estado = 'Firmado'; Editor = 'Microsoft Windows'; EsMicrosoft = $true; Existe = $true }
$win = $env:SystemRoot

$x = Get-RiskAssessment -Path "$win\SystemHealth\Update\pythonw.exe" -Command "`"$win\SystemHealth\Update\pythonw.exe`" $win\SystemHealth\Update\SysMon.py" -Sig $unsigned
Test-That ($x.Nivel -eq 'Sospechoso') 'Un script de Python escondido en la carpeta de Windows es sospechoso' $x.Nivel
$x = Get-RiskAssessment -Path "$win\System32\cmd.exe" -Command 'cmd.exe /d /c %systemroot%\system32\hpatchmonTask.cmd' -Sig $msSigned
Test-That ($x.Nivel -ne 'Sospechoso') 'La tarea de Windows Hotpatch no es sospechosa' $x.Nivel
$x = Get-RiskAssessment -Path 'C:\Program Files (x86)\Steam\steam.exe' -Command '"C:\Program Files (x86)\Steam\steam.exe" -silent https://store.steampowered.com' -Sig $signed
Test-That ($x.Nivel -eq 'Normal') 'Un programa firmado con una dirección de internet es normal' $x.Nivel
$x = Get-RiskAssessment -Path 'C:\Users\x\AppData\Roaming\upd\svc.exe' -Command '"C:\Users\x\AppData\Roaming\upd\svc.exe" http://203.0.113.5/a' -Sig $unsigned
Test-That ($x.Nivel -eq 'Sospechoso') 'Un programa sin firma en AppData que se conecta a una IP es sospechoso' $x.Nivel

$tg = @(Get-ScriptTargets 'cmd.exe /d /s /c "C:\Program^ Files\nodejs\npx.cmd -y @playwright/mcp"')
Test-That ($tg -contains 'C:\Program Files\nodejs\npx.cmd') 'Lee las rutas con el carácter de escape de la consola (^)' ($tg -join ' | ')

Write-Section 'Archivo hosts'
$h = Get-HostsAnalysis @('# comentario', '127.0.0.1 localhost', '0.0.0.0 ic.adobe.io', '192.168.1.20 nas.local', '203.0.113.5 www.mibanco.es', '0.0.0.0 wdcp.microsoft.com')
Test-That ($h.Bloqueos -eq 2 -and $h.Adobe -eq 1) 'Cuenta los bloqueos y los de Adobe'
Test-That ($h.RedirLocal.Count -eq 1) 'Reconoce las direcciones de la red local'
Test-That ($h.RedirExterna.Count -eq 1) 'Detecta la redirección a otro servidor'
Test-That ($h.Seguridad.Count -eq 1) 'Detecta el bloqueo de una web de seguridad'

Write-Section 'Envoltorios de servicio'
$wd = Join-Path $tmp 'wrap'; New-Item -ItemType Directory -Path $wd -Force | Out-Null
Set-Content -LiteralPath (Join-Path $wd 'svc.exe') -Value 'x'
Set-Content -LiteralPath (Join-Path $wd 'svc.xml') -Value '<service><id>prueba</id><executable>%BASE%\jre\bin\java.exe</executable><arguments>-jar app.jar</arguments></service>'
$w = Get-ServiceWrapperInfo (Join-Path $wd 'svc.exe')
Test-That ($w -and $w.Executable -like '*\jre\bin\java.exe' -and $w.Arguments -eq '-jar app.jar') 'Lee qué programa arranca un envoltorio WinSW'

# --- Ajustes de Gaming y Limpieza: aplicar y deshacer desde la tarjeta ---
Write-Section 'Ajustes: aplicar y deshacer'
foreach ($t in @($script:GameTweaks) + @($script:PrivTweaks)) {
    if ($t.Id -eq 'power') { continue }
    $s = Get-TweakState $t
    if (-not $s.Disponible) { Write-Host "  --     $($t.Id): no disponible en esta máquina" -ForegroundColor DarkGray; continue }
    if ($s.Activo) { Write-Host "  --     $($t.Id): ya estaba aplicado en esta máquina" -ForegroundColor DarkGray; continue }
    $err = ''
    $script:CurrentTweak = $t.Id
    try { & $t.Apply } catch { $err = $_.Exception.Message } finally { $script:CurrentTweak = $null }
    Test-That ((-not $err) -and (Get-TweakState $t).Activo) "$($t.Id): se aplica" $err
    $ch = @(Get-TweakChanges $t)
    Test-That ($ch.Count -gt 0) "$($t.Id): sus cambios quedan apuntados"
    $err = ''
    foreach ($c in $ch) { try { Undo-TweakChange $t $c } catch { $err = $_.Exception.Message } }
    Test-That ((-not $err) -and -not (Get-TweakState $t).Activo) "$($t.Id): se deshace desde la tarjeta" $err
    Test-That (@(Get-TweakChanges $t).Count -eq 0) "$($t.Id): no quedan cambios pendientes"
}

$vrr = $script:GameTweaks | Where-Object { $_.Id -eq 'vrr' }
$wnd = $script:GameTweaks | Where-Object { $_.Id -eq 'windowed' }
if ((Get-TweakState $wnd).Disponible -and -not (Get-TweakState $vrr).Activo -and -not (Get-TweakState $wnd).Activo) {
    foreach ($t in @($vrr, $wnd)) { $script:CurrentTweak = $t.Id; try { & $t.Apply } finally { $script:CurrentTweak = $null } }
    foreach ($c in @(Get-TweakChanges $wnd)) { Undo-TweakChange $wnd $c }
    Test-That ((Get-TweakState $vrr).Activo -and -not (Get-TweakState $wnd).Activo) 'Deshacer "juegos en ventana" no quita la frecuencia variable'
    foreach ($c in @(Get-TweakChanges $vrr)) { Undo-TweakChange $vrr $c }
}

$pw = $script:GameTweaks | Where-Object { $_.Id -eq 'power' }
$before = Get-ActivePowerScheme
if ($before -and -not (Get-TweakState $pw).Activo) {
    $err = ''
    $script:CurrentTweak = 'power'
    try { & $pw.Apply } catch { $err = $_.Exception.Message } finally { $script:CurrentTweak = $null }
    if ($err) { Write-Host "  --     power: no se puede probar aquí ($err)" -ForegroundColor DarkGray }
    else {
        foreach ($c in @(Get-TweakChanges $pw)) { Undo-TweakChange $pw $c }
        Test-That ((Get-ActivePowerScheme) -eq $before) 'Plan de energía: se deshace y vuelve al plan anterior'
    }
}

# --- Ventana ---
Write-Section 'Ventana'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Data
$window = $null
try {
    [xml]$xml = $script:Xaml
    $window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xml))
} catch { Write-Host $_ -ForegroundColor Red }
Test-That ($null -ne $window) 'La ventana (XAML) se carga'
if ($window) {
    $script:UI = @{ Window = $window }
    foreach ($node in $xml.SelectNodes('//*[@*[local-name()="Name"]]')) {
        $n = $node.Attributes | Where-Object { $_.LocalName -eq 'Name' } | Select-Object -First 1
        if ($n) { $script:UI[$n.Value] = $window.FindName($n.Value) }
    }
    $used = @([regex]::Matches($code, '\$script:UI\.(\w+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique | Where-Object { $_ -notin @('Window', 'Values', 'Keys', 'Count', 'ContainsKey') })
    $missing = @($used | Where-Object { -not $script:UI[$_] })
    Test-That ($missing.Count -eq 0) 'Todos los controles que usa el código existen' ($missing -join ', ')

    foreach ($step in @('Build-AppsPanel', 'Build-GamePanel', 'Build-PrivPanel', 'Update-CleanStatus', 'Update-GameStatus', 'Show-GamingChecks', 'Update-UndoGrid')) {
        $err = ''
        try { & $step | Out-Null } catch { $err = $_.Exception.Message }
        Test-That (-not $err) "$step funciona" $err
    }
    $err = ''
    try { Update-LocalAppInventory; [void](Update-AppsInstalledView) } catch { $err = $_.Exception.Message }
    Test-That (-not $err) 'Detección de programas instalados' $err

    $bad = @()
    foreach ($k in $script:AppLogo.Keys) { try { [void][System.Windows.Media.Geometry]::Parse($script:AppLogo[$k]) } catch { $bad += $k } }
    Test-That ($bad.Count -eq 0) "Los $($script:AppLogo.Count) logotipos se dibujan" ($bad -join ', ')
    $bad = @()
    foreach ($k in $script:AppImage.Keys) { try { [void](ConvertFrom-Base64Image $script:AppImage[$k]) } catch { $bad += $k } }
    Test-That ($bad.Count -eq 0) "Los $($script:AppImage.Count) iconos oficiales se cargan" ($bad -join ', ')
    $noTile = @($script:AppCatalog | Where-Object { -not $script:AppTiles[$_.Id] } | ForEach-Object { $_.Id })
    Test-That ($noTile.Count -eq 0) 'Todos los programas del catálogo tienen tarjeta con icono' ($noTile -join ', ')

    # Los análisis lentos se hacen en segundo plano: se comprueba que funcionan allí.
    foreach ($job in @(
        @{ N = 'Inicio automático'; W = 'Get-AutostartEntries { param($m) Set-Busy $m }' },
        @{ N = 'Procesos'; W = 'Get-ProcessScan 1' },
        @{ N = 'Seguridad'; W = 'Get-SecurityChecks' },
        @{ N = 'Archivos temporales'; W = 'Get-TempSummary' }
    )) {
        $out = $null; $err = ''
        try {
            $ps = New-BackgroundPowerShell
            [void]$ps.AddScript($job.W)
            $out = @($ps.Invoke())
            if ($ps.HadErrors -and $ps.Streams.Error.Count -gt 0 -and $out.Count -eq 0) { $err = $ps.Streams.Error[0].ToString() }
            $ps.Runspace.Dispose(); $ps.Dispose()
        } catch { $err = $_.Exception.Message }
        Test-That ((-not $err) -and $out.Count -gt 0) "En segundo plano: $($job.N) ($($out.Count) resultados)" $err
    }

    # Flujo completo como lo hace el usuario: analizar en segundo plano, seleccionar una fila y ver su descripción.
    foreach ($tab in @(
        @{ N = 'Inicio automático'; W = 'Get-AutostartEntries { param($m) Set-Busy $m }'; L = 'AutoList'; U = 'Update-AutoGrid'; G = 'GridAuto'; S = 'Show-AutoDetail'; T = 'TxtAutoDetail'; F = 'Get-SelectedAuto'; M = 'AutoById' },
        @{ N = 'Procesos'; W = 'Get-ProcessScan 1'; L = 'ProcList'; U = 'Update-ProcGrid'; G = 'GridProc'; S = 'Show-ProcDetail'; T = 'TxtProcDetail'; F = 'Get-SelectedProc'; M = 'ProcById' },
        @{ N = 'Seguridad'; W = 'Get-SecurityChecks'; L = 'SecList'; U = 'Update-SecGrid'; G = 'GridSec'; S = 'Show-SecDetail'; T = 'TxtSecDetail'; F = 'Get-SelectedSec'; M = 'SecById' }
    )) {
        $err = ''; $text = ''; $diag = ''
        try {
            $ps = New-BackgroundPowerShell
            [void]$ps.AddScript($tab.W)
            $items = @(); foreach ($r in $ps.Invoke()) { $items += $r }
            $ps.Runspace.Dispose(); $ps.Dispose()
            Set-Variable -Scope Script -Name $tab.L -Value @($items)
            & $tab.U
            $grid = $script:UI[$tab.G]
            if ($grid.ItemsSource -and $grid.ItemsSource.RowFilter) { $grid.ItemsSource.RowFilter = '' }
            $grid.SelectedIndex = 0
            & $tab.S
            $text = (@($script:UI[$tab.T].Inlines) | ForEach-Object { $_.Text }) -join ''
            $sel = $grid.SelectedItem
            if ($sel) {
                $id = $sel.Row['Id']
                $map = Get-Variable -Scope Script -Name $tab.M -ValueOnly
                $k = @($map.Keys)[0]
                $diag = "filas: $(@($grid.ItemsSource).Count); Id fila: '$id' ($($id.GetType().Name)); clave: '$k' ($($k.GetType().FullName)); encontrada: $($map.ContainsKey([string]$id))"
            } else { $diag = 'no hay fila seleccionada' }
        } catch { $err = $_.Exception.Message }
        $ok = (-not $err) -and $text -and ($text -notlike 'Selecciona*')
        Test-That $ok "$($tab.N): al seleccionar una fila aparece su descripción" "$err $diag texto: '$($text.Substring(0, [Math]::Min(60, $text.Length)))'"
    }

    # Informe del PC
    $err = ''; $html = ''; $txt = ''
    try {
        $ps = New-BackgroundPowerShell
        [void]$ps.AddScript('Get-PcReportData $false')
        $data = @($ps.Invoke())[0]
        $ps.Runspace.Dispose(); $ps.Dispose()
        $html = ConvertTo-PcReportHtml $data @(Get-ReportTweaks) @(Get-ReportChanges) $false
        $txt = ConvertTo-PcReportText $data $false
    } catch { $err = $_.Exception.Message }
    Test-That ((-not $err) -and $html -match '<h2>Equipo</h2>' -and $html -match '<h2>Seguridad</h2>' -and $html -match 'Procesador') 'El informe del PC se genera' $err
    Test-That ($txt -match 'Procesador') 'El resumen en texto se genera'
    $who = Protect-ReportText "C:\Users\$env:USERNAME\AppData\x.exe en $env:COMPUTERNAME" $false
    Test-That (($who -notmatch [regex]::Escape($env:USERNAME)) -and ($who -match '<usuario>') -and ($who -match '<equipo>')) 'El informe oculta el usuario y el equipo' $who
    $window.Close()
}

# --- Resultado ---
Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ''
if ($script:Fallos.Count -eq 0) {
    Write-Host "Todo correcto: $($script:Total) comprobaciones." -ForegroundColor Green
    if ($env:RIGWARDEN_RESULT) { Stop-Transcript | Out-Null }
    exit 0
}
Write-Host "$($script:Fallos.Count) de $($script:Total) comprobaciones han fallado:" -ForegroundColor Red
$script:Fallos | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
if ($env:RIGWARDEN_RESULT) { Stop-Transcript | Out-Null }
exit 1
