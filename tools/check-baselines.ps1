# ============================================================================
#  check-baselines.ps1 -- confronte les tables du moteur aux sources Microsoft
#
#  Les regles d'un tiers peuvent contenir une coquille : une cle mal ecrite
#  s'applique sans erreur, se relit "conforme", et ne protege de rien. Ce script
#  compare chaque reglage du moteur :
#    1. a la liste complete des strategies Windows (classeur "MS Security
#       Baseline ... .xlsx") : meme nom de valeur, mais chemin different ;
#    2. aux referentiels de securite (*.PolicyRules) : donnee differente, ou
#       reglage recommande que le moteur n'a pas.
#
#  Il ne lit que des fichiers : rien n'est ecrit, ni sur le poste ni dans le
#  depot. Source des archives : Microsoft Security Compliance Toolkit,
#    https://www.microsoft.com/en-us/download/details.aspx?id=55319
#  a extraire dans un dossier, un sous-dossier par version (24H2, 25H2...).
#
#  Codes de sortie : 0 rien a corriger ; 1 chemin suspect ou ecart non declare.
# ============================================================================
param(
    [Parameter(Mandatory = $true)][string]$Sources,
    [string]$Engine,
    [switch]$ShowMissing
)
$ErrorActionPreference = 'Stop'
if (-not $Engine) { $Engine = Join-Path (Split-Path $PSScriptRoot -Parent) 'Harden-Windows-CIS.ps1' }
Add-Type -AssemblyName System.IO.Compression.FileSystem

# --- Tables du moteur, lues par analyse syntaxique comme le fait la console.
$err = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $Engine).Path, [ref]$null, [ref]$err)
if ($err.Count) { throw "le moteur ne s'analyse pas : $($err[0].Message)" }
$want = 'CisRegistry', 'CisDelete', 'CisVBS', 'CisManual', 'CisAdjust', 'CisVisibleIds'
$defs = foreach ($st in $ast.EndBlock.Statements) {
    if ($st -is [Management.Automation.Language.AssignmentStatementAst] -and
        $st.Left -is [Management.Automation.Language.VariableExpressionAst] -and
        $want -contains $st.Left.VariablePath.UserPath) { $st.Extent.Text }
}
. ([scriptblock]::Create($defs -join "`r`n"))
$rows = @($CisRegistry) + @($CisDelete) + @($CisVBS) + @($CisManual | Where-Object { $_.Path })

# Ecarts assumes : chemin que le classeur ne liste pas, ou valeur choisie moins
# stricte (ou plus stricte) que celle de Microsoft. Tout autre ecart est un defaut.
$KnownDeviations = @{
    26126 = 'pare-feu avance : cle PrivateProfile, absente du classeur mais utilisee par le referentiel Microsoft'
    26135 = 'pare-feu avance : cle PublicProfile, absente du classeur mais utilisee par le referentiel Microsoft'
    26198 = 'nom generique Disabled : cle Peernet propre a cette strategie'
    26292 = 'nom generique : GUID propre au scenario PerfTrack'
    26192 = '2 = reseaux publics seulement ; 0 casse la decouverte de NAS (-StrictNetBIOS)'
    26202 = 'RequirePrivacy ajoute par le CIS : plus strict que Microsoft'
    26226 = '3 = Secure Boot et DMA, valeur CIS plus stricte ; jamais automatise'
    90032 = '1 = echantillons surs seulement ; 3 enverrait aussi des documents'
}

function Get-NormalKey($k) {
    ($k -replace '^(HKLM|MACHINE|HKEY_LOCAL_MACHINE)\\', '').Trim().TrimEnd('\').ToLowerInvariant()
}

# --- Liste complete des strategies : "HKLM\chemin!valeur" dans le classeur.
function Read-PolicyList($xlsx) {
    $z = [IO.Compression.ZipFile]::OpenRead($xlsx)
    try {
        foreach ($e in $z.Entries) {
            if ($e.FullName -ne 'xl/sharedStrings.xml') { continue }
            $r = New-Object IO.StreamReader($e.Open())
            try { $t = $r.ReadToEnd() } finally { $r.Close() }
            foreach ($m in [regex]::Matches($t, 'HKLM\\([^!<;,]+)!([^<;,|]+)')) {
                [pscustomobject]@{ Key = (Get-NormalKey $m.Groups[1].Value); Name = $m.Groups[2].Value.Trim() }
            }
        }
    } finally { $z.Dispose() }
}

$versions = @(Get-ChildItem -LiteralPath $Sources -Directory | Sort-Object Name)
if (-not $versions.Count) { throw "aucun sous-dossier de version dans $Sources" }

$byName = @{}                 # nom de valeur -> chemins connus
$base   = [ordered]@{}        # version -> (cle\valeur -> donnee)
$kinds  = @{}                 # cle\valeur -> type attendu
$inf    = @{ '1' = 'REG_SZ'; '2' = 'REG_EXPAND_SZ'; '3' = 'REG_BINARY'; '4' = 'REG_DWORD'; '7' = 'REG_MULTI_SZ' }
foreach ($v in $versions) {
    $pr = Get-ChildItem -LiteralPath $v.FullName -Recurse -Filter *.PolicyRules | Select-Object -First 1
    $xl = Get-ChildItem -LiteralPath $v.FullName -Recurse -Filter 'MS Security Baseline*.xlsx' | Select-Object -First 1
    if (-not $pr -or -not $xl) { throw "$($v.Name) : .PolicyRules ou classeur introuvable" }
    foreach ($p in (Read-PolicyList $xl.FullName)) {
        $n = $p.Name.ToLowerInvariant()
        if (-not $byName[$n]) { $byName[$n] = @{} }
        $byName[$n][$p.Key] = $true
    }
    $x = New-Object Xml.XmlDocument; $x.XmlResolver = $null; $x.Load($pr.FullName)
    $h = @{}
    foreach ($n in $x.DocumentElement.ChildNodes) {
        if ($n.Name -eq 'ComputerConfig') {
            $h["$(Get-NormalKey $n.Key)\$("$($n.Value)".ToLowerInvariant())"] = "$($n.RegData)"
            $kinds["$(Get-NormalKey $n.Key)\$("$($n.Value)".ToLowerInvariant())"] = "$($n.RegType)"
        } elseif ($n.Name -eq 'SecurityTemplate' -and $n.Section -eq 'Registry Values') {
            # MACHINE\cle\valeur=type,donnee
            if ("$($n.LineItem)" -match '^MACHINE\\(.+)\\([^\\=]+)=(\d+),(.*)$') {
                $h["$(Get-NormalKey $Matches[1])\$($Matches[2].ToLowerInvariant())"] = $Matches[4].Trim('"')
                $kinds["$(Get-NormalKey $Matches[1])\$($Matches[2].ToLowerInvariant())"] = $inf[$Matches[3]]
            }
        }
    }
    $base[$v.Name] = $h
}
$last = $base[$versions[-1].Name]

# --- 1. Chemins suspects
$bad = 0
Write-Host "Moteur    : $($rows.Count) lignes de registre"
Write-Host "Sources   : $($versions.Name -join ', ') -- $($byName.Count) noms de valeur, $($last.Count) recommandations dans la derniere"
Write-Host "`n-- Chemins suspects (nom connu de Microsoft, mais sous une autre cle)"
foreach ($r in $rows) {
    $k = Get-NormalKey $r.Path; $n = "$($r.Name)".ToLowerInvariant()
    # Un nom numerique (listes de peripheriques, PCR...) n'identifie rien.
    if ($n -match '^\d+$' -or -not $byName[$n]) { continue }
    if ($byName[$n].ContainsKey($k) -or $last.ContainsKey("$k\$n")) { continue }
    if ($KnownDeviations[[int]$r.Id]) { Write-Host "  [$($r.Id)] $($r.Name) : declare -- $($KnownDeviations[[int]$r.Id])" -ForegroundColor DarkGray; continue }
    $bad++
    Write-Host "  [$($r.Id)] $($r.Path) :: $($r.Name)" -ForegroundColor Red
    $byName[$n].Keys | Select-Object -First 3 | ForEach-Object { Write-Host "           Microsoft : $_" }
}

# --- 1 bis. Types : une bonne donnee dans le mauvais type peut etre ignoree.
Write-Host "`n-- Types differents de ceux de Microsoft"
$mine = @{ DWord = 'REG_DWORD'; String = 'REG_SZ'; Multi = 'REG_MULTI_SZ' }
foreach ($r in ($rows | Where-Object { $_.Type })) {
    $k = $kinds["$(Get-NormalKey $r.Path)\$("$($r.Name)".ToLowerInvariant())"]
    if ($k -and $k -ne $mine["$($r.Type)"]) { $bad++; Write-Host "  [$($r.Id)] $($r.Name) : moteur=$($mine["$($r.Type)"]) Microsoft=$k" -ForegroundColor Red }
}

# --- 2. Donnees differentes de la derniere recommandation
Write-Host "`n-- Donnees differentes de la recommandation $($versions[-1].Name)"
$have = @{}
foreach ($r in $rows) {
    $id = "$(Get-NormalKey $r.Path)\$("$($r.Name)".ToLowerInvariant())"
    $have[$id] = $true
    if (-not $last.ContainsKey($id) -or -not $r.ContainsKey('Data')) { continue }
    if (("$($r.Data)" -replace '\s', '') -eq ($last[$id] -replace '\s', '')) { continue }
    $why = $KnownDeviations[[int]$r.Id]
    if ($why) { Write-Host "  [$($r.Id)] $($r.Name) : moteur=$($r.Data) Microsoft=$($last[$id]) -- $why" -ForegroundColor DarkGray }
    else { $bad++; Write-Host "  [$($r.Id)] $($r.Name) : moteur=$($r.Data) Microsoft=$($last[$id])" -ForegroundColor Red }
}

# --- 3. Recommandations absentes du moteur (information)
$miss = @($last.Keys | Where-Object { -not $have[$_] } | Sort-Object)
$ie   = @($miss | Where-Object { $_ -match 'internet explorer|internet settings' })
Write-Host "`n-- Recommandations absentes du moteur : $($miss.Count), dont $($ie.Count) pour Internet Explorer"
if ($ShowMissing) { $miss | Where-Object { $ie -notcontains $_ } | ForEach-Object { Write-Host "  $_ = $($last[$_])" } }

Write-Host "`nA corriger : $bad"
exit $(if ($bad) { 1 } else { 0 })
