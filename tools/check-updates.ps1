# ============================================================================
#  check-updates.ps1 -- y a-t-il du nouveau chez Microsoft ?
#
#  Lit la page publique du Security Compliance Toolkit et compare la liste des
#  archives Windows 11 a celle que les regles ont deja prise en compte
#  (tools\baselines-connues.json). Il SIGNALE, et s'arrete la : il ne telecharge
#  aucune archive, ne change aucune regle, n'applique rien.
#
#  Quand il signale une nouveaute :
#    1. telecharger l'archive depuis la page officielle, l'extraire ;
#    2. tools\check-baselines.ps1 -Sources <dossier> -ShowMissing ;
#    3. completer le bloc "APPORTS MICROSOFT" de tools\engine-tail.ps1 et
#       $RulesInfo, reassembler, eprouver sur une machine virtuelle ;
#    4. ajouter l'archive a tools\baselines-connues.json.
#
#  Codes de sortie : 0 a jour ; 1 nouveaute ; 2 page illisible (on ne conclut
#  pas "a jour" d'une page qu'on n'a pas su lire).
# ============================================================================
param([string]$Url = 'https://www.microsoft.com/en-us/download/details.aspx?id=55319')
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$known = @((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'baselines-connues.json') -Raw | ConvertFrom-Json).archives)

try { $html = (Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 60).Content }
catch { Write-Host "Page illisible : $($_.Exception.Message)" -ForegroundColor Yellow; exit 2 }

$now = @([regex]::Matches($html, '"name":"(Windows 11[^"]{1,120}\.zip)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
if (-not $now.Count) {
    Write-Host "Aucune archive Windows 11 trouvee : la page a sans doute change de forme. A verifier a la main : $Url" -ForegroundColor Yellow
    exit 2
}

$new  = @($now   | Where-Object { $known -notcontains $_ })
$gone = @($known | Where-Object { $now   -notcontains $_ })
Write-Host "Archives Windows 11 publiees : $($now.Count), deja prises en compte : $($now.Count - $new.Count)"
$gone | ForEach-Object { Write-Host "  retiree   $_" -ForegroundColor DarkGray }
$new  | ForEach-Object { Write-Host "  NOUVELLE  $_" -ForegroundColor Yellow }
if ($new.Count) { Write-Host "Regles a revoir : $Url"; exit 1 }
Write-Host 'Les regles sont a jour.' -ForegroundColor Green
exit 0
