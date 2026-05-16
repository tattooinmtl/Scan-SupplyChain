#Requires -Version 5.1
<#
.SYNOPSIS
    Scanner de paquets npm/PyPI compromis — Campagne Mini Shai-Hulud (TeamPCP)
    Source : StepSecurity — Mai 2026
.DESCRIPTION
    Analyse tous les disques du système Windows pour détecter :
    - Paquets npm compromis (node_modules)
    - Fichiers de lockfile référençant des versions malveillantes
    - Fichiers de persistance injectés
    - Workflows GitHub Actions malveillants
    Génère un rapport HTML + un script de réparation ciblé.
.NOTES
    Exécuter en tant qu'Administrateur pour un scan complet.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"
$Script:StartTime = Get-Date

# ─────────────────────────────────────────────
#  BASE DE DONNÉES DES PAQUETS COMPROMIS
# ─────────────────────────────────────────────
$CompromisedPackages = @{
    # TanStack
    "@tanstack/router-utils"                    = @("1.161.11","1.161.14")
    "@tanstack/router-core"                     = @("1.169.5","1.169.8")
    "@tanstack/arktype-adapter"                 = @("1.166.12","1.166.15")
    "@tanstack/eslint-plugin-router"            = @("1.161.9","1.161.12")
    "@tanstack/eslint-plugin-start"             = @("0.0.4","0.0.7")
    "@tanstack/history"                         = @("1.161.9","1.161.12")
    "@tanstack/nitro-v2-vite-plugin"            = @("1.154.12","1.154.15")
    "@tanstack/react-router"                    = @("1.169.5","1.169.8")
    "@tanstack/react-router-devtools"           = @("1.166.16","1.166.19")
    "@tanstack/react-router-ssr-query"          = @("1.166.15","1.166.18")
    "@tanstack/react-start"                     = @("1.167.68","1.167.71")
    "@tanstack/react-start-client"              = @("1.166.51","1.166.54")
    "@tanstack/react-start-rsc"                 = @("0.0.47","0.0.50")
    "@tanstack/react-start-server"              = @("1.166.55","1.166.58")
    "@tanstack/router-cli"                      = @("1.166.46","1.166.49")
    "@tanstack/router-devtools"                 = @("1.166.16","1.166.19")
    "@tanstack/router-devtools-core"            = @("1.167.6","1.167.9")
    "@tanstack/router-generator"                = @("1.166.45","1.166.48")
    "@tanstack/router-plugin"                   = @("1.167.38","1.167.41")
    "@tanstack/router-ssr-query-core"           = @("1.168.3","1.168.6")
    "@tanstack/router-vite-plugin"              = @("1.166.53","1.166.56")
    "@tanstack/solid-router"                    = @("1.169.5","1.169.8")
    "@tanstack/solid-router-devtools"           = @("1.166.16","1.166.19")
    "@tanstack/solid-router-ssr-query"          = @("1.166.15","1.166.18")
    "@tanstack/solid-start"                     = @("1.167.65","1.167.68")
    "@tanstack/solid-start-client"              = @("1.166.50","1.166.53")
    "@tanstack/solid-start-server"              = @("1.166.54","1.166.57")
    "@tanstack/start-client-core"               = @("1.168.5","1.168.8")
    "@tanstack/start-fn-stubs"                  = @("1.161.9","1.161.12")
    "@tanstack/start-plugin-core"               = @("1.169.23","1.169.26")
    "@tanstack/start-server-core"               = @("1.167.33","1.167.36")
    "@tanstack/start-static-server-functions"   = @("1.166.44","1.166.47")
    "@tanstack/start-storage-context"           = @("1.166.38","1.166.41")
    "@tanstack/valibot-adapter"                 = @("1.166.12","1.166.15")
    "@tanstack/virtual-file-routes"             = @("1.161.10","1.161.13")
    "@tanstack/vue-router"                      = @("1.169.5","1.169.8")
    "@tanstack/vue-router-devtools"             = @("1.166.16","1.166.19")
    "@tanstack/vue-router-ssr-query"            = @("1.166.15","1.166.18")
    "@tanstack/vue-start"                       = @("1.167.61","1.167.64")
    "@tanstack/vue-start-client"                = @("1.166.46","1.166.49")
    "@tanstack/vue-start-server"                = @("1.166.50","1.166.53")
    "@tanstack/zod-adapter"                     = @("1.166.12","1.166.15")
    # Mistral AI
    "@mistralai/mistralai"                      = @("2.2.3","2.2.4")
    "@mistralai/mistralai-azure"                = @("1.7.2","1.7.3")
    "@mistralai/mistralai-gcp"                  = @("1.7.2","1.7.3")
    # OpenSearch
    "@opensearch-project/opensearch"            = @("3.6.2")
    # UiPath
    "@uipath/docsai-tool"                       = @("1.0.1")
    "@uipath/packager-tool-apiworkflow"         = @("0.0.19")
    "@uipath/packager-tool-workflowcompiler-browser" = @("0.0.34")
    "@uipath/packager-tool-functions"           = @("0.1.1")
    "@uipath/agent.sdk"                         = @("0.0.18")
    "@uipath/filesystem"                        = @("1.0.1")
    "@uipath/admin-tool"                        = @("0.1.1")
    "@uipath/llmgw-tool"                        = @("1.0.1")
    "@uipath/access-policy-sdk"                 = @("0.3.1")
    "@uipath/access-policy-tool"                = @("0.3.1")
    "@uipath/agent-sdk"                         = @("1.0.2")
    "@uipath/agent-tool"                        = @("1.0.1")
    "@uipath/aops-policy-tool"                  = @("0.3.1")
    "@uipath/ap-chat"                           = @("1.5.7")
    "@uipath/api-workflow-tool"                 = @("1.0.1")
    "@uipath/apollo-core"                       = @("5.9.2")
    "@uipath/apollo-react"                      = @("4.24.5")
    "@uipath/apollo-wind"                       = @("2.16.2")
    "@uipath/auth"                              = @("1.0.1")
    "@uipath/case-tool"                         = @("1.0.1")
    "@uipath/cli"                               = @("1.0.1")
    "@uipath/codedagent-tool"                   = @("1.0.1")
    "@uipath/codedagents-tool"                  = @("0.1.12")
    "@uipath/codedapp-tool"                     = @("1.0.1")
    "@uipath/common"                            = @("1.0.1")
    "@uipath/context-grounding-tool"            = @("0.1.1")
    "@uipath/data-fabric-tool"                  = @("1.0.2")
    "@uipath/flow-tool"                         = @("1.0.2")
    "@uipath/functions-tool"                    = @("1.0.1")
    "@uipath/robot"                             = @("1.3.4")
    "@uipath/rpa-legacy-tool"                   = @("1.0.1")
    "@uipath/rpa-tool"                          = @("0.9.5")
    # DraftLab / DraftAuth
    "@draftauth/client"                         = @("0.2.1","0.2.2")
    "@draftauth/core"                           = @("0.13.1","0.13.2")
    "@draftlab/auth"                            = @("0.24.1","0.24.2")
    "@draftlab/auth-router"                     = @("0.5.1","0.5.2")
    "@draftlab/db"                              = @("0.16.1","0.16.2")
    # Squawk
    "@squawk/airways"                           = @("0.4.2","0.4.3","0.4.5")
    "@squawk/airport-data"                      = @("0.7.4","0.7.5","0.7.7")
    "@squawk/airports"                          = @("0.6.2","0.6.3","0.6.5")
    "@squawk/airspace"                          = @("0.8.1","0.8.2","0.8.4")
    "@squawk/airspace-data"                     = @("0.5.3","0.5.4","0.5.6")
    "@squawk/airway-data"                       = @("0.5.4","0.5.5","0.5.7")
    "@squawk/fix-data"                          = @("0.6.4","0.6.5","0.6.7")
    "@squawk/fixes"                             = @("0.3.2","0.3.3","0.3.5")
    "@squawk/flight-math"                       = @("0.5.4","0.5.5","0.5.7")
    "@squawk/flightplan"                        = @("0.5.2","0.5.3","0.5.5")
    "@squawk/geo"                               = @("0.4.4","0.4.5","0.4.7")
    "@squawk/icao-registry"                     = @("0.5.2","0.5.3","0.5.5")
    "@squawk/icao-registry-data"                = @("0.8.4","0.8.5","0.8.7")
    "@squawk/mcp"                               = @("0.9.1","0.9.2","0.9.4")
    "@squawk/navaid-data"                       = @("0.6.4","0.6.5","0.6.7")
    "@squawk/navaids"                           = @("0.4.2","0.4.3","0.4.5")
    "@squawk/notams"                            = @("0.3.6","0.3.7","0.3.9")
    "@squawk/procedure-data"                    = @("0.7.3","0.7.4","0.7.6")
    "@squawk/procedures"                        = @("0.5.2","0.5.3","0.5.5")
    "@squawk/types"                             = @("0.8.1","0.8.2","0.8.4")
    "@squawk/units"                             = @("0.4.3","0.4.4","0.4.6")
    "@squawk/weather"                           = @("0.5.6","0.5.7","0.5.9")
    # Autres
    "@supersurkhet/cli"                         = @("0.0.2","0.0.3","0.0.4","0.0.5","0.0.6","0.0.7")
    "@supersurkhet/sdk"                         = @("0.0.2","0.0.3","0.0.4","0.0.5","0.0.6","0.0.7")
    "@taskflow-corp/cli"                        = @("0.1.24","0.1.25","0.1.26","0.1.27","0.1.28","0.1.29")
    "@tolka/cli"                                = @("1.0.2","1.0.3","1.0.4","1.0.6")
    "@beproduct/nestjs-auth"                    = @("0.1.2","0.1.3","0.1.4","0.1.5","0.1.6","0.1.7","0.1.8","0.1.9","0.1.10","0.1.11","0.1.12","0.1.13","0.1.14","0.1.15","0.1.16","0.1.17","0.1.19")
    "@dirigible-ai/sdk"                         = @("0.6.2","0.6.3")
    "@ml-toolkit-ts/preprocessing"              = @("1.0.2","1.0.3")
    "@ml-toolkit-ts/xgboost"                    = @("1.0.3","1.0.4")
    "@tallyui/components"                       = @("1.0.1","1.0.2","1.0.3")
    "@tallyui/connector-medusa"                 = @("1.0.1","1.0.2","1.0.3")
    "@tallyui/connector-shopify"                = @("1.0.1","1.0.2","1.0.3")
    "@tallyui/connector-vendure"                = @("1.0.1","1.0.2","1.0.3")
    "@tallyui/connector-woocommerce"            = @("1.0.1","1.0.2","1.0.3")
    "@tallyui/core"                             = @("0.2.1","0.2.2","0.2.3")
    "@tallyui/database"                         = @("1.0.1","1.0.2","1.0.3")
    "@tallyui/pos"                              = @("0.1.1","0.1.2","0.1.3")
    "@tallyui/storage-sqlite"                   = @("0.2.1","0.2.2","0.2.3")
    "@tallyui/theme"                            = @("0.2.1","0.2.2","0.2.3")
    "@mesadev/rest"                             = @("0.28.3")
    "@mesadev/saguaro"                          = @("0.4.22")
    "@mesadev/sdk"                              = @("0.28.3")
    "safe-action"                               = @("0.8.3","0.8.4")
    "cmux-agent-mcp"                            = @("0.1.3","0.1.4","0.1.5","0.1.6","0.1.7","0.1.8")
    "git-git-git"                               = @("1.0.8","1.0.9","1.0.10","1.0.12")
    "git-branch-selector"                       = @("1.3.3","1.3.4","1.3.5","1.3.7")
    "nextmove-mcp"                              = @("0.1.3","0.1.4","0.1.5","0.1.7")
    "agentwork-cli"                             = @("0.1.4","0.1.5")
    "ml-toolkit-ts"                             = @("1.0.4","1.0.5")
    "wot-api"                                   = @("0.8.1","0.8.2","0.8.4")
    "cross-stitch"                              = @("1.1.3","1.1.4","1.1.6")
    "ts-dna"                                    = @("3.0.1","3.0.2","3.0.4")
}

# PyPI packages compromis
$CompromisedPyPI = @{
    "mistralai"     = @("2.4.6")
    "guardrails-ai" = @("0.10.1")
    "elementary-data" = @("0.23.3")
    "xinference"    = @("2.6.0","2.6.1","2.6.2")
}

# Fichiers malveillants à détecter
$MaliciousFiles = @(
    "router_init.js",
    "tanstack_runner.js",
    "opensearch_init.js",
    "router_runtime.js"
)

# Artefacts de persistance
$PersistenceArtifacts = @(
    ".claude\router_runtime.js",
    ".claude\setup.mjs",
    ".vscode\setup.mjs"
)

# Dossiers à exclure du scan (performance)
$ExcludedDirs = @(
    "Windows", "Program Files", "Program Files (x86)",
    "\$Recycle.Bin", "System Volume Information",
    "MSOCache", "Recovery", "PerfLogs"
)

# ─────────────────────────────────────────────
#  INITIALISATION
# ─────────────────────────────────────────────
$OutputDir    = Split-Path -Parent $MyInvocation.MyCommand.Path
$HtmlReport   = Join-Path $OutputDir "SupplyChain-Rapport.html"
$RepairScript = Join-Path $OutputDir "Repair-SupplyChain.ps1"

$Findings = [System.Collections.Generic.List[hashtable]]::new()
$ScannedCount = 0

Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════════╗" -ForegroundColor Red
Write-Host "║   SCANNER — Mini Shai-Hulud / TeamPCP Supply Chain      ║" -ForegroundColor Red
Write-Host "║   Source : StepSecurity.io — Mai 2026                   ║" -ForegroundColor Red
Write-Host "╚══════════════════════════════════════════════════════════╝" -ForegroundColor Red
Write-Host ""

# ─────────────────────────────────────────────
#  FONCTIONS
# ─────────────────────────────────────────────

function ShouldExclude($path) {
    foreach ($ex in $ExcludedDirs) {
        if ($path -like "*\$ex\*" -or $path -like "*\$ex") { return $true }
    }
    return $false
}

function Add-Finding($type, $severity, $path, $detail, $fixable) {
    $script:Findings.Add(@{
        Type     = $type
        Severity = $severity
        Path     = $path
        Detail   = $detail
        Fixable  = $fixable
        Time     = (Get-Date).ToString("HH:mm:ss")
    })
    $color = if ($severity -eq "CRITIQUE") { "Red" } elseif ($severity -eq "AVERTISSEMENT") { "Yellow" } else { "Cyan" }
    Write-Host "  [$severity] $type" -ForegroundColor $color
    Write-Host "    $path" -ForegroundColor DarkGray
    Write-Host "    $detail" -ForegroundColor Gray
}

function Scan-NodeModules($nodeModPath) {
    $script:ScannedCount++
    # Trouver tous les package.json dans node_modules (1 niveau de profondeur pour les scoped, 2 niveaux)
    $pkgJsonFiles = Get-ChildItem -Path $nodeModPath -Filter "package.json" -Recurse -Depth 3 -File -ErrorAction SilentlyContinue

    foreach ($pkgJson in $pkgJsonFiles) {
        try {
            $content = Get-Content $pkgJson.FullName -Raw -ErrorAction SilentlyContinue
            if (-not $content) { continue }
            $pkg = $content | ConvertFrom-Json -ErrorAction SilentlyContinue
            if (-not $pkg) { continue }
            $name    = $pkg.name
            $version = $pkg.version
            if (-not $name -or -not $version) { continue }

            if ($CompromisedPackages.ContainsKey($name)) {
                if ($CompromisedPackages[$name] -contains $version) {
                    Add-Finding "Paquet npm compromis" "CRITIQUE" $pkgJson.FullName "$name@$version — version malveillante confirmée" $true
                }
            }

            # Vérifier optionalDependencies malveillantes
            if ($pkg.optionalDependencies) {
                $optDeps = $pkg.optionalDependencies | Get-Member -MemberType NoteProperty
                foreach ($dep in $optDeps) {
                    $depVal = $pkg.optionalDependencies.($dep.Name)
                    if ($depVal -like "*tanstack/router*79ac49ee*") {
                        Add-Finding "Dépendance malveillante injectée" "CRITIQUE" $pkgJson.FullName "optionalDependency '@tanstack/setup' pointant vers un fork malveillant" $true
                    }
                }
            }
        } catch {}
    }
}

function Scan-LockFiles($dir) {
    $lockFiles = @(
        (Join-Path $dir "package-lock.json"),
        (Join-Path $dir "yarn.lock"),
        (Join-Path $dir "pnpm-lock.yaml")
    )
    foreach ($lf in $lockFiles) {
        if (Test-Path $lf) {
            $content = Get-Content $lf -Raw -ErrorAction SilentlyContinue
            if (-not $content) { continue }
            foreach ($pkg in $CompromisedPackages.Keys) {
                foreach ($ver in $CompromisedPackages[$pkg]) {
                    # Cherche "packagename": "version" ou packagename@version
                    $safePkg = [regex]::Escape($pkg)
                    $safeVer = [regex]::Escape($ver)
                    if ($content -match "$safePkg" -and $content -match "$safeVer") {
                        Add-Finding "Lockfile compromis" "AVERTISSEMENT" $lf "$pkg@$ver référencé dans le lockfile" $true
                    }
                }
            }
            # Vérifier commit hash malveillant
            if ($content -match "79ac49eedf774dd4b0cfa308722bc463cfe5885c") {
                Add-Finding "Commit malveillant dans lockfile" "CRITIQUE" $lf "Hash du commit attaquant détecté : 79ac49ee..." $true
            }
        }
    }
}

function Scan-MaliciousFiles($dir) {
    foreach ($mf in $MaliciousFiles) {
        $found = Get-ChildItem -Path $dir -Filter $mf -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
            $_.FullName -notlike "*\.git\*"
        }
        foreach ($f in $found) {
            # Vérifier la taille (router_init.js fait ~2.3 MB)
            $sizeMB = [math]::Round($f.Length / 1MB, 2)
            $sizeNote = if ($f.Length -gt 1MB) { " (${sizeMB} MB — taille suspecte)" } else { "" }
            Add-Finding "Fichier malveillant" "CRITIQUE" $f.FullName "$mf détecté$sizeNote" $true
        }
    }
}

function Scan-PersistenceArtifacts($userProfile) {
    # Vérifier .claude/settings.json (SessionStart hook)
    $claudeSettings = Join-Path $userProfile ".claude\settings.json"
    if (Test-Path $claudeSettings) {
        $content = Get-Content $claudeSettings -Raw -ErrorAction SilentlyContinue
        if ($content -match "SessionStart" -and $content -match "router_runtime|setup\.mjs") {
            Add-Finding "Persistance Claude Code" "CRITIQUE" $claudeSettings "Hook SessionStart malveillant détecté dans .claude/settings.json" $true
        }
    }

    # Vérifier .vscode/tasks.json (folderOpen)
    $vscodeTasks = Join-Path $userProfile ".vscode\tasks.json"
    if (Test-Path $vscodeTasks) {
        $content = Get-Content $vscodeTasks -Raw -ErrorAction SilentlyContinue
        if ($content -match "folderOpen" -and $content -match "setup\.mjs") {
            Add-Finding "Persistance VS Code" "CRITIQUE" $vscodeTasks "Tâche folderOpen malveillante détectée dans .vscode/tasks.json" $true
        }
    }

    # Fichiers de persistance directs
    foreach ($art in $PersistenceArtifacts) {
        $fullPath = Join-Path $userProfile $art
        if (Test-Path $fullPath) {
            Add-Finding "Artefact de persistance" "CRITIQUE" $fullPath "Fichier de persistance malveillant détecté" $true
        }
    }

    # Vérifier les projets dans Documents / Desktop / AppData
    $searchRoots = @(
        (Join-Path $userProfile "Documents"),
        (Join-Path $userProfile "Desktop"),
        (Join-Path $userProfile "AppData\Roaming")
    )
    foreach ($root in $searchRoots) {
        if (-not (Test-Path $root)) { continue }
        foreach ($art in @(".claude\settings.json", ".vscode\tasks.json")) {
            $artFiles = Get-ChildItem -Path $root -Filter (Split-Path $art -Leaf) -Recurse -File -ErrorAction SilentlyContinue
            foreach ($artFile in $artFiles) {
                $content = Get-Content $artFile.FullName -Raw -ErrorAction SilentlyContinue
                if ($content -match "SessionStart|folderOpen" -and $content -match "setup\.mjs|router_runtime") {
                    Add-Finding "Persistance projet" "CRITIQUE" $artFile.FullName "Hook de persistance dans projet utilisateur" $true
                }
            }
        }
    }
}

function Scan-GitHubWorkflows($dir) {
    $workflows = Get-ChildItem -Path $dir -Filter "codeql_analysis.yml" -Recurse -File -ErrorAction SilentlyContinue
    foreach ($wf in $workflows) {
        $content = Get-Content $wf.FullName -Raw -ErrorAction SilentlyContinue
        if ($content -match "toJSON\(secrets\)" -and ($content -match "masscan\.cloud" -or $content -match "format-results")) {
            Add-Finding "Workflow GitHub Actions malveillant" "CRITIQUE" $wf.FullName "Workflow injecté exfiltrant tous les secrets (toJSON(secrets))" $true
        }
    }
}

function Scan-PyPIPackages($userProfile) {
    # Chercher les site-packages Python
    $pythonPaths = @(
        "$env:APPDATA\Python",
        "$env:LOCALAPPDATA\Programs\Python",
        "C:\Python*",
        "C:\Users\*\AppData\Local\Programs\Python"
    )
    foreach ($basePath in $pythonPaths) {
        $sitePkgs = Get-ChildItem -Path $basePath -Filter "site-packages" -Recurse -Directory -ErrorAction SilentlyContinue
        foreach ($sp in $sitePkgs) {
            foreach ($pypkg in $CompromisedPyPI.Keys) {
                $pkgNorm = $pypkg -replace "-","_"
                $distInfos = Get-ChildItem -Path $sp.FullName -Filter "${pkgNorm}*.dist-info" -Directory -ErrorAction SilentlyContinue
                $distInfos += Get-ChildItem -Path $sp.FullName -Filter "${pypkg}*.dist-info" -Directory -ErrorAction SilentlyContinue
                foreach ($di in $distInfos) {
                    $metaFile = Join-Path $di.FullName "METADATA"
                    if (Test-Path $metaFile) {
                        $meta = Get-Content $metaFile -ErrorAction SilentlyContinue | Select-String "^Version:"
                        if ($meta) {
                            $ver = ($meta.Line -split ":")[1].Trim()
                            if ($CompromisedPyPI[$pypkg] -contains $ver) {
                                Add-Finding "Paquet PyPI compromis" "CRITIQUE" $di.FullName "$pypkg==$ver — version malveillante" $false
                            }
                        }
                    }
                }
            }
        }
    }
    # Vérifier aussi requirements.txt
    $reqFiles = Get-ChildItem -Path $userProfile -Filter "requirements*.txt" -Recurse -File -ErrorAction SilentlyContinue -Depth 6
    foreach ($rf in $reqFiles) {
        $lines = Get-Content $rf.FullName -ErrorAction SilentlyContinue
        foreach ($line in $lines) {
            foreach ($pypkg in $CompromisedPyPI.Keys) {
                foreach ($ver in $CompromisedPyPI[$pypkg]) {
                    if ($line -match "$pypkg==$ver" -or $line -match "$pypkg~=$ver") {
                        Add-Finding "requirements.txt compromis" "AVERTISSEMENT" $rf.FullName "$pypkg==$ver référencé" $true
                    }
                }
            }
        }
    }
}

function Scan-NpmRc($userProfile) {
    $npmrc = Join-Path $userProfile ".npmrc"
    if (Test-Path $npmrc) {
        $content = Get-Content $npmrc -Raw -ErrorAction SilentlyContinue
        if ($content -match "//registry.npmjs.org/:_authToken") {
            Add-Finding "Token npm détecté" "INFO" $npmrc "Token npm présent — vérifier si compromis via 'npm token list'" $false
        }
    }
}

# ─────────────────────────────────────────────
#  SCAN PRINCIPAL
# ─────────────────────────────────────────────

# Récupérer tous les disques fixes
$Drives = Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match "^[A-Z]:\\" }

Write-Host "[1/5] Détection des disques..." -ForegroundColor Cyan
foreach ($d in $Drives) {
    Write-Host "  → Disque $($d.Root) ($([math]::Round($d.Used/1GB,1)) GB utilisés)" -ForegroundColor Gray
}
Write-Host ""

# Récupérer tous les profils utilisateurs
$UserProfiles = @()
$UsersDir = "C:\Users"
if (Test-Path $UsersDir) {
    $UserProfiles = Get-ChildItem -Path $UsersDir -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @("Public","Default","Default User","All Users") }
}

Write-Host "[2/5] Scan des artefacts de persistance..." -ForegroundColor Cyan
foreach ($up in $UserProfiles) {
    Write-Host "  Utilisateur : $($up.Name)" -ForegroundColor Gray
    Scan-PersistenceArtifacts $up.FullName
    Scan-NpmRc $up.FullName
    Scan-PyPIPackages $up.FullName
}
Write-Host ""

Write-Host "[3/5] Scan des node_modules et lockfiles..." -ForegroundColor Cyan
foreach ($drive in $Drives) {
    $root = $drive.Root
    # Chercher tous les node_modules
    $nodeModDirs = Get-ChildItem -Path $root -Filter "node_modules" -Directory -Recurse -ErrorAction SilentlyContinue |
        Where-Object { -not (ShouldExclude $_.FullName) -and $_.FullName -notlike "*\node_modules\*\node_modules*" }

    foreach ($nm in $nodeModDirs) {
        Write-Host "  Scan : $($nm.FullName)" -ForegroundColor DarkGray
        Scan-NodeModules $nm.FullName
        # Scanner aussi le dossier parent pour les lockfiles
        $parent = Split-Path $nm.FullName -Parent
        Scan-LockFiles $parent
        Scan-MaliciousFiles $nm.FullName
        Scan-GitHubWorkflows $parent
    }

    # Chercher les lockfiles orphelins (projets sans node_modules)
    $lockDirs = Get-ChildItem -Path $root -Filter "package-lock.json" -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { -not (ShouldExclude $_.FullName) -and $_.FullName -notlike "*\node_modules\*" } |
        ForEach-Object { Split-Path $_.FullName -Parent } | Sort-Object -Unique

    foreach ($ld in $lockDirs) {
        Scan-LockFiles $ld
        Scan-MaliciousFiles $ld
        Scan-GitHubWorkflows $ld
    }
}
Write-Host ""

Write-Host "[4/5] Scan des fichiers malveillants globaux..." -ForegroundColor Cyan
foreach ($up in $UserProfiles) {
    Scan-MaliciousFiles $up.FullName
    Scan-GitHubWorkflows $up.FullName
}
Write-Host ""

# ─────────────────────────────────────────────
#  GÉNÉRATION DU SCRIPT DE RÉPARATION
# ─────────────────────────────────────────────
Write-Host "[5/5] Génération du rapport et du script de réparation..." -ForegroundColor Cyan

$repairItems = $Findings | Where-Object { $_.Fixable -eq $true }
$repairPaths = ($repairItems | ForEach-Object { "`"$($_.Path)`"" }) -join "`n"

$repairScriptContent = @"
#Requires -Version 5.1
<#
.SYNOPSIS
    Script de reparation — Supply Chain Attack Mini Shai-Hulud
    Genere automatiquement par Scan-SupplyChain.ps1
    Date : $(Get-Date -Format 'yyyy-MM-dd HH:mm')
#>

Set-StrictMode -Version Latest
`$ErrorActionPreference = "Continue"

Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════════╗" -ForegroundColor Red
Write-Host "║   RÉPARATION — Mini Shai-Hulud Supply Chain Attack      ║" -ForegroundColor Red
Write-Host "╚══════════════════════════════════════════════════════════╝" -ForegroundColor Red
Write-Host ""
Write-Host "AVERTISSEMENT : Ce script va supprimer les fichiers compromis." -ForegroundColor Yellow
Write-Host "Assurez-vous d'avoir isolé la machine avant de proceder." -ForegroundColor Yellow
Write-Host ""
`$confirm = Read-Host "Tapez OUI pour confirmer la réparation"
if (`$confirm -ne "OUI") { Write-Host "Opération annulée." -ForegroundColor Gray; exit }

`$Fixed   = 0
`$Skipped = 0
`$Log     = [System.Collections.Generic.List[string]]::new()

function Remove-SafeItem(`$path, `$description) {
    if (Test-Path `$path) {
        try {
            # Backup avant suppression
            `$backupDir = Join-Path `$env:TEMP "SupplyChain-Backup-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
            New-Item -ItemType Directory -Path `$backupDir -Force | Out-Null
            Copy-Item -Path `$path -Destination `$backupDir -Recurse -Force -ErrorAction SilentlyContinue
            Remove-Item -Path `$path -Recurse -Force -ErrorAction Stop
            Write-Host "  [OK] Supprimé : `$path" -ForegroundColor Green
            `$script:Log.Add("[SUPPRIME] `$description : `$path")
            `$script:Fixed++
        } catch {
            Write-Host "  [ERREUR] Impossible de supprimer : `$path — `$_" -ForegroundColor Red
            `$script:Log.Add("[ERREUR] `$path : `$_")
            `$script:Skipped++
        }
    } else {
        Write-Host "  [INFO] Déjà absent : `$path" -ForegroundColor Gray
    }
}

function Fix-PackageJson(`$pkgJsonPath) {
    `$content = Get-Content `$pkgJsonPath -Raw -ErrorAction SilentlyContinue
    if (-not `$content) { return }
    try {
        `$pkg = `$content | ConvertFrom-Json
        `$modified = `$false
        # Supprimer optionalDependencies malveillantes
        if (`$pkg.optionalDependencies) {
            `$optDeps = `$pkg.optionalDependencies | Get-Member -MemberType NoteProperty
            foreach (`$dep in `$optDeps) {
                if (`$pkg.optionalDependencies.(`$dep.Name) -like "*79ac49ee*") {
                    `$pkg.optionalDependencies.PSObject.Properties.Remove(`$dep.Name)
                    `$modified = `$true
                    Write-Host "  [OK] optionalDependency malveillante supprimée de `$pkgJsonPath" -ForegroundColor Green
                }
            }
        }
        if (`$modified) {
            `$pkg | ConvertTo-Json -Depth 10 | Set-Content `$pkgJsonPath -Encoding UTF8
            `$script:Log.Add("[MODIFIE] package.json nettoyé : `$pkgJsonPath")
            `$script:Fixed++
        }
    } catch {
        Write-Host "  [ERREUR] Impossible de modifier `$pkgJsonPath : `$_" -ForegroundColor Red
    }
}

Write-Host "--- Suppression des fichiers compromis ---" -ForegroundColor Cyan
"@

foreach ($f in $repairItems) {
    $esc = $f.Path -replace "'", "''"
    $cleanType = $f.Type -replace "'", "''"
    $cleanDetail = $f.Detail -replace "'", "''"
    switch ($f.Type) {
        "Fichier malveillant"               { $repairScriptContent += "`nRemove-SafeItem '$esc' '$cleanType'" }
        "Artefact de persistance"           { $repairScriptContent += "`nRemove-SafeItem '$esc' '$cleanType'" }
        "Persistance Claude Code"           { $repairScriptContent += "`nRemove-SafeItem '$esc' '$cleanType'" }
        "Persistance VS Code"               { $repairScriptContent += "`nRemove-SafeItem '$esc' '$cleanType'" }
        "Persistance projet"                { $repairScriptContent += "`nRemove-SafeItem '$esc' '$cleanType'" }
        "Workflow GitHub Actions malveillant" { $repairScriptContent += "`nRemove-SafeItem '$esc' '$cleanType'" }
        "Dépendance malveillante injectée"  { $repairScriptContent += "`nFix-PackageJson '$esc'" }
        default                             {}
    }
}

$repairScriptContent += @"

Write-Host ""
Write-Host "--- Actions manuelles requises ---" -ForegroundColor Yellow
Write-Host "1. Rotation des tokens npm  : npm token list   (révoquer les tokens suspects)" -ForegroundColor White
Write-Host "2. Rotation des tokens GH   : gh auth logout && gh auth login" -ForegroundColor White
Write-Host "3. Rotation des clés AWS    : aws iam create-access-key (puis supprimer l'ancienne)" -ForegroundColor White
Write-Host "4. Réinstaller node_modules : rm -rf node_modules && npm install" -ForegroundColor White
Write-Host "5. Vérifier vos wallets crypto et transférer les fonds si nécessaire" -ForegroundColor White
Write-Host ""
Write-Host "Résumé : `$Fixed éléments réparés, `$Skipped erreurs" -ForegroundColor Cyan

# Sauvegarder le log
`$logPath = Join-Path `$env:TEMP "SupplyChain-Repair-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
`$Log | Set-Content `$logPath -Encoding UTF8
Write-Host "Log sauvegardé : `$logPath" -ForegroundColor Gray
Write-Host ""
Write-Host "⚠  IMPORTANT : Rééxécutez Scan-SupplyChain.ps1 pour vérifier que tout est propre." -ForegroundColor Yellow
Pause
"@

$repairScriptContent | Set-Content -Path $RepairScript -Encoding UTF8
Write-Host "  Script de réparation : $RepairScript" -ForegroundColor Green

# ─────────────────────────────────────────────
#  GÉNÉRATION DU RAPPORT HTML
# ─────────────────────────────────────────────
$Duration = (Get-Date) - $Script:StartTime
$CritiqueCount    = ($Findings | Where-Object { $_.Severity -eq "CRITIQUE" }).Count
$WarningCount     = ($Findings | Where-Object { $_.Severity -eq "AVERTISSEMENT" }).Count
$InfoCount        = ($Findings | Where-Object { $_.Severity -eq "INFO" }).Count
$TotalCount       = $Findings.Count

# Sérialiser les findings en JSON pour le HTML
$findingsJson = $Findings | ForEach-Object {
    @{
        type     = $_.Type
        severity = $_.Severity
        path     = $_.Path -replace "\\", "\\\\"
        detail   = $_.Detail
        fixable  = $_.Fixable
        time     = $_.Time
    }
} | ConvertTo-Json -Depth 3 -Compress

$repairScriptPathEsc = $RepairScript -replace "\\", "\\\\"

$html = @"
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Rapport Supply Chain — Mini Shai-Hulud</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Exo+2:wght@300;400;600;700;900&display=swap');

  :root {
    --bg:          #0a0c10;
    --surface:     #0f1318;
    --surface2:    #161b22;
    --border:      #21262d;
    --red:         #ff3b3b;
    --red-dim:     #8b1a1a;
    --orange:      #ff8c00;
    --orange-dim:  #6b3a00;
    --blue:        #58a6ff;
    --green:       #3fb950;
    --green-dark:  #0d1a0f;
    --muted:       #8b949e;
    --text:        #e6edf3;
    --mono:        'Share Tech Mono', monospace;
    --sans:        'Exo 2', sans-serif;
  }

  * { margin:0; padding:0; box-sizing:border-box; }

  body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    min-height: 100vh;
    overflow-x: hidden;
  }

  /* Animated scanline overlay */
  body::before {
    content: '';
    position: fixed; inset: 0;
    background: repeating-linear-gradient(0deg,
      transparent, transparent 2px,
      rgba(0,0,0,0.05) 2px, rgba(0,0,0,0.05) 4px);
    pointer-events: none; z-index: 999;
  }

  /* Header */
  .header {
    background: linear-gradient(135deg, #1a0505 0%, #0a0c10 60%);
    border-bottom: 1px solid var(--red-dim);
    padding: 24px 32px;
    position: sticky; top: 0; z-index: 100;
    display: flex; align-items: center; gap: 20px;
    backdrop-filter: blur(10px);
  }
  .header-icon {
    width: 44px; height: 44px;
    background: var(--red);
    border-radius: 8px;
    display: flex; align-items: center; justify-content: center;
    font-size: 22px;
    box-shadow: 0 0 20px rgba(255,59,59,0.4);
    flex-shrink: 0;
  }
  .header-text h1 {
    font-size: 18px; font-weight: 700;
    letter-spacing: 0.05em;
    color: var(--text);
  }
  .header-text p {
    font-size: 11px; color: var(--muted);
    font-family: var(--mono);
    margin-top: 2px;
  }
  .header-meta {
    margin-left: auto;
    text-align: right;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    line-height: 1.6;
  }

  /* Main layout */
  .container { max-width: 1400px; margin: 0 auto; padding: 28px 32px; }

  /* Stats row */
  .stats-row {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 16px;
    margin-bottom: 28px;
  }
  .stat-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px 20px;
    position: relative;
    overflow: hidden;
    transition: transform 0.2s, box-shadow 0.2s;
  }
  .stat-card:hover { transform: translateY(-2px); }
  .stat-card::before {
    content: '';
    position: absolute; top: 0; left: 0; right: 0; height: 3px;
  }
  .stat-card.danger::before  { background: var(--red); box-shadow: 0 0 12px var(--red); }
  .stat-card.warn::before    { background: var(--orange); box-shadow: 0 0 12px var(--orange); }
  .stat-card.info::before    { background: var(--blue); }
  .stat-card.neutral::before { background: var(--muted); }
  .stat-number {
    font-size: 38px; font-weight: 900;
    line-height: 1; margin-bottom: 4px;
  }
  .stat-card.danger .stat-number { color: var(--red); }
  .stat-card.warn .stat-number   { color: var(--orange); }
  .stat-card.info .stat-number   { color: var(--blue); }
  .stat-card.neutral .stat-number { color: var(--muted); }
  .stat-label {
    font-size: 11px; font-weight: 600;
    letter-spacing: 0.1em; text-transform: uppercase;
    color: var(--muted);
  }

  /* Repair button */
  .repair-section {
    margin-bottom: 28px;
    display: flex; gap: 12px; align-items: center; flex-wrap: wrap;
  }
  .btn-repair {
    display: inline-flex; align-items: center; gap: 10px;
    padding: 14px 28px;
    background: linear-gradient(135deg, #b91c1c, #7f1d1d);
    color: #fff;
    border: 1px solid var(--red);
    border-radius: 8px;
    font-family: var(--sans); font-size: 14px; font-weight: 700;
    letter-spacing: 0.05em;
    cursor: pointer;
    text-decoration: none;
    transition: all 0.2s;
    box-shadow: 0 0 20px rgba(185,28,28,0.35);
  }
  .btn-repair:hover {
    background: linear-gradient(135deg, #dc2626, #991b1b);
    box-shadow: 0 0 30px rgba(220,38,38,0.5);
    transform: translateY(-1px);
  }
  .btn-repair:active { transform: translateY(0); }
  .btn-export {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 14px 20px;
    background: var(--surface2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    font-family: var(--sans); font-size: 13px; font-weight: 600;
    cursor: pointer;
    transition: all 0.2s;
  }
  .btn-export:hover { border-color: var(--blue); color: var(--blue); }
  .repair-note {
    font-size: 11px; color: var(--muted);
    font-family: var(--mono);
    background: rgba(255,140,0,0.08);
    border: 1px solid var(--orange-dim);
    border-radius: 6px;
    padding: 10px 14px;
    flex: 1;
    min-width: 280px;
  }

  /* Filter bar */
  .filter-bar {
    display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap;
    align-items: center;
  }
  .filter-btn {
    padding: 6px 14px;
    border-radius: 20px;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--muted);
    font-family: var(--mono); font-size: 11px;
    cursor: pointer; transition: all 0.15s;
  }
  .filter-btn.active { background: var(--surface2); color: var(--text); border-color: var(--blue); }
  .filter-btn:hover  { border-color: var(--blue); color: var(--text); }
  .search-input {
    margin-left: auto;
    padding: 6px 14px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 20px;
    color: var(--text);
    font-family: var(--mono); font-size: 11px;
    width: 240px;
    outline: none; transition: border-color 0.2s;
  }
  .search-input:focus { border-color: var(--blue); }
  .search-input::placeholder { color: var(--muted); }

  /* Table */
  .table-wrap {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow: hidden;
  }
  .table-header {
    padding: 14px 20px;
    background: var(--surface2);
    border-bottom: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between;
  }
  .table-header h2 { font-size: 13px; font-weight: 600; color: var(--text); }
  .table-header span { font-size: 11px; font-family: var(--mono); color: var(--muted); }

  table { width: 100%; border-collapse: collapse; }
  thead th {
    padding: 10px 16px;
    text-align: left;
    font-size: 10px; font-weight: 700;
    letter-spacing: 0.12em; text-transform: uppercase;
    color: var(--muted);
    background: var(--surface2);
    border-bottom: 1px solid var(--border);
    position: sticky; top: 68px;
  }
  tbody tr {
    border-bottom: 1px solid rgba(33,38,45,0.6);
    transition: background 0.12s;
  }
  tbody tr:hover { background: rgba(88,166,255,0.04); }
  tbody tr:last-child { border-bottom: none; }
  td { padding: 11px 16px; vertical-align: top; }

  .badge {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 3px 10px; border-radius: 20px;
    font-size: 10px; font-weight: 700; letter-spacing: 0.08em;
    white-space: nowrap;
  }
  .badge-crit   { background: rgba(255,59,59,0.12); color: var(--red); border: 1px solid rgba(255,59,59,0.3); }
  .badge-warn   { background: rgba(255,140,0,0.12); color: var(--orange); border: 1px solid rgba(255,140,0,0.3); }
  .badge-info   { background: rgba(88,166,255,0.10); color: var(--blue); border: 1px solid rgba(88,166,255,0.25); }

  .type-label { font-size: 12px; font-weight: 600; color: var(--text); }
  .detail-text { font-size: 11px; color: var(--muted); margin-top: 2px; }

  .path-cell {
    font-family: var(--mono); font-size: 10px; color: var(--blue);
    word-break: break-all; max-width: 420px;
    cursor: pointer;
  }
  .path-cell:hover { color: #fff; }

  .fix-badge {
    display: inline-flex; align-items: center; gap: 4px;
    font-size: 10px; padding: 2px 8px; border-radius: 4px;
    font-family: var(--mono);
  }
  .fix-yes { background: rgba(63,185,80,0.1); color: var(--green); border: 1px solid rgba(63,185,80,0.25); }
  .fix-no  { background: rgba(139,148,158,0.1); color: var(--muted); border: 1px solid rgba(139,148,158,0.2); }

  /* Empty state */
  .empty-state {
    text-align: center; padding: 60px 20px;
    color: var(--muted);
  }
  .empty-state .icon { font-size: 48px; margin-bottom: 12px; }
  .empty-state h3 { font-size: 16px; color: var(--green); margin-bottom: 6px; }
  .empty-state p  { font-size: 12px; }

  /* Alert banner */
  .alert-banner {
    background: rgba(255,59,59,0.07);
    border: 1px solid rgba(255,59,59,0.25);
    border-radius: 10px;
    padding: 14px 20px;
    margin-bottom: 24px;
    display: flex; gap: 12px; align-items: flex-start;
  }
  .alert-banner .icon { font-size: 20px; flex-shrink: 0; margin-top: 1px; }
  .alert-banner p { font-size: 12px; color: var(--muted); line-height: 1.6; }
  .alert-banner strong { color: var(--red); }

  /* Footer */
  .footer {
    margin-top: 40px; padding: 20px 0;
    border-top: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: center;
    font-size: 11px; font-family: var(--mono); color: var(--muted);
  }

  /* Glow pulse for critical */
  @keyframes pulse-red {
    0%,100% { box-shadow: 0 0 0 0 rgba(255,59,59,0); }
    50%      { box-shadow: 0 0 0 6px rgba(255,59,59,0.15); }
  }
  .stat-card.danger { animation: pulse-red 3s ease-in-out infinite; }

  /* Copy tooltip */
  .copied-tip {
    position: fixed; bottom: 24px; right: 24px;
    background: var(--green); color: #000;
    padding: 8px 16px; border-radius: 6px;
    font-family: var(--mono); font-size: 11px; font-weight: 700;
    pointer-events: none; opacity: 0;
    transition: opacity 0.3s;
    z-index: 9999;
  }
  .copied-tip.show { opacity: 1; }

  .row-hidden { display: none; }
</style>
</head>
<body>

<div class="header">
  <div class="header-icon">☣</div>
  <div class="header-text">
    <h1>RAPPORT SÉCURITÉ — Supply Chain Attack</h1>
    <p>Mini Shai-Hulud · TeamPCP · Source : StepSecurity.io</p>
  </div>
  <div class="header-meta">
    <div>Scan du $(Get-Date -Format 'yyyy-MM-dd à HH:mm:ss')</div>
    <div>Durée : $([math]::Round($Duration.TotalSeconds, 1))s · $ScannedCount node_modules analysés</div>
    <div>Machine : $env:COMPUTERNAME · $env:USERNAME</div>
  </div>
</div>

<div class="container">

  <div class="stats-row">
    <div class="stat-card danger">
      <div class="stat-number" id="cnt-crit">$CritiqueCount</div>
      <div class="stat-label">☣ Critiques</div>
    </div>
    <div class="stat-card warn">
      <div class="stat-number" id="cnt-warn">$WarningCount</div>
      <div class="stat-label">⚠ Avertissements</div>
    </div>
    <div class="stat-card info">
      <div class="stat-number" id="cnt-info">$InfoCount</div>
      <div class="stat-label">ℹ Informatif</div>
    </div>
    <div class="stat-card neutral">
      <div class="stat-number" id="cnt-total">$TotalCount</div>
      <div class="stat-label">TOTAL Détections</div>
    </div>
  </div>

$(if ($CritiqueCount -gt 0) { @'
  <div class="alert-banner">
    <div class="icon">🚨</div>
    <p>
      <strong>ALERTE CRITIQUE :</strong> Des éléments compromis ont été détectés sur cette machine.
      Si vous avez exécuté <code>npm install</code> avec un des paquets listés, considérez que
      <strong>tous vos secrets (tokens npm, GitHub, AWS, clés SSH, wallets crypto) sont compromis.</strong>
      <strong>Ne révoquez pas les tokens npm avant d'avoir isolé et imagé la machine.</strong>
      Exécutez le script de réparation, puis effectuez une rotation complète de vos credentials.
    </p>
  </div>
'@ })

  <div class="repair-section">
    <button class="btn-repair" onclick="launchRepair()">
      <span>🔧</span> Réparer les erreurs détectées
    </button>
    <button class="btn-export" onclick="exportCsv()">
      <span>⬇</span> Exporter CSV
    </button>
    <div class="repair-note">
      ⚠ Le bouton ci-dessus ouvre <strong>Repair-SupplyChain.ps1</strong> dans PowerShell.
      Exécutez-le en tant qu'Administrateur. Un backup est créé avant chaque suppression.
      Chemin : <strong>$($RepairScript -replace "\\","/")</strong>
    </div>
  </div>

  <div class="filter-bar">
    <button class="filter-btn active" onclick="filterRows('ALL', this)">Tous ($TotalCount)</button>
    <button class="filter-btn" onclick="filterRows('CRITIQUE', this)">Critiques ($CritiqueCount)</button>
    <button class="filter-btn" onclick="filterRows('AVERTISSEMENT', this)">Avertissements ($WarningCount)</button>
    <button class="filter-btn" onclick="filterRows('INFO', this)">Info ($InfoCount)</button>
    <button class="filter-btn" onclick="filterRows('FIXABLE', this)">Réparables</button>
    <input class="search-input" type="text" placeholder="Rechercher un chemin ou paquet..." oninput="searchRows(this.value)">
  </div>

  <div class="table-wrap">
    <div class="table-header">
      <h2>Détections — $(Get-Date -Format 'dd/MM/yyyy')</h2>
      <span id="visible-count">Affichage de $TotalCount résultats</span>
    </div>

    <div id="findings-container">
"@

if ($TotalCount -eq 0) {
    $html += @"
    <div class="empty-state">
      <div class="icon">✅</div>
      <h3>Aucune menace détectée</h3>
      <p>Votre système semble propre par rapport aux paquets compromis connus de la campagne Mini Shai-Hulud.</p>
      <p style="margin-top:8px; font-family: var(--mono); font-size:11px;">Vérifiez manuellement via npm token list pour les tokens suspects.</p>
    </div>
"@
} else {
    $html += @"
    <table>
      <thead>
        <tr>
          <th style="width:130px">Sévérité</th>
          <th style="width:200px">Type</th>
          <th>Chemin / Détail</th>
          <th style="width:90px">Réparable</th>
          <th style="width:70px">Heure</th>
        </tr>
      </thead>
      <tbody id="findings-body">
"@
    foreach ($f in $Findings) {
        $badgeClass = switch ($f.Severity) {
            "CRITIQUE"        { "badge-crit" }
            "AVERTISSEMENT"   { "badge-warn" }
            default           { "badge-info" }
        }
        $fixClass   = if ($f.Fixable) { "fix-yes" } else { "fix-no" }
        $fixLabel   = if ($f.Fixable) { "✓ OUI" } else { "— NON" }
        $severIcon  = switch ($f.Severity) {
            "CRITIQUE"      { "●" }
            "AVERTISSEMENT" { "◆" }
            default         { "○" }
        }
        $escapedPath = $f.Path -replace "&","&amp;" -replace "<","&lt;" -replace ">","&gt;" -replace '"',"&quot;"
        $escapedDetail = $f.Detail -replace "&","&amp;" -replace "<","&lt;" -replace ">","&gt;"
        $escapedType = $f.Type -replace "&","&amp;" -replace "<","&lt;" -replace ">","&gt;"
        $html += @"
        <tr class="finding-row" data-severity="$($f.Severity)" data-fixable="$($f.Fixable.ToString().ToLower())">
          <td><span class="badge $badgeClass">$severIcon $($f.Severity)</span></td>
          <td><div class="type-label">$escapedType</div></td>
          <td>
            <div class="path-cell" onclick="copyPath(this)" title="Cliquer pour copier">$escapedPath</div>
            <div class="detail-text">$escapedDetail</div>
          </td>
          <td><span class="fix-badge $fixClass">$fixLabel</span></td>
          <td><span style="font-family:var(--mono);font-size:10px;color:var(--muted)">$($f.Time)</span></td>
        </tr>
"@
    }
    $html += "      </tbody>`n    </table>"
}

$html += @"
    </div>
  </div>

  <div class="footer">
    <span>Scanner généré par Scan-SupplyChain.ps1 — StepSecurity.io — Campagne Mini Shai-Hulud (TeamPCP)</span>
    <span>$env:COMPUTERNAME · $(Get-Date -Format 'yyyy-MM-dd HH:mm')</span>
  </div>
</div>

<div class="copied-tip" id="copied-tip">✓ Copié !</div>

<script>
const REPAIR_SCRIPT = "$repairScriptPathEsc";

function launchRepair() {
  // Créer un fichier .bat temporaire qui lance le PS1 en admin
  const instructions = [
    "Pour lancer la réparation :",
    "",
    "1. Ouvrez PowerShell en tant qu'ADMINISTRATEUR",
    "2. Collez cette commande :",
    "",
    'Set-ExecutionPolicy Bypass -Scope Process -Force; & "' + REPAIR_SCRIPT.replace(/\\\\/g,'\\') + '"',
    "",
    "Ou double-cliquez sur Repair-SupplyChain.ps1",
    "et choisissez 'Exécuter avec PowerShell'."
  ].join('\n');

  // Essayer d'ouvrir via URI (ne fonctionne que si déjà dans une HTA)
  try {
    const cmd = 'powershell.exe -ExecutionPolicy Bypass -NoProfile -File "' +
      REPAIR_SCRIPT.replace(/\\\\/g,'\\') + '"';
    window.location.href = 'cmd:' + cmd;
  } catch(e) {}

  // Afficher les instructions dans une alerte stylée
  const modal = document.createElement('div');
  modal.style.cssText = `
    position:fixed;inset:0;background:rgba(0,0,0,0.85);z-index:9999;
    display:flex;align-items:center;justify-content:center;`;
  modal.innerHTML = \`
    <div style="background:#0f1318;border:1px solid #ff3b3b;border-radius:12px;
      padding:32px;max-width:560px;width:90%;font-family:'Share Tech Mono',monospace;">
      <h2 style="color:#ff3b3b;font-size:16px;margin-bottom:16px">🔧 Lancement de la réparation</h2>
      <p style="color:#8b949e;font-size:12px;margin-bottom:16px">
        Ouvrez PowerShell en tant qu'Administrateur et exécutez :
      </p>
      <div style="background:#0a0c10;border:1px solid #21262d;border-radius:8px;
        padding:14px;font-size:11px;color:#58a6ff;word-break:break-all;
        margin-bottom:20px;user-select:all;cursor:text;">
        Set-ExecutionPolicy Bypass -Scope Process -Force; &amp; "\${REPAIR_SCRIPT.replace(/\\\\\\\\/g,'\\\\')}"
      </div>
      <p style="color:#ff8c00;font-size:11px;margin-bottom:20px">
        ⚠ N'oubliez pas : ne révoquez PAS vos tokens npm avant d'avoir isolé la machine.
      </p>
      <div style="display:flex;gap:10px">
        <button onclick="copyRepairCmd()" style="
          background:#1a3a1a;border:1px solid #3fb950;color:#3fb950;
          padding:10px 20px;border-radius:6px;cursor:pointer;
          font-family:'Share Tech Mono',monospace;font-size:12px;">
          📋 Copier la commande
        </button>
        <button onclick="this.closest('div[style*=fixed]').remove()" style="
          background:#1a0808;border:1px solid #8b1a1a;color:#ff3b3b;
          padding:10px 20px;border-radius:6px;cursor:pointer;
          font-family:'Share Tech Mono',monospace;font-size:12px;">
          ✕ Fermer
        </button>
      </div>
    </div>\`;
  document.body.appendChild(modal);
  modal.addEventListener('click', e => { if (e.target === modal) modal.remove(); });
}

function copyRepairCmd() {
  const cmd = 'Set-ExecutionPolicy Bypass -Scope Process -Force; & "' +
    REPAIR_SCRIPT.replace(/\\\\/g,'\\') + '"';
  navigator.clipboard.writeText(cmd).then(() => showTip('✓ Commande copiée !'));
}

function copyPath(el) {
  navigator.clipboard.writeText(el.textContent).then(() => showTip('✓ Copié !'));
}

function showTip(msg) {
  const tip = document.getElementById('copied-tip');
  tip.textContent = msg;
  tip.classList.add('show');
  setTimeout(() => tip.classList.remove('show'), 2000);
}

let currentFilter = 'ALL';
let currentSearch = '';

function filterRows(filter, btn) {
  currentFilter = filter;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  applyFilters();
}

function searchRows(val) {
  currentSearch = val.toLowerCase();
  applyFilters();
}

function applyFilters() {
  const rows = document.querySelectorAll('.finding-row');
  let visible = 0;
  rows.forEach(row => {
    const sev  = row.dataset.severity;
    const fix  = row.dataset.fixable === 'true';
    const text = row.textContent.toLowerCase();
    let show   = true;
    if (currentFilter === 'CRITIQUE' && sev !== 'CRITIQUE') show = false;
    if (currentFilter === 'AVERTISSEMENT' && sev !== 'AVERTISSEMENT') show = false;
    if (currentFilter === 'INFO' && sev !== 'INFO') show = false;
    if (currentFilter === 'FIXABLE' && !fix) show = false;
    if (currentSearch && !text.includes(currentSearch)) show = false;
    row.classList.toggle('row-hidden', !show);
    if (show) visible++;
  });
  const vc = document.getElementById('visible-count');
  if (vc) vc.textContent = 'Affichage de ' + visible + ' résultat' + (visible > 1 ? 's' : '');
}

function exportCsv() {
  const rows = document.querySelectorAll('.finding-row:not(.row-hidden)');
  const lines = ['Sévérité,Type,Chemin,Détail,Réparable,Heure'];
  rows.forEach(row => {
    const cells = row.querySelectorAll('td');
    const sev    = cells[0].textContent.trim().replace(/[\n\r]+/g,' ');
    const type   = cells[1].textContent.trim();
    const path   = cells[2].querySelector('.path-cell').textContent.trim();
    const detail = cells[2].querySelector('.detail-text').textContent.trim();
    const fix    = cells[3].textContent.trim();
    const time   = cells[4].textContent.trim();
    lines.push([sev,type,path,detail,fix,time].map(v => '"'+v.replace(/"/g,'""')+'"').join(','));
  });
  const blob = new Blob([lines.join('\n')], {type:'text/csv;charset=utf-8;'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'supply-chain-rapport-$(Get-Date -Format 'yyyyMMdd').csv';
  a.click();
}
</script>
</body>
</html>
"@

$html | Set-Content -Path $HtmlReport -Encoding UTF8

# ─────────────────────────────────────────────
#  RÉSUMÉ CONSOLE
# ─────────────────────────────────────────────
Write-Host ""
Write-Host "═══════════════════════════════════════════════" -ForegroundColor DarkGray
Write-Host " RÉSUMÉ DU SCAN" -ForegroundColor White
Write-Host "═══════════════════════════════════════════════" -ForegroundColor DarkGray
Write-Host " Critiques     : $CritiqueCount" -ForegroundColor Red
Write-Host " Avertissements: $WarningCount" -ForegroundColor Yellow
Write-Host " Infos         : $InfoCount" -ForegroundColor Cyan
Write-Host " Total         : $TotalCount détections" -ForegroundColor White
Write-Host " Durée         : $([math]::Round($Duration.TotalSeconds,1))s" -ForegroundColor Gray
Write-Host ""
Write-Host " Rapport HTML  : $HtmlReport" -ForegroundColor Green
Write-Host " Script repair : $RepairScript" -ForegroundColor Green
Write-Host ""

# Ouvrir le rapport HTML
Start-Process $HtmlReport

if ($CritiqueCount -gt 0) {
    Write-Host "⚠  ALERTE : Éléments critiques détectés !" -ForegroundColor Red
    Write-Host "   Ne révoquez PAS vos tokens npm avant d'avoir isolé la machine." -ForegroundColor Yellow
    Write-Host "   Consultez le rapport HTML pour les instructions de réparation." -ForegroundColor Yellow
}

Write-Host ""
