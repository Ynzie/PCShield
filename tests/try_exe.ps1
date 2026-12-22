# Runs the real PCShield.exe the way a person would. Needs admin and a desktop; the GitHub build runs it.
# It closes PC Shield when done, so don't run it while a scan you care about is going.
param([string]$Exe = "dist\PCShield.exe", [string]$Out = "shots")
$ErrorActionPreference = "Stop"
$Exe = (Resolve-Path $Exe).Path
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$log = "$env:ProgramData\PCShield\pcshield.log"
$bad = @()
Add-Type -AssemblyName System.Drawing, System.Windows.Forms

function Shot($name) {
  $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $i = New-Object System.Drawing.Bitmap $b.Width, $b.Height
  [System.Drawing.Graphics]::FromImage($i).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
  $i.Save("$Out\$name.png")
}
function Check($what, $ok) {
  if ($ok) { "ok    $what" } else { "FAIL  $what"; $script:bad += $what }
}

"{0:N1} MB" -f ((Get-Item $Exe).Length / 1MB)

# every page, in the real window
$json = "$Out\selftest.json"
$p = Start-Process $Exe "--selftest", "`"$json`"" -PassThru
if (-not $p.WaitForExit(240000)) { Shot "selftest-stuck"; $p.Kill(); Check "self-test finished" $false }
if (Test-Path $json) {
  Get-Content $json -Raw
  Check "every page opened without errors" ((Get-Content $json -Raw | ConvertFrom-Json).ok)
} else { Check "self-test wrote its result" $false }

# open normally
$t = Get-Date
$p = Start-Process $Exe -PassThru
while (-not $p.MainWindowHandle -and ((Get-Date) - $t).TotalSeconds -lt 60) { Start-Sleep -Milliseconds 100; $p.Refresh() }
"window after {0:N1} s" -f ((Get-Date) - $t).TotalSeconds
Start-Sleep 8
Shot "open"
$p.Refresh()
Check "window title is PC Shield" ($p.MainWindowTitle -eq "PC Shield")

# the X button hides it; starting it again brings the same copy back
[void]$p.CloseMainWindow(); Start-Sleep 3; $p.Refresh()
Shot "closed-to-tray"
Check "still running after X" (-not $p.HasExited)
Check "window hidden after X" ($p.MainWindowHandle -eq 0)
$second = Start-Process $Exe -PassThru
Check "second copy exits" ($second.WaitForExit(20000))
Start-Sleep 3; $p.Refresh()
Shot "opened-again"
Check "first copy shows its window again" ($p.MainWindowHandle -ne 0)
Stop-Process $p -Force; Start-Sleep 2

# scheduled scan: no window, leaves a report, puts Defender back
$before = (Get-MpPreference | Select-Object *ThreatDefaultAction | ConvertTo-Json)
$reports = "$env:ProgramData\PCShield\reports"
$had = @(Get-ChildItem $reports -Filter *.json -ErrorAction SilentlyContinue).Count
$t = Get-Date
$p = Start-Process $Exe "--scan", "quick" -PassThru
if (-not $p.WaitForExit(900000)) { $p.Kill(); Check "scheduled scan finished" $false }
"scan took {0:N0} s" -f ((Get-Date) - $t).TotalSeconds
$new = @(Get-ChildItem $reports -Filter *.json | Sort-Object LastWriteTime)
Check "scan left a report" ($new.Count -gt $had)
if ($new) { $r = Get-Content $new[-1].FullName -Raw | ConvertFrom-Json; $r | Select-Object kind, status, duration, items_checked, notes, summary | ConvertTo-Json -Depth 4 }
Check "Defender's actions are back" ($before -eq (Get-MpPreference | Select-Object *ThreatDefaultAction | ConvertTo-Json))
Check "no restore task left" (-not (Get-ScheduledTask "PC Shield Restore Defender" -ErrorAction SilentlyContinue))

"--- pcshield.log"
if (Test-Path $log) { Get-Content $log -Tail 60 }
if ($bad) { throw "failed: $($bad -join '; ')" }
