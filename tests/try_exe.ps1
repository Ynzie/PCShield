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
Add-Type -Namespace PCS -Name Win -MemberDefinition @"
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
[DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);
"@
function Window { [PCS.Win]::FindWindowW("PCShieldWindow", "PC Shield") }
function Visible { [PCS.Win]::IsWindowVisible((Window)) }
function WaitFor($seconds, $what) {
  $end = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $end) { if (& $what) { return $true }; Start-Sleep -Milliseconds 100 }
  $false
}
# Defender restarts itself after some updates; ask again until it answers
function Actions {
  foreach ($i in 1..30) { try { return (Get-MpPreference -ErrorAction Stop | Select-Object *ThreatDefaultAction | ConvertTo-Json) } catch { Start-Sleep 3 } }
  throw "Defender isn't answering"
}

function Shot($name) {
  $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $i = New-Object System.Drawing.Bitmap $b.Width, $b.Height
  [System.Drawing.Graphics]::FromImage($i).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
  $i.Save("$Out\$name.png")
  # smaller copy in the log, for people who can't download the artifact
  $s = New-Object System.Drawing.Bitmap $i, 1024, ([int](1024 * $b.Height / $b.Width))
  $m = New-Object System.IO.MemoryStream
  $s.Save($m, [System.Drawing.Imaging.ImageFormat]::Jpeg)
  "IMG $name $([Convert]::ToBase64String($m.ToArray()))"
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
Check "the window opens" (WaitFor 60 { Visible })
"window after {0:N1} s" -f ((Get-Date) - $t).TotalSeconds
Start-Sleep 8
Shot "open"

# the X button hides it; starting it again brings the same copy back
[void][PCS.Win]::PostMessageW((Window), 0x10, 0, 0)
Check "X hides the window" (WaitFor 10 { -not (Visible) })
Start-Sleep 2; $p.Refresh()
Shot "closed-to-tray"
Check "still running after X" (-not $p.HasExited)
$second = Start-Process $Exe -PassThru
Check "second copy exits" ($second.WaitForExit(20000))
Check "first copy shows its window again" (WaitFor 10 { Visible })
Stop-Process $p -Force; Start-Sleep 2

# started with Windows: in the tray, no window
$p = Start-Process $Exe "--startup" -PassThru
Check "starts in the tray without a window" ((WaitFor 30 { (Window) -ne 0 }) -and -not (WaitFor 5 { Visible }))
Stop-Process $p -Force; Start-Sleep 2

# scheduled scan: no window, leaves a report, puts Defender back
$before = Actions
$reports = "$env:ProgramData\PCShield\reports"
$had = @(Get-ChildItem $reports -Filter *.json -ErrorAction SilentlyContinue).Count
$t = Get-Date
$p = Start-Process $Exe "--scan", "quick" -PassThru
if (-not $p.WaitForExit(900000)) { $p.Kill(); Check "scheduled scan finished" $false }
"scan took {0:N0} s" -f ((Get-Date) - $t).TotalSeconds
$new = @(Get-ChildItem $reports -Filter *.json | Sort-Object LastWriteTime)
Check "scan left a report" ($new.Count -gt $had)
if ($new) { $r = Get-Content $new[-1].FullName -Raw | ConvertFrom-Json; $r | Select-Object kind, duration, items_checked, engine_note, cancelled, summary | ConvertTo-Json -Depth 4 }
Check "Defender really scanned" ($new -and $r.engine_note -eq "")
Check "Defender's actions are back" ($before -eq (Actions))
Check "no restore task left" (-not (Get-ScheduledTask "PC Shield Restore Defender" -ErrorAction SilentlyContinue))

"--- pcshield.log"
if (Test-Path $log) { Get-Content $log -Tail 60 }
if ($bad) { throw "failed: $($bad -join '; ')" }
