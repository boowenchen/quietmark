# Runs a native command and reports wall time and peak working set (Windows).
# Usage: powershell -File measure.ps1 <label> <summary-file|none> <exe> "<arguments as one string>"
param([string]$Label, [string]$Summary, [string]$Exe, [string]$Arguments)
$sw = [Diagnostics.Stopwatch]::StartNew()
$p = Start-Process -FilePath $Exe -ArgumentList $Arguments -NoNewWindow -PassThru
$handle = $p.Handle
$peak = 0
while (-not $p.HasExited) {
  try { $p.Refresh(); if ($p.PeakWorkingSet64 -gt $peak) { $peak = $p.PeakWorkingSet64 } } catch {}
  Start-Sleep -Milliseconds 100
}
$p.WaitForExit()
try { if ($p.PeakWorkingSet64 -gt $peak) { $peak = $p.PeakWorkingSet64 } } catch {}
$line = "{0} exit={1} wall_s={2:N2} peak_mem_mb={3:N0}" -f $Label, $p.ExitCode, $sw.Elapsed.TotalSeconds, ($peak / 1MB)
Write-Output $line
if ($Summary -and $Summary -ne 'none') { Add-Content -Path $Summary -Value $line }
exit $p.ExitCode
