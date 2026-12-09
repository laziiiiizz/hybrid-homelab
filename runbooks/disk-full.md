# Runbook: DiskAlmostFull

**Alert:** a filesystem has been over 85% full for 10 minutes.
**Impact:** at 100% services stop writing logs and data; on a domain controller the AD database can stop.

## Check
1. Which disk? The alert labels carry `instance` and `mountpoint` (Linux) or `volume` (Windows).
2. What is using the space?
   - Linux: `sudo du -xh --max-depth=2 / | sort -h | tail -20`
   - Windows: `Get-ChildItem C:\ -Directory | ForEach-Object { [pscustomobject]@{ Path = $_.FullName; GB = [math]::Round((Get-ChildItem $_.FullName -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum / 1GB, 1) } } | Sort-Object GB`

## Fix
- Old logs: `sudo journalctl --vacuum-time=7d`, or rotate the application logs.
- Package cache: `sudo apt-get clean`.
- Windows: run `cleanmgr /sagerun:1` or clear `C:\Windows\SoftwareDistribution\Download` after updates finish.
- Still short: grow the virtual disk, then the partition and filesystem.

## Close
The alert clears once usage drops below 85%. If the same disk fills again within a week, find what grows instead of cleaning again.
