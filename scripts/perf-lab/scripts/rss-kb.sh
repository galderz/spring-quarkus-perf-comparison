#!/usr/bin/env bash
# rss-kb.sh <pid> [<source log>]: resident set size of a process in kB, the number the harness records as RSS.
#
# `pmap -x <pid>` (its "total" line) when /proc/<pid>/smaps exists, else VmRSS from /proc/<pid>/status. Some
# kernels have no smaps (CONFIG_PROC_PAGE_MONITOR off, as in the isx VMs): pmap -x then prints only its header
# line, and the harness recorded RSS as empty without failing. Both count the same resident pages. When a source
# log is given, the source used is appended to it ("<pid> pmap" or "<pid> VmRSS"). Prints nothing when the
# process is gone.
pid="$1"
log="${2:-/dev/null}"
if [[ -r "/proc/$pid/smaps" ]]; then
    kb="$(pmap -x "$pid" | awk '$1 == "total" { print $4 }')"
    src=pmap
else
    kb="$(awk '$1 == "VmRSS:" { print $2 }' "/proc/$pid/status" 2>/dev/null)"
    src=VmRSS
fi
[[ -n "$kb" ]] && echo "$pid $src" >> "$log"
echo "$kb"
