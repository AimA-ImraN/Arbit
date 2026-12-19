#!/usr/bin/env bash
# Arbit - demo: shows every verdict (AC WA TLE MLE RE CE) and the
# attack submissions being contained.
#
#   bash scripts/demo.sh          # as a normal user
#   sudo bash scripts/demo.sh     # full isolation (namespaces, chroot, cgroups, setuid)
set -u
cd "$(dirname "$0")/.."

PY=${PYTHON:-python3}
J="$PY -m judge"

line() { printf '%*s\n' 78 '' | tr ' ' '='; }
run() {   # run <expected> <file> <problem>
    local expected=$1 file=$2 problem=$3
    local got
    got=$($J submit "submissions/$file" -p "$problem" --json 2>/dev/null \
          | $PY -c 'import json,sys; r=json.load(sys.stdin); print(r["verdict"]); t=[x for x in r["tests"] if x["verdict"]!="AC"]; print(t[0]["detail"] if t else "")' 2>/dev/null)
    local verdict detail
    verdict=$(printf '%s\n' "$got" | sed -n 1p)
    detail=$(printf '%s\n' "$got" | sed -n 2p)
    local mark="ok "
    [ "$verdict" = "$expected" ] || { mark="!! "; FAIL=$((FAIL+1)); }
    printf '%s %-24s %-14s expected %-4s got %-4s %s\n' "$mark" "$file" "$problem" "$expected" "${verdict:-?}" "${detail:0:60}"
}

FAIL=0
line; echo "Arbit demo"; line
$J capabilities
line
echo "Problems:"; $J problems
line
echo "Full report for one accepted and one failing submission:"
$J submit submissions/ac_sum.cpp -p sum_two
echo
$J submit submissions/wa_sum.c -p sum_two
line
echo "Every verdict:"
run AC  ac_sum.c            sum_two
run AC  ac_sum.cpp          sum_two
run AC  ac_sum.py           sum_two
run AC  ac_sort.cpp         sort_numbers
run AC  ac_sort.py          sort_numbers
run AC  ac_reverse.c        reverse_words
run WA  wa_sum.c            sum_two
run WA  wa_sum.py           sum_two
run CE  ce_syntax.c         sum_two
run CE  ce_syntax.cpp       sum_two
run CE  ce_syntax.py        sum_two
run CE  ce_include_shadow.c sum_two
run TLE tle_loop.c          sum_two
run TLE tle_loop.py         sum_two
run TLE tle_sleep.c         sum_two
run TLE tle_sleep.py        sum_two
run MLE mle_c.c             sum_two
run MLE mle_cpp.cpp         sum_two
run MLE mle_py.py           sum_two
run RE  re_segv.c           sum_two
run RE  re_div0.c           sum_two
run RE  re_abort.c          sum_two
run RE  re_exit_code.c      sum_two
run RE  re_exception.py     sum_two
run RE  re_throw.cpp        sum_two
run RE  sec_disk_fill.c     sum_two
run RE  re_stack_overflow.c sum_two
run RE  re_file_bomb.c      sum_two
run RE  re_output_flood.c   sum_two
line
echo "Attacks (AC = the attack failed and the program then solved the problem):"
run TLE sec_fork_bomb.c     sum_two
run AC  sec_fork_count.c    sum_two
run AC  sec_read_passwd.c   sum_two
run AC  sec_read_passwd.py  sum_two
run AC  sec_traversal.c     sum_two
run AC  sec_write_outside.c sum_two
run AC  sec_shell.c         sum_two
run AC  sec_kill_judge.c    sum_two
run RE  sec_network.c       sum_two
run RE  sec_network.py      sum_two
run RE  sec_mount.c         sum_two
line
echo "Leftover check:"
echo "  temp dirs : $(ls -d /tmp/arbit-* 2>/dev/null | wc -l)"
echo "  processes : $(pgrep -f 'tj_launcher|/work/main' | wc -l)"
echo "  host file : $( [ -e /tmp/arbit_pwned ] && echo 'PWNED FILE EXISTS' || echo 'none written')"
line
echo "Recent history:"; $J history --limit 10
line
if [ "$FAIL" -eq 0 ]; then echo "DEMO RESULT: all verdicts as expected"; else echo "DEMO RESULT: $FAIL unexpected verdict(s) (see '!!' lines; some attack results depend on isolation level, see capabilities above)"; fi
