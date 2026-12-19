"""Flask web interface.

Pages:
  /                     problem list
  /problem/<id>         statement + code editor; submitting judges all tests
  /submission/<n>       verdict, per-test input / expected / your output
  /run                  run ANY program on your own input (no problem needed)
  /history              every submission
  /sandbox              which isolation features are active

Run with:  python3 -m judge web      (then open http://127.0.0.1:5050/)

It listens on 127.0.0.1 only by default.  Requests are handled one at a
time (threaded=False), so judging never runs concurrently with forking.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta
from pathlib import Path

from flask import Flask, abort, redirect, render_template_string, request, url_for

from judge import config, core
from judge.history import History
from judge.submission import (SubmissionError, detect_language, list_problems, load_problem,
                              make_submission)

LANG_CHOICES = [("auto", "Auto-detect"), ("python", "Python 3"), ("cpp", "C++"), ("c", "C")]
LANG_SHORT = {"c": "C", "cpp": "C++", "python": "Python"}

# Shown on the result page: what the verdict means, in one plain sentence.
VERDICT_TEXT = {
    "AC": "Your program gave the correct output for every test.",
    "WA": "Your program's output is different from the expected output.",
    "TLE": "Your program took too long.",
    "MLE": "Your program used too much memory.",
    "RE": "Your program crashed or ended with an error.",
    "CE": "Your code did not compile.",
    "IE": "Something went wrong inside the judge.",
}
TEST_STATUS = {
    "AC": "Passed", "WA": "Wrong answer", "TLE": "Time limit exceeded",
    "MLE": "Memory limit exceeded", "RE": "Runtime error", "CE": "Compilation error",
    "IE": "Judge error", "SKIPPED": "Skipped",
}
RUN_TITLE = {
    "AC": "Finished successfully", "TLE": "Time limit exceeded", "MLE": "Memory limit exceeded",
    "RE": "Runtime error", "CE": "Compilation error", "IE": "Judge error",
}

BASE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% block title %}Arbit{% endblock %}</title>
<style>
:root{--bg:#0b1120;--panel:#111a2e;--panel2:#16213a;--line:#1e2a44;--line2:#2a3858;--text:#e6ebf5;--sub:#8b98b4;
 --blue:#3b82f6;--blue-d:#2563eb;--blue-soft:rgba(59,130,246,.15);
 --green:#4ade80;--green-soft:rgba(34,197,94,.14);--teal:#5eead4;--teal-soft:rgba(20,184,166,.14);
 --amber:#fbbf24;--amber-soft:rgba(245,158,11,.14);--red:#f87171;--red-soft:rgba(239,68,68,.14)}
*{box-sizing:border-box}
html,body{background:var(--bg)}
body{margin:0;font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,Ubuntu,sans-serif;color:var(--text);font-size:14.5px}
a{color:#93c5fd;text-decoration:none} a:hover{color:#bfdbfe}
.mono{font-family:ui-monospace,"Cascadia Code","Ubuntu Mono",Consolas,monospace}
/* ---------- top bars ---------- */
.topbar{height:64px;display:flex;align-items:center;gap:14px;padding:0 28px;background:#0a0f1c;border-bottom:1px solid var(--line)}
.logo{display:flex;align-items:center;gap:10px;font-weight:800;font-size:20px;color:#fff;letter-spacing:.2px}
.logo .br{font-family:ui-monospace,Consolas,monospace;color:#cbd5e1;font-size:18px}
.status{font-size:12px;font-weight:700;padding:3px 10px;border-radius:999px}
.status.full{background:var(--green-soft);color:var(--green);border:1px solid rgba(74,222,128,.25)}
.status.part{background:var(--amber-soft);color:var(--amber);border:1px solid rgba(251,191,36,.25)}
.gsearch{margin-left:auto;display:flex;align-items:center;gap:8px;background:var(--panel);border:1px solid var(--line2);border-radius:10px;padding:0 10px;width:340px;height:38px}
.gsearch input{flex:1;background:transparent;border:0;color:var(--text);font:inherit;outline:none}
.gsearch input::placeholder{color:var(--sub)}
kbd{font-family:inherit;font-size:11px;color:var(--sub);border:1px solid var(--line2);border-radius:5px;padding:1px 6px}
.tabs{height:52px;display:flex;align-items:stretch;gap:4px;padding:0 28px;background:#0c1322;border-bottom:1px solid var(--line)}
.tabs a.tab{display:flex;align-items:center;padding:0 14px;color:#c3cce0;font-weight:600;border-bottom:2px solid transparent;margin-bottom:-1px}
.tabs a.tab:hover{color:#fff}
.tabs a.tab.on{color:#fff;border-bottom-color:var(--blue);background:linear-gradient(to top,var(--blue-soft),transparent)}
.chip{margin-left:auto;align-self:center;display:flex;flex-direction:column;gap:5px;font-size:13px;font-weight:600;color:#c3cce0}
.chip .ck{color:var(--green)} .bar{height:4px;width:110px;background:var(--line2);border-radius:9px;overflow:hidden}
.bar i{display:block;height:100%;background:var(--blue);border-radius:9px}
/* ---------- layout ---------- */
main{max-width:1240px;margin:26px auto;padding:0 24px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:22px 24px;margin-bottom:20px}
h1{font-size:24px;margin:0 0 6px;color:#fff} h2{font-size:17px;margin:0 0 14px;color:#fff}
.metaline{color:var(--sub);font-size:13.5px;margin-bottom:18px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.spread{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.mt{margin-top:16px}
/* ---------- controls ---------- */
.btn{display:inline-flex;align-items:center;gap:8px;border:1px solid transparent;border-radius:9px;padding:9px 18px;font-size:14px;font-weight:700;cursor:pointer;
 background:var(--blue);color:#fff;transition:background .15s,border-color .15s;text-decoration:none;font-family:inherit;line-height:1.2}
.btn:hover{background:var(--blue-d);color:#fff}
.btn.light{background:transparent;color:var(--text);border-color:var(--line2)} .btn.light:hover{background:var(--panel2);border-color:#3b4a6b}
.btn.green{background:#16a34a} .btn.green:hover{background:#15803d}
.btn.small{padding:6px 14px;font-size:13px}
.btn[disabled]{opacity:.6;cursor:wait}
.seg{display:inline-flex;background:#0d1526;border:1px solid var(--line2);border-radius:10px;padding:3px;gap:2px}
.seg button{background:transparent;border:0;color:#aab6cf;font:inherit;font-weight:600;padding:6px 13px;border-radius:7px;cursor:pointer}
.seg button:hover{color:#fff} .seg button.on{background:var(--panel2);color:#fff;box-shadow:inset 0 0 0 1px var(--line2)}
.search{display:flex;align-items:center;gap:8px;background:#0d1526;border:1px solid var(--line2);border-radius:10px;padding:0 12px;height:38px;flex:1;min-width:200px}
.search input{flex:1;background:transparent;border:0;color:var(--text);font:inherit;outline:none} .search input::placeholder{color:var(--sub)}
select{font:inherit;font-weight:600;padding:8px 12px;border:1px solid var(--line2);border-radius:9px;background:#0d1526;color:var(--text)}
label{font-weight:700;color:#c3cce0}
textarea{width:100%;font-family:ui-monospace,"Cascadia Code","Ubuntu Mono",Consolas,monospace;font-size:14px;line-height:1.55;
 border:1px solid var(--line2);border-radius:10px;padding:14px;background:#070c18;color:#e2e8f0;resize:vertical;tab-size:4}
textarea::placeholder{color:#55627e}
textarea:focus,select:focus,.search:focus-within,.gsearch:focus-within{outline:2px solid rgba(59,130,246,.55);outline-offset:1px}
textarea.code{min-height:340px} textarea.input{min-height:110px}
pre{margin:0;background:#070c18;color:#e2e8f0;border:1px solid var(--line);padding:12px 14px;border-radius:9px;overflow:auto;font-size:13.5px;line-height:1.5;
 white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,"Cascadia Code","Ubuntu Mono",Consolas,monospace;min-height:44px}
pre.err{background:rgba(127,29,29,.25);border-color:rgba(248,113,113,.35);color:#fecaca}
.statement{white-space:pre-wrap;font-size:15px;line-height:1.65;background:#0d1526;border:1px solid var(--line);border-radius:10px;padding:16px 18px;
 font-family:ui-monospace,"Cascadia Code","Ubuntu Mono",Consolas,monospace;color:#dbe3f2}
/* ---------- table ---------- */
table{width:100%;border-collapse:collapse}
th{text-align:left;font-size:13px;font-weight:600;color:var(--sub);padding:12px 14px;background:#0f1729;border-bottom:1px solid var(--line)}
td{padding:14px;border-bottom:1px solid var(--line);vertical-align:middle}
tr.click{cursor:pointer} tr.click:hover td{background:rgba(59,130,246,.05)}
.tablewrap{border:1px solid var(--line);border-radius:12px;overflow:hidden}
.title{color:#fff;font-weight:600;font-size:15px}
.num{color:#c3cce0;font-variant-numeric:tabular-nums}
.ico{width:20px;height:20px;display:inline-block;vertical-align:middle}
/* ---------- pills ---------- */
.pill{display:inline-block;font-weight:700;font-size:12px;padding:4px 10px;border-radius:999px;white-space:nowrap;border:1px solid transparent}
.pill.ok{background:var(--green-soft);color:var(--green);border-color:rgba(74,222,128,.2)}
.pill.bad{background:var(--red-soft);color:var(--red);border-color:rgba(248,113,113,.2)}
.pill.skip{background:rgba(148,163,184,.12);color:#cbd5e1}
.pill.easy{background:var(--teal-soft);color:var(--teal);border-color:rgba(94,234,212,.2)}
.pill.medium{background:var(--amber-soft);color:var(--amber);border-color:rgba(251,191,36,.2)}
.pill.hard{background:var(--red-soft);color:var(--red)}
.tag{display:inline-block;font-size:12px;font-weight:600;padding:3px 10px;border-radius:999px;background:rgba(148,163,184,.1);color:#b8c3d9;border:1px solid var(--line2)}
.solvedtxt{color:var(--green);font-weight:600;font-size:13.5px}
/* ---------- result / banners ---------- */
.banner{border-radius:14px;padding:20px 24px;margin-bottom:20px;color:#fff;display:flex;gap:18px;align-items:center}
.banner.ok{background:linear-gradient(135deg,#16a34a,#166534);border:1px solid rgba(74,222,128,.35)}
.banner.bad{background:linear-gradient(135deg,#dc2626,#991b1b);border:1px solid rgba(248,113,113,.35)}
.banner .icon{font-size:40px;line-height:1;font-weight:900}
.banner .big{font-size:24px;font-weight:800} .banner .what{font-size:15px;margin-top:4px;opacity:.95}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:12px 18px;min-width:130px}
.stat b{display:block;font-size:18px;color:#fff} .stat span{font-size:12.5px;color:var(--sub);font-weight:600}
.test{border:1px solid var(--line);border-radius:12px;margin-bottom:10px;overflow:hidden;background:#0f1729}
.test summary{list-style:none;cursor:pointer;padding:12px 16px;display:flex;align-items:center;gap:14px;font-weight:700}
.test summary::-webkit-details-marker{display:none}
.test summary .tn{min-width:70px;color:#fff} .test summary .meta{margin-left:auto;color:var(--sub);font-weight:600;font-size:13px}
.test.bad{border-color:rgba(248,113,113,.35)}
.test .body{padding:16px;border-top:1px solid var(--line)}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
@media(max-width:900px){.grid3{grid-template-columns:1fr}}
.cap{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px;color:var(--sub)}
.reason{font-weight:700;color:var(--red);margin-bottom:12px}
.error-box{background:var(--red-soft);color:#fecaca;border:1px solid rgba(248,113,113,.35);border-radius:10px;padding:12px 16px;font-weight:600;margin-bottom:16px}
.warn-box{background:var(--amber-soft);color:#fde68a;border:1px solid rgba(251,191,36,.35);border-radius:10px;padding:12px 16px;font-weight:600;margin-bottom:16px}
.check{display:flex;gap:12px;align-items:center;padding:12px 0;border-bottom:1px solid var(--line);font-weight:600}
.check .y{color:var(--green);font-weight:900} .check .n{color:var(--red);font-weight:900}
/* ---------- problems page ---------- */
.layout{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:22px;align-items:start}
@media(max-width:1000px){.layout{grid-template-columns:1fr}}
.side{background:var(--panel);border:1px solid var(--line);border-radius:14px;overflow:hidden}
.side h3{margin:0;padding:16px 18px;font-size:17px;color:#fff;border-bottom:1px solid var(--line)}
.side .sec{padding:16px 18px}
.ringrow{display:flex;gap:16px;align-items:center}
.ring{position:relative;width:84px;height:84px}
.ring b{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:19px;color:#fff}
.three{display:grid;grid-template-columns:repeat(3,1fr);border-top:1px solid var(--line);margin-top:16px;padding-top:12px}
.three div{padding:0 8px;border-left:1px solid var(--line)} .three div:first-child{border-left:0;padding-left:0}
.three b{display:block;font-size:19px;color:#fff} .three span{font-size:12.5px;font-weight:600}
.daily{display:flex;align-items:center;gap:12px;margin-top:16px;padding:12px 14px;border-radius:10px;background:rgba(180,83,9,.16);border:1px solid rgba(251,191,36,.35);color:#fde68a}
.daily:hover{background:rgba(180,83,9,.26);color:#fff}
.daily .cal{width:30px;height:30px;border-radius:8px;background:rgba(251,191,36,.2);display:flex;align-items:center;justify-content:center}
.daily small{display:block;color:#d6b56b;font-size:12px} .daily b{color:#fff}
.recent{display:flex;justify-content:space-between;align-items:center;padding:9px 0;border-bottom:1px solid var(--line);font-size:13.5px}
.recent:last-child{border-bottom:0}
.foot{display:flex;justify-content:space-between;align-items:center;padding:14px 4px 0;color:var(--sub);font-size:13.5px}
.empty{padding:30px;text-align:center;color:var(--sub)}
</style></head><body>
<header class="topbar">
<a class="logo" href="{{ url_for('index') }}"><span class="br">&lt;/&gt;</span>Arbit</a>
<a class="status {{ 'full' if nav.level == 'full' else 'part' }}" href="{{ url_for('sandbox_page') }}">Sandbox: {{ nav.level }}</a>
<form class="gsearch" action="{{ url_for('index') }}" method="get">
<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="#8b98b4" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
<input id="gq" name="q" placeholder="Search problems..." autocomplete="off"><kbd>Ctrl K</kbd></form>
</header>
<nav class="tabs">
<a class="tab {{ 'on' if active=='problems' }}" href="{{ url_for('index') }}">Problems</a>
<a class="tab {{ 'on' if active=='run' }}" href="{{ url_for('run_page') }}">Run Code</a>
<a class="tab {{ 'on' if active=='history' }}" href="{{ url_for('history') }}">History</a>
<a class="tab {{ 'on' if active=='sandbox' }}" href="{{ url_for('sandbox_page') }}">Sandbox</a>
<div class="chip"><span><span class="ck">&#10003;</span> {{ nav.solved }}/{{ nav.total }} Solved</span>
<div class="bar"><i style="width:{{ (100 * nav.solved / nav.total) if nav.total else 0 }}%"></i></div></div>
</nav>
<main>{% block body %}{% endblock %}</main>
<script>
document.addEventListener('keydown',function(e){
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();
    var t=document.getElementById('pq')||document.getElementById('gq');t.focus();t.select();}
});
document.querySelectorAll('textarea').forEach(function(t){
  t.addEventListener('keydown',function(e){
    if(e.key==='Tab'&&!e.shiftKey){e.preventDefault();var s=t.selectionStart,en=t.selectionEnd;
      t.value=t.value.substring(0,s)+'    '+t.value.substring(en);t.selectionStart=t.selectionEnd=s+4;}
    if(e.key==='Enter'&&(e.ctrlKey||e.metaKey)&&t.form){e.preventDefault();t.form.requestSubmit();}
  });
});
document.querySelectorAll('form[data-busy]').forEach(function(f){
  f.addEventListener('submit',function(){var b=f.querySelector('button[type=submit]');
    if(b){b.disabled=true;b.textContent=f.dataset.busy;}});
});
var res=document.getElementById('result'); if(res){res.scrollIntoView({behavior:'smooth',block:'start'});}
document.querySelectorAll('tr[data-href]').forEach(function(r){
  r.addEventListener('click',function(e){if(e.target.closest('a'))return;location.href=r.dataset.href;});
});
</script>
</body></html>"""

INDEX = """{% extends "base.html" %}{% block body %}
<div class="layout"><div class="card" style="margin:0">
<h1>Problems</h1>
<div class="metaline">{{ s.solved }} Solved &bull; {{ s.total }} Total &bull; {{ s.pct }}% Progress</div>
<div class="row" style="margin-bottom:12px"><div class="seg" id="cats"><button class="on" data-v="">All</button>{% for c in categories %}<button data-v="{{ c }}">{{ c }}</button>{% endfor %}</div></div>
<div class="row" style="margin-bottom:16px">
<label class="search"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="#8b98b4" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
<input id="pq" placeholder="Search" value="{{ q }}" autocomplete="off"></label>
<div class="seg" id="diffs"><button class="on" data-v="">All</button><button data-v="Easy">Easy</button><button data-v="Medium">Medium</button><button data-v="Hard">Hard</button></div>
<div class="seg" id="stats"><button class="on" data-v="">All</button><button data-v="solved">&#10003; Solved</button><button data-v="unsolved">Unsolved</button></div></div>
<div class="tablewrap"><table>
<tr><th style="width:64px">Status</th><th style="width:44px">#</th><th>Title</th><th>Difficulty</th><th>Acceptance</th><th>Attempts</th><th>Action</th><th></th></tr>
{% for p in problems %}<tr class="click prow" data-href="{{ url_for('problem', pid=p.problem_id) }}" data-title="{{ p.title|lower }}"
 data-diff="{{ p.difficulty }}" data-cat="{{ p.category }}" data-st="{{ 'solved' if p.problem_id in solved else 'unsolved' }}">
<td>{% if p.problem_id in solved %}<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#22c55e"/><path d="m7.5 12.5 3 3 6-6.5" stroke="#06210f" stroke-width="2.4" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>
{% elif p.problem_id in tried %}<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" fill="none" stroke="#f87171" stroke-width="2"/></svg>
{% else %}<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" fill="none" stroke="#5b6884" stroke-width="2"/></svg>{% endif %}</td>
<td class="num">{{ loop.index }}</td>
<td><a class="title" href="{{ url_for('problem', pid=p.problem_id) }}">{{ p.title }}</a></td>
<td><span class="pill {{ p.difficulty|lower }}">{{ p.difficulty }}</span></td>
<td class="num">{{ ('%.1f%%' % p.acceptance) if p.acceptance is not none else '&mdash;'|safe }}</td>
<td class="num"><svg class="ico" style="width:16px;height:16px;margin-right:4px" viewBox="0 0 24 24" fill="none" stroke="#8b98b4" stroke-width="2"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/></svg>{{ p.attempts }}</td>
<td>{% if p.problem_id in solved %}<span class="solvedtxt">&#10003; Solved</span>{% else %}<span class="tag">{{ p.category }}</span>{% endif %}</td>
<td style="text-align:right"><a class="btn light small" href="{{ url_for('problem', pid=p.problem_id) }}">Solve</a></td></tr>{% endfor %}
</table><div class="empty" id="none" style="display:none">No problems match.</div></div>
<div class="foot"><span id="count">Showing {{ problems|length }} of {{ problems|length }} problems</span>
<a class="btn light small" href="{{ url_for('run_page') }}">Run your own code &rarr;</a></div>
</div>

<aside class="side"><h3>Your Progress</h3><div class="sec">
<div class="ringrow"><div class="ring"><svg width="84" height="84" viewBox="0 0 84 84"><circle cx="42" cy="42" r="34" fill="none" stroke="#1e2a44" stroke-width="9"/>
<circle cx="42" cy="42" r="34" fill="none" stroke="#3b82f6" stroke-width="9" stroke-linecap="round" stroke-dasharray="{{ 213.6 * s.pct / 100 }} 213.6" transform="rotate(-90 42 42)"/></svg><b>{{ s.pct }}%</b></div>
<div><div style="font-weight:700;color:#fff">Completion</div><div style="color:var(--sub);font-size:13px;margin:3px 0 8px">{{ s.solved }} of {{ s.total }} solved</div>
<div style="font-weight:700">&#128293; Streak: {{ s.streak }} day{{ '' if s.streak == 1 else 's' }}</div></div></div>
<div class="three"><div><b>{{ s.by.Easy }}</b><span style="color:var(--teal)">Easy</span></div>
<div><b>{{ s.by.Medium }}</b><span style="color:var(--amber)">Medium</span></div><div><b>{{ s.by.Hard }}</b><span style="color:var(--red)">Hard</span></div></div>
{% if daily %}<a class="daily" href="{{ url_for('problem', pid=daily.problem_id) }}"><span class="cal">&#128197;</span>
<span style="flex:1"><small>Daily Challenge</small><b>{{ daily.title }} ({{ daily.difficulty }})</b></span><span>&rsaquo;</span></a>
{% else %}<div class="daily"><span class="cal">&#127942;</span><span><b>All problems solved!</b></span></div>{% endif %}
</div>
<h3 style="border-top:1px solid var(--line)">Recent Submissions</h3><div class="sec" style="padding-top:6px">
{% for r in recent %}<a class="recent" href="{{ url_for('result', sub_id=r.id) }}"><span style="color:#dbe3f2">{{ titles.get(r.problem_id, r.problem_id) }}</span>
<span class="pill {{ 'ok' if r.verdict == 'AC' else 'bad' }}">{{ r.verdict }}</span></a>{% else %}<div style="color:var(--sub);padding:8px 0">No submissions yet.</div>{% endfor %}
</div></aside></div>
<script>
(function(){
  var f={cat:'',diff:'',st:'',q:''};
  var rows=[].slice.call(document.querySelectorAll('.prow'));
  function apply(){var n=0;rows.forEach(function(r){
      var ok=(!f.cat||r.dataset.cat===f.cat)&&(!f.diff||r.dataset.diff===f.diff)&&(!f.st||r.dataset.st===f.st)&&(!f.q||r.dataset.title.indexOf(f.q)>=0);
      r.style.display=ok?'':'none'; if(ok)n++;});
    document.getElementById('count').textContent='Showing '+n+' of '+rows.length+' problems';
    document.getElementById('none').style.display=n?'none':'block';}
  function seg(id,key){var el=document.getElementById(id);el.addEventListener('click',function(e){var b=e.target.closest('button');if(!b)return;
    el.querySelectorAll('button').forEach(function(x){x.classList.remove('on')});b.classList.add('on');f[key]=b.dataset.v;apply();});}
  seg('cats','cat');seg('diffs','diff');seg('stats','st');
  var q=document.getElementById('pq');q.addEventListener('input',function(){f.q=q.value.trim().toLowerCase();apply();});
  f.q=q.value.trim().toLowerCase();apply();
})();
</script>
{% endblock %}"""

EDITOR = """
<div class="row" style="margin-bottom:12px"><label for="lang">Language</label>
<select name="lang" id="lang">{% for v, n in langs %}<option value="{{ v }}" {% if v == lang %}selected{% endif %}>{{ n }}</option>{% endfor %}</select></div>
<textarea class="code" name="code" spellcheck="false" placeholder="Write your code here">{{ code }}</textarea>
"""

PROBLEM = """{% extends "base.html" %}{% block body %}
<div class="card"><div class="spread"><h1>{{ p.title }}</h1><span class="pill {{ difficulty|lower }}">{{ difficulty }}</span></div>
<div class="statement">{{ p.statement }}</div>
<div class="stats mt" style="margin-bottom:0">
<div class="stat"><b>{{ '%g' % p.limits.time_limit }} s</b><span>Time limit</span></div>
<div class="stat"><b>{{ p.limits.memory_limit_mb }} MB</b><span>Memory limit</span></div>
<div class="stat"><b>{{ p.tests|length }}</b><span>Tests</span></div></div></div>
<div class="card"><h2>Your solution</h2>
{% if error %}<div class="error-box">{{ error }}</div>{% endif %}
<form method="post" data-busy="Judging...">""" + EDITOR + """
<div class="spread mt"><a class="btn light" href="{{ url_for('index') }}">&larr; All problems</a>
<button class="btn green" type="submit">Submit &#9654;</button></div></form></div>
{% endblock %}"""

RESULT = """{% extends "base.html" %}{% block body %}
{% set ok = r.verdict == 'AC' %}
<div class="banner {{ 'ok' if ok else 'bad' }}"><div class="icon">{{ '&#10004;'|safe if ok else '&#10008;'|safe }}</div>
<div><div class="big">{{ names[r.verdict] }}</div>
<div class="what">{{ verdict_text[r.verdict] }}
{% if r.verdict not in ('CE', 'IE') %} Passed {{ r.passed }} of {{ r.total }} tests.{% endif %}</div></div></div>

<div class="spread" style="margin-bottom:20px"><div class="row">
<a class="btn" href="{{ url_for('problem', pid=r.problem_id, edit=r.id) if r.id else url_for('problem', pid=r.problem_id) }}">&#9998; Edit code &amp; try again</a>
<a class="btn light" href="{{ url_for('index') }}">&larr; All problems</a></div>
<a class="btn light" href="{{ url_for('history') }}">History</a></div>

<div class="stats">
<div class="stat"><b>{{ r.problem_title }}</b><span>Problem</span></div>
<div class="stat"><b>{{ r.language_name }}</b><span>Language</span></div>
{% if r.verdict not in ('CE', 'IE') %}<div class="stat"><b>{{ '%.3f' % r.max_time }} s</b><span>Slowest test</span></div>
<div class="stat"><b>{{ '%.1f' % (r.max_memory_kb / 1024) }} MB</b><span>Most memory</span></div>{% endif %}
{% if r.id %}<div class="stat"><b>#{{ r.id }}</b><span>Submission</span></div>{% endif %}</div>

{% if tip %}<div class="warn-box">{{ tip }}</div>{% endif %}
{% if r.error %}<div class="error-box">{{ r.error }}</div>{% endif %}
{% if r.verdict == 'CE' %}<div class="card"><h2>Compiler errors</h2><pre class="err">{{ r.compile.log or 'No compiler output.' }}</pre></div>{% endif %}

{% if r.tests %}<div class="card"><h2>Tests</h2>
{% set first_bad = namespace(done=false) %}
{% for t in r.tests %}{% set tok = t.verdict == 'AC' %}
<details class="test {{ 'ok' if tok else ('skip' if t.verdict == 'SKIPPED' else 'bad') }}"
 {% if not tok and t.verdict != 'SKIPPED' and not first_bad.done %}open{% set first_bad.done = true %}{% endif %}>
<summary><span class="tn">Test {{ loop.index }}</span>
<span class="pill {{ 'ok' if tok else ('skip' if t.verdict == 'SKIPPED' else 'bad') }}">{{ '&#10004; '|safe if tok }}{{ status[t.verdict] }}</span>
<span class="meta">{{ '%.3f' % t.cpu_time }} s &nbsp;&middot;&nbsp; {{ '%.1f' % (t.memory_kb / 1024) }} MB</span></summary>
<div class="body">
{% if t.detail and not tok %}<div class="reason">{{ t.detail }}</div>{% endif %}
{% if t.input is defined %}<div class="grid3">
<div><div class="cap">Input</div><pre>{{ t.input }}</pre></div>
<div><div class="cap">Expected output</div><pre>{{ t.expected }}</pre></div>
<div><div class="cap">Your output</div><pre {% if not tok %}class="err"{% endif %}>{{ t.output }}</pre></div></div>{% endif %}
{% if t.stderr %}<div class="mt"><div class="cap">Error messages</div><pre class="err">{{ t.stderr }}</pre></div>{% endif %}
</div></details>{% endfor %}</div>{% endif %}

{% if r.source %}<div class="card"><h2>Your code</h2><pre>{{ r.source }}</pre></div>{% endif %}
{% endblock %}"""

RUN = """{% extends "base.html" %}{% block body %}
<div class="card"><h1>Run Code</h1>
{% if error %}<div class="error-box">{{ error }}</div>{% endif %}
<form method="post" data-busy="Running...">""" + EDITOR + """
<div class="mt"><label>Input</label></div>
<textarea class="input" name="stdin" spellcheck="false" placeholder="What your program reads (optional)">{{ stdin }}</textarea>
<div class="spread mt"><span></span><button class="btn green" type="submit">Run &#9654;</button></div></form></div>
{% if res %}{% set ok = res.verdict == 'AC' %}
<div id="result" class="banner {{ 'ok' if ok else 'bad' }}"><div class="icon">{{ '&#10004;'|safe if ok else '&#10008;'|safe }}</div>
<div><div class="big">{{ run_title[res.verdict] }}</div>
<div class="what">{{ res.language_name }}{% if res.verdict != 'CE' %} &middot; {{ '%.3f' % res.cpu_time }} s &middot; {{ '%.1f' % (res.memory_kb / 1024) }} MB{% endif %}</div></div></div>
{% if res.error %}<div class="error-box">{{ res.error }}</div>{% endif %}
{% if res.verdict == 'CE' %}<div class="card"><h2>Compiler errors</h2><pre class="err">{{ res.compile_log or 'No compiler output.' }}</pre></div>
{% else %}<div class="card"><h2>Output</h2><pre>{{ res.output }}</pre>
{% if res.detail and not ok %}<div class="reason mt">{{ res.detail }}</div>{% endif %}
{% if res.stderr %}<div class="mt"><div class="cap">Error messages</div><pre class="err">{{ res.stderr }}</pre></div>{% endif %}</div>{% endif %}
{% endif %}
{% endblock %}"""

HISTORY = """{% extends "base.html" %}{% block body %}
<div class="card"><h1>History</h1>{% if not rows %}<p>No submissions yet. <a href="{{ url_for('index') }}">Pick a problem</a> to start.</p>{% else %}
<table><tr><th>#</th><th>Problem</th><th>Language</th><th>Result</th><th>Tests</th><th>Time</th><th>Memory</th><th>When</th></tr>
{% for s in rows %}<tr class="click" data-href="{{ url_for('result', sub_id=s.id) }}">
<td><a href="{{ url_for('result', sub_id=s.id) }}"><b>{{ s.id }}</b></a></td><td><b>{{ titles.get(s.problem_id, s.problem_id) }}</b></td>
<td>{{ short.get(s.language, s.language) }}</td>
<td><span class="pill {{ 'ok' if s.verdict == 'AC' else 'bad' }}">{{ names.get(s.verdict, s.verdict) }}</span></td>
<td>{{ s.passed }}/{{ s.total }}</td><td>{{ '%.3f' % s.max_time }} s</td><td>{{ '%.1f' % (s.max_memory_kb / 1024) }} MB</td>
<td>{{ s.created_at[:16].replace('T', ' ') }}</td></tr>{% endfor %}</table>{% endif %}</div>
{% endblock %}"""

SANDBOX = """{% extends "base.html" %}{% block body %}
<div class="card"><div class="spread"><h1>Sandbox</h1><span class="pill {{ 'ok' if plan.level == 'full' else 'medium' }}" style="font-size:15px">Level: {{ plan.level }}</span></div>
{% for ok, name in checks %}<div class="check"><span class="{{ 'y' if ok else 'n' }}">{{ '&#10004;'|safe if ok else '&#10008;'|safe }}</span>{{ name }}</div>{% endfor %}
{% if plan.notes %}<div class="mt">{% for n in plan.notes %}<div class="warn-box">{{ n }}</div>{% endfor %}</div>{% endif %}
{% if plan.level != 'full' %}<p class="mt"><b>For full isolation start the server with sudo:</b></p><pre>sudo python3 -m judge web</pre>{% endif %}
</div>{% endblock %}"""


def _meta(p) -> dict:
    try:
        meta = json.loads((p.path / "problem.json").read_text(encoding="utf-8"))
        return meta if isinstance(meta, dict) else {}
    except (OSError, ValueError):
        return {}


def _difficulty(p) -> str:
    d = str(_meta(p).get("difficulty", "")).strip().capitalize()
    return d if d in ("Easy", "Medium", "Hard") else "Medium"


def _category(p) -> str:
    return str(_meta(p).get("category", "General")).strip() or "General"


def _order(p) -> float:
    o = _meta(p).get("order")
    return float(o) if isinstance(o, (int, float)) and not isinstance(o, bool) else 1e9


def _streak(rows) -> int:
    """Consecutive days (ending today or yesterday) with at least one Accepted."""
    days = set()
    for r in rows:
        if r["verdict"] == "AC":
            try:
                days.add(datetime.fromisoformat(r["created_at"]).date())
            except (TypeError, ValueError):
                pass
    day = date.today()
    if day not in days:
        day -= timedelta(days=1)
    n = 0
    while day in days:
        n += 1
        day -= timedelta(days=1)
    return n


_PROMPT_RE = re.compile(r"""\binput\(\s*(f?["'])(?!\1\s*\))""")


def _tip(report: dict) -> str | None:
    """One-line hint for the most common beginner mistake."""
    if report.get("verdict") in ("WA", "RE") and report.get("language") == "python" \
            and _PROMPT_RE.search(report.get("source") or ""):
        return ('Tip: remove the text inside input(...), e.g. use input() instead of '
                'input("Enter a number: "). The judge compares everything your program prints.')
    return None


def create_app(plan) -> Flask:
    from jinja2 import DictLoader

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_SOURCE_BYTES + 128 * 1024
    app.jinja_loader = DictLoader({"base.html": BASE})
    history = History()

    def nav_info(rows=None):
        rows = history.list(limit=100000) if rows is None else rows
        total = len(list_problems())
        ids = {p.problem_id for p in list_problems()}
        solved = {r["problem_id"] for r in rows if r["verdict"] == "AC" and r["problem_id"] in ids}
        return {"level": plan.level, "solved": len(solved), "total": total}

    def render(tpl, active="", nav=None, **kw):
        return render_template_string(tpl, active=active, names=config.VERDICT_NAMES,
                                      langs=LANG_CHOICES, nav=nav or nav_info(), **kw)

    def sorted_problems():
        rank = {"Easy": 0, "Medium": 1, "Hard": 2}
        probs = list_problems()
        for p in probs:
            p.difficulty = _difficulty(p)
            p.category = _category(p)
        return sorted(probs, key=lambda p: (_order(p), rank[p.difficulty], p.title.lower()))

    def resolve_language(lang: str, source: bytes) -> str:
        if not lang or lang == "auto":
            return detect_language(source)
        return lang

    def judge_and_redirect(pid: str, lang: str, source: bytes, name: str | None):
        lang = resolve_language(lang, source)
        if name is None:
            name = config.LANGUAGES.get(lang, {"source": "source.txt"})["source"]
        sub = make_submission(Path(name), lang, pid, source=source)
        report = core.judge(sub, plan=plan, record=True, history=history)
        if report.get("id"):
            return redirect(url_for("result", sub_id=report["id"]))
        return render(RESULT, "problems", r=report, verdict_text=VERDICT_TEXT, status=TEST_STATUS,
                      tip=_tip(report))

    @app.route("/")
    def index():
        rows = history.list(limit=100000)
        problems = sorted_problems()
        ids = {p.problem_id for p in problems}
        solved = {r["problem_id"] for r in rows if r["verdict"] == "AC"} & ids
        tried = {r["problem_id"] for r in rows} & ids
        for p in problems:
            mine = [r for r in rows if r["problem_id"] == p.problem_id]
            p.attempts = len(mine)
            p.acceptance = (100.0 * sum(r["verdict"] == "AC" for r in mine) / len(mine)) if mine else None
        by = {"Easy": 0, "Medium": 0, "Hard": 0}
        for p in problems:
            if p.problem_id in solved:
                by[p.difficulty] += 1
        total = len(problems)
        stats = {"solved": len(solved), "total": total, "by": by,
                 "pct": round(100 * len(solved) / total) if total else 0,
                 "streak": _streak(rows)}
        unsolved = [p for p in problems if p.problem_id not in solved]
        daily = unsolved[date.today().toordinal() % len(unsolved)] if unsolved else None
        return render(INDEX, "problems", nav={"level": plan.level, "solved": len(solved), "total": total},
                      problems=problems, solved=solved, tried=tried, s=stats, daily=daily,
                      categories=sorted({p.category for p in problems}), q=request.args.get("q", ""),
                      recent=rows[:6], titles={p.problem_id: p.title for p in problems})

    @app.route("/problem/<pid>", methods=["GET", "POST"])
    def problem(pid):
        try:
            p = load_problem(pid)
        except SubmissionError:
            abort(404)
        diff = _difficulty(p)
        if request.method == "POST":
            code = request.form.get("code", "")
            lang = request.form.get("lang", "auto")
            try:
                return judge_and_redirect(pid, lang, code.encode("utf-8"), None)
            except SubmissionError as exc:
                return render(PROBLEM, "problems", p=p, difficulty=diff, code=code, lang=lang,
                              error=str(exc))
        code, lang = "", "auto"
        edit = request.args.get("edit", type=int)
        if edit:
            old = history.get(edit)
            if old and old.get("problem_id") == pid:
                code, lang = old.get("source", ""), old.get("language", "auto")
        return render(PROBLEM, "problems", p=p, difficulty=diff, code=code, lang=lang, error=None)

    # Older form (kept for scripts / curl): problem, lang, code and/or file upload.
    @app.route("/submit", methods=["GET", "POST"])
    def submit():
        if request.method == "GET":
            pid = request.args.get("problem", "")
            return redirect(url_for("problem", pid=pid) if pid else url_for("index"))
        pid = request.form.get("problem", "")
        lang = request.form.get("lang", "auto")
        source = request.form.get("code", "").encode("utf-8")
        upload = request.files.get("file")
        name = None
        if upload is not None and upload.filename:
            source = upload.read(config.MAX_SOURCE_BYTES + 1)
            name = Path(upload.filename).name
            lang = config.EXTENSION_LANGUAGE.get(Path(name).suffix.lower(), lang)
        try:
            return judge_and_redirect(pid, lang, source, name)
        except SubmissionError as exc:
            try:
                p = load_problem(pid)
            except SubmissionError:
                return redirect(url_for("index"))
            return render(PROBLEM, "problems", p=p, difficulty=_difficulty(p),
                          code=source.decode("utf-8", "replace"), lang=lang, error=str(exc))

    @app.route("/submission/<int:sub_id>")
    def result(sub_id):
        r = history.get(sub_id)
        if r is None:
            abort(404)
        return render(RESULT, "history", r=r, verdict_text=VERDICT_TEXT, status=TEST_STATUS,
                      tip=_tip(r))

    @app.route("/run", methods=["GET", "POST"], endpoint="run_page")
    def run_page():
        if request.method == "GET":
            return render(RUN, "run", code="", lang="auto", stdin="", res=None, error=None)
        code = request.form.get("code", "")
        stdin = request.form.get("stdin", "").replace("\r\n", "\n")
        lang = request.form.get("lang", "auto")
        source = code.encode("utf-8")
        error = res = None
        if not source.strip():
            error = "Write some code first."
        elif len(source) > config.MAX_SOURCE_BYTES:
            error = f"Code is too long (max {config.MAX_SOURCE_BYTES // 1024} KB)."
        elif b"\x00" in source:
            error = "Code contains NUL bytes."
        else:
            real = resolve_language(lang, source)
            if real not in config.LANGUAGES:
                error = "Unsupported language."
            else:
                if stdin and not stdin.endswith("\n"):
                    stdin += "\n"
                res = core.run_code(source, real, stdin.encode("utf-8"), plan=plan)
        return render(RUN, "run", code=code, lang=lang, stdin=stdin, res=res, error=error,
                      run_title=RUN_TITLE)

    @app.route("/history", endpoint="history")
    def history_page():
        titles = {p.problem_id: p.title for p in list_problems()}
        return render(HISTORY, "history", rows=history.list(limit=300), titles=titles,
                      short=LANG_SHORT)

    @app.route("/sandbox", endpoint="sandbox_page")
    def sandbox_page():
        checks = [
            (True, "Resource limits (CPU time, memory, output size, processes, open files) with setrlimit"),
            (True, "Wall-clock timeout and process-group kill"),
            (plan.seccomp, "seccomp: dangerous system calls blocked (network, mount, ptrace, ...)"),
            (plan.landlock, "Landlock: file system access restricted"),
            (plan.jail, "chroot jail: the program sees only its own folder"),
            (bool(plan.namespaces), "Namespaces: " + (", ".join(plan.namespaces) if plan.namespaces else "none")),
            (plan.sandbox_uid is not None, "Separate unprivileged user for the program"),
            (plan.cgroups is not None, "cgroups v2: memory and process-count limits"),
        ]
        return render(SANDBOX, "sandbox", plan=plan, checks=checks)

    return app
