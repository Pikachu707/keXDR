#!/usr/bin/env python3
"""keXDR live dashboard.

A read-only web view of a running deployment: collector health (heartbeats), the triage
queue, alerts as they are emitted (rule alerts and model escalations, with the model's
verdict and report), and the whole current graph, open communities included, drawn
from the report the orchestrator writes.  It opens the store read-only and changes
nothing.

Everything shown comes from the host's processes or from the model, so the page inserts
it with textContent only, never as HTML.  By default it listens on 127.0.0.1: the data
include command lines and paths of the host's users.

  python3 kexdr_dashboard.py --db data/hippocampus.db --logs data/logs \\
      --report data/report/report.html --port 8080
"""
import argparse
import calendar
import glob
import ipaddress
import json
import os
import re
import sqlite3
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def ro_uri(path):
    """A read-only SQLite URI.  The path is percent-encoded: a "?", "#" or "%" in a
    directory name would otherwise end the path or be decoded, and open another file."""
    import pathlib
    return pathlib.Path(os.path.abspath(path)).as_uri() + "?mode=ro"


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>keXDR provenance console</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{
  color-scheme:light;
  --paper:#eef1f5; --panel:#ffffff; --ink:#1b2433; --ink-2:#5b6577; --ink-3:#8a93a3;
  --line:#d8dee7; --hover:#f4f6f9; --sel:#e6eefb;
  --proc:#257de0; --net:#f47230; --ghost:#00b894; --obj:#8a93a3;
  --model:#6a4ce2; --model-soft:#efeafd;
  --good:#0aac23; --good-text:#006c10; --warn:#fbb315; --serious:#f18a59; --crit:#dc3c3d;
  --crit-soft:#fdecec; --warn-soft:#fff6de; --good-soft:#e7f6ea;
  --serif:"Charter","Bitstream Charter","Sitka Text","Iowan Old Style",Cambria,"DejaVu Serif",Georgia,serif;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif;
  --mono:ui-monospace,"SFMono-Regular","JetBrains Mono","DejaVu Sans Mono",Menlo,Consolas,monospace;
}
:root[data-theme="dark"]{
  color-scheme:dark;
  --paper:#141619; --panel:#1d1f23; --ink:#e8eaee; --ink-2:#a2a9b5; --ink-3:#7d8592;
  --line:#2e3238; --hover:#25282d; --sel:#1f2b3d;
  --proc:#338ced; --net:#e76624; --ghost:#00a888; --obj:#7d8592;
  --model:#9887ef; --model-soft:#29243d;
  --good-text:#53c556; --crit-soft:#3a2020; --warn-soft:#3a3120; --good-soft:#1d3322;
}
*{box-sizing:border-box}
[hidden]{display:none!important}
html,body{margin:0;background:var(--paper);color:var(--ink);font:14px/1.5 var(--sans)}
button{font:inherit;color:inherit}
:focus-visible{outline:2px solid var(--proc);outline-offset:2px}
.mono{font-family:var(--mono);font-size:12.5px}
.muted{color:var(--ink-2)}

/* top band */
header{display:flex;align-items:center;gap:20px;padding:14px 24px;border-bottom:1px solid var(--line);background:var(--panel);flex-wrap:wrap}
.brand{font-family:var(--serif);font-size:21px;letter-spacing:.2px}
.brand small{font-family:var(--sans);font-size:13px;color:var(--ink-2);margin-left:8px}
.sensor{display:flex;align-items:center;gap:8px;padding:5px 12px 5px 10px;border-radius:999px;border:1px solid var(--line);font-size:13px}
.sensor .dot{width:9px;height:9px;border-radius:50%;background:var(--ink-3)}
.sensor.ok .dot{background:var(--good);box-shadow:0 0 0 0 var(--good);animation:beat 2.4s ease-out infinite}
.sensor.bad{border-color:var(--crit);background:var(--crit-soft)} .sensor.bad .dot{background:var(--crit)}
.sensor.warn{border-color:var(--warn);background:var(--warn-soft)} .sensor.warn .dot{background:var(--warn)}
@keyframes beat{0%{box-shadow:0 0 0 0 color-mix(in srgb,var(--good) 60%,transparent)}70%{box-shadow:0 0 0 7px transparent}100%{box-shadow:0 0 0 0 transparent}}
@media (prefers-reduced-motion:reduce){.sensor.ok .dot{animation:none}}
.spacer{flex:1}
.toplinks{display:flex;gap:14px;align-items:center;font-size:13px}
.toplinks a{color:var(--ink-2)} .toplinks a:hover{color:var(--ink)}
.views{display:flex;gap:2px;border:1px solid var(--line);border-radius:9px;padding:2px}
.views button{border:0;background:transparent;border-radius:7px;padding:4px 13px;cursor:pointer;color:var(--ink-2);font-size:13px}
.views button[aria-selected="true"]{background:var(--sel);color:var(--ink)}
.theme{border:1px solid var(--line);background:transparent;border-radius:8px;padding:4px 10px;cursor:pointer;font-size:13px;color:var(--ink-2)}

/* pipeline: the real sequence a community goes through */
.pipeline{display:flex;align-items:stretch;padding:0 24px;background:var(--panel);border-bottom:1px solid var(--line);overflow-x:auto}
.stage{position:relative;padding:12px 30px 12px 18px;min-width:150px}
.stage:first-child{padding-left:0}
.stage:not(:last-child):not(:nth-last-child(2))::after{content:"";position:absolute;right:8px;top:50%;width:9px;height:9px;border-top:1.5px solid var(--ink-3);border-right:1.5px solid var(--ink-3);transform:translateY(-50%) rotate(45deg)}
.stage .n{font-size:24px;font-variant-numeric:tabular-nums;line-height:1.1}
.stage .l{font-size:12.5px;color:var(--ink-2)}
.stage .split{font-size:12px;color:var(--ink-2)}
.stage.memory{margin-left:auto;border-left:1px solid var(--line);padding-left:22px}

/* body */
.layout{display:grid;grid-template-columns:minmax(300px,380px) 1fr;min-height:calc(100vh - 140px)}
@media (max-width:980px){.layout{grid-template-columns:1fr}}
aside{border-right:1px solid var(--line);background:var(--panel);display:flex;flex-direction:column;min-width:0;position:sticky;top:0;align-self:start;height:100vh}
.pane{display:flex;flex-direction:column;min-height:0;flex:1}
@media (max-width:980px){aside{position:static;height:auto;max-height:60vh}}
.filters{display:flex;gap:4px;padding:12px 16px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.filters button{border:1px solid transparent;background:transparent;border-radius:7px;padding:4px 9px;cursor:pointer;color:var(--ink-2);font-size:13px}
.filters button[aria-pressed="true"]{background:var(--hover);border-color:var(--line);color:var(--ink)}
.filters .c{font-variant-numeric:tabular-nums;color:var(--ink-3);margin-left:4px}
.list{list-style:none;margin:0;padding:0;overflow:auto;flex:1;min-height:0}
.list li{padding:11px 16px 11px 18px;border-bottom:1px solid var(--line);cursor:pointer;position:relative}
.list li:hover{background:var(--hover)}
.list li[aria-selected="true"]{background:var(--sel)}
.list li[aria-selected="true"]::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--proc)}
.find{padding:10px 16px;border-bottom:1px solid var(--line)}
.find input{width:100%;font:inherit;font-size:13px;color:var(--ink);background:var(--paper);border:1px solid var(--line);border-radius:7px;padding:5px 9px}
.chip.open{border-color:color-mix(in srgb,var(--proc) 50%,transparent);background:color-mix(in srgb,var(--proc) 10%,var(--panel))}
.seg{display:inline-flex;gap:2px;border:1px solid var(--line);border-radius:8px;padding:2px}
.seg button{border:0;background:transparent;border-radius:6px;padding:2px 10px;cursor:pointer;color:var(--ink-2);font-size:12.5px}
.seg button[aria-pressed="true"]{background:var(--hover);color:var(--ink)}
.tl-tools{display:flex;gap:12px;align-items:center;flex-wrap:wrap}
#map-panel{margin-bottom:22px}
#map{padding:8px 16px 4px}
svg.map{display:block;width:100%}
svg.map .cell{cursor:pointer}
svg.map .cell rect{stroke-width:0}
svg.map .cell.open rect{fill:color-mix(in srgb,var(--proc) 16%,var(--panel))}
svg.map .cell.closed rect{fill:var(--hover)}
svg.map .cell.mark rect{stroke:var(--crit);stroke-width:2}
svg.map .cell.sel rect{stroke:var(--ink);stroke-width:2.5}
svg.map .cell:hover rect{filter:brightness(.96)}
svg.map .cell:focus-visible{outline:none} svg.map .cell:focus-visible rect{stroke:var(--proc);stroke-width:2.5}
svg.map text{font-family:var(--sans);fill:var(--ink);pointer-events:none}
svg.map .cl{font-family:var(--mono);font-size:11.5px}
svg.map .cs{font-size:11px;fill:var(--ink-2)}
.ct{font-family:var(--mono);font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.cm{display:flex;gap:6px;align-items:center;margin-top:5px;flex-wrap:wrap;font-size:12px;color:var(--ink-2)}
.chip{display:inline-flex;align-items:center;gap:4px;border-radius:6px;padding:1px 7px;font-size:12px;border:1px solid var(--line);white-space:nowrap}
.chip.rule{border-color:color-mix(in srgb,var(--crit) 45%,transparent);color:var(--ink)}
.chip.rule::before{content:"";width:7px;height:7px;border-radius:50%;border:2px solid var(--crit)}
.chip.ai{border-color:color-mix(in srgb,var(--model) 55%,transparent);background:var(--model-soft)}
.chip.ai::before{content:"";width:7px;height:7px;background:var(--model);transform:rotate(45deg)}
.vd{display:inline-flex;align-items:center;gap:5px;font-size:12px}
.vd svg{width:13px;height:13px;flex:none}
.empty{padding:28px 20px;color:var(--ink-2);font-size:13.5px}
.daily{border-top:1px solid var(--line);padding:12px 16px 14px}
.daily h3{font-size:13px;font-weight:600;margin:0 0 6px}
.legend{display:flex;gap:12px;font-size:12px;color:var(--ink-2);flex-wrap:wrap}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}

/* case file */
main{padding:22px 28px 40px;min-width:0}
.headline{font-family:var(--serif);font-size:25px;line-height:1.25;margin:0 0 6px;max-width:44ch}
.cmdline{font-family:var(--mono);font-size:13px;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:7px 11px;word-break:break-all;max-width:110ch}
.facts{display:flex;gap:28px;margin:14px 0 18px;flex-wrap:wrap;font-size:13px}
.facts dt{color:var(--ink-2);font-size:12px} .facts dd{margin:0}
.meters{display:flex;gap:18px;flex-wrap:wrap}
.meter{width:120px}
.meter .bar{position:relative;height:6px;border-radius:3px;background:var(--hover);margin-top:4px;overflow:visible}
.meter .fill{position:absolute;left:0;top:0;bottom:0;border-radius:3px;background:var(--ink-2)}
.meter.over .fill{background:var(--ink)}
.meter .tick{position:absolute;top:-3px;width:2px;height:12px;background:var(--crit)}
.meter .lbl{display:flex;justify-content:space-between;font-size:12px}

.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px}
.tl-wrap{overflow:auto;position:relative}
.tl-head{display:flex;justify-content:space-between;align-items:baseline;padding:12px 16px 0;gap:12px;flex-wrap:wrap}
.tl-head h2{font-size:15px;margin:0;font-weight:600}
.tl-note{font-size:12.5px;color:var(--ink-2)}
svg.tl{display:block}
svg.tl text{font-family:var(--sans);fill:var(--ink)}
svg.tl .lane-label{fill:var(--ink-2);font-size:12px}
svg.tl .lane-bg{fill:var(--hover)}
svg.tl .tick{fill:var(--ink-3);font-size:11px;font-variant-numeric:tabular-nums}
svg.tl .gap rect{fill:var(--panel)}
svg.tl .gap path{stroke:var(--ink-3);fill:none;stroke-width:1.2}
svg.tl .gap text{fill:var(--ink-2);font-size:11.5px}
svg.tl .edge{fill:none;stroke:var(--ink-3);stroke-width:1.4;opacity:.75}
svg.tl .edge.syn{stroke:var(--ghost);stroke-width:2;stroke-dasharray:6 4;opacity:1}
svg.tl .edge.hi{stroke:var(--ink);opacity:1;stroke-width:2}
svg.tl .edge.syn.hi{stroke:var(--ghost)}
svg.tl .elabel{font-size:11px;fill:var(--ink-2);paint-order:stroke;stroke:var(--panel);stroke-width:4px}
svg.tl .elabel.syn{fill:var(--ghost);font-weight:600}
svg.tl .node{cursor:pointer}
svg.tl .node .nl{font-size:11.5px;paint-order:stroke;stroke:var(--panel);stroke-width:4px}
svg.tl .node.out{opacity:.45}
svg.tl .node.dim{opacity:.25}
svg.tl .node:focus-visible{outline:none}
svg.tl .node:focus-visible .shape,svg.tl .node.sel .shape{stroke:var(--ink);stroke-width:2.5}
.tl-legend{display:flex;gap:16px;flex-wrap:wrap;padding:10px 16px 14px;border-top:1px solid var(--line);font-size:12px;color:var(--ink-2)}
.tl-legend span{display:inline-flex;align-items:center;gap:6px}
.tl-legend svg{width:18px;height:18px}

.two{display:grid;grid-template-columns:1.2fr 1fr;gap:18px;margin-top:18px}
@media (max-width:1200px){.two{grid-template-columns:1fr}}
.two .panel{padding:16px 18px}
.two h2{font-size:15px;margin:0 0 10px;font-weight:600}
.verdict-row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
.vbadge{display:inline-flex;align-items:center;gap:6px;border-radius:7px;padding:3px 10px;font-weight:600;font-size:13px}
.vbadge svg{width:15px;height:15px}
.vbadge.malicious{background:var(--crit-soft)} .vbadge.benign{background:var(--good-soft)}
.vbadge.inconclusive,.vbadge.review{background:var(--warn-soft)} .vbadge.pending{background:var(--hover)}
.conf{font-size:12.5px;color:var(--ink-2)}
.report{font-size:14px;line-height:1.6;max-width:72ch}
.report p{margin:.4em 0} .report ul{margin:.3em 0;padding-left:1.2em}
.report code{font-family:var(--mono);font-size:12.5px;background:var(--hover);padding:0 4px;border-radius:4px}
.cited{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}
.cited button{border:1px solid color-mix(in srgb,var(--model) 50%,transparent);background:var(--model-soft);border-radius:6px;padding:1px 8px;cursor:pointer;font-family:var(--mono);font-size:12px}
dl.kv{display:grid;grid-template-columns:max-content 1fr;gap:5px 14px;margin:0;font-size:13px}
dl.kv dt{color:var(--ink-2)} dl.kv dd{margin:0;word-break:break-all}
.pl-h{font-size:13px;font-weight:600;margin:14px 0 6px}
pre.payload{font-family:var(--mono);font-size:12px;line-height:1.5;background:var(--hover);border:1px solid var(--line);border-radius:8px;padding:9px 11px;margin:0;max-height:320px;overflow:auto;white-space:pre-wrap;word-break:break-all}
.tip{position:fixed;pointer-events:none;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:8px 10px;font-size:12.5px;max-width:420px;box-shadow:0 6px 24px rgba(15,23,42,.14);display:none;z-index:10}
.tip b{display:block;margin-bottom:2px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
.banner{margin:0 0 16px;padding:10px 14px;border-radius:8px;background:var(--warn-soft);border:1px solid var(--warn);font-size:13.5px;display:none}
</style></head>
<body>
<header>
  <div class="brand">keXDR<small>host and network provenance</small></div>
  <div id="sensor" class="sensor" role="status"><span class="dot"></span><span id="sensor-t">Checking the sensor</span></div>
  <span id="sensor-sub" class="muted" style="font-size:12.5px"></span>
  <div class="spacer"></div>
  <nav class="views" role="tablist" aria-label="Views" id="views">
    <button type="button" role="tab" data-v="cases" aria-selected="true">Cases</button>
    <button type="button" role="tab" data-v="graph" aria-selected="false">Whole graph</button>
  </nav>
  <div class="toplinks"><span id="updated" class="muted"></span>
  <button class="theme" id="theme" type="button">Dark</button></div>
</header>
<section class="pipeline" id="pipeline" aria-label="How communities move through the pipeline"></section>
<div class="layout">
  <aside>
   <div class="pane" id="pane-cases">
    <div class="filters" role="group" aria-label="Which cases to list">
      <button type="button" data-f="alerts" aria-pressed="true"><span class="fl">Alerts</span><span class="c" id="c-alerts"></span></button>
      <button type="button" data-f="all" aria-pressed="false"><span class="fl">All</span><span class="c" id="c-all"></span></button>
      <button type="button" data-f="wait" aria-pressed="false"><span class="fl">Waiting</span><span class="c" id="c-wait"></span></button>
      <button type="button" data-f="review" aria-pressed="false"><span class="fl">For analysts</span><span class="c" id="c-review"></span></button>
    </div>
    <ul id="cases" class="list" role="listbox" aria-label="Cases"></ul>
    <div class="daily">
      <h3 id="daily-h">Alerts per day</h3>
      <div id="daily"></div>
      <div class="legend" id="daily-legend"></div>
    </div>
   </div>
   <div class="pane" id="pane-graph" hidden>
    <div class="filters" role="group" aria-label="Which communities to list">
      <button type="button" data-g="all" aria-pressed="true">All<span class="c" id="g-all"></span></button>
      <button type="button" data-g="open" aria-pressed="false">Open<span class="c" id="g-open"></span></button>
      <button type="button" data-g="marks" aria-pressed="false">Rule marks<span class="c" id="g-marks"></span></button>
      <button type="button" data-g="model" aria-pressed="false">Flagged by the model<span class="c" id="g-model"></span></button>
    </div>
    <div class="find"><input id="g-find" type="search" placeholder="Find a command, path or address" aria-label="Find a command, path or address"></div>
    <ul id="comms" class="list" role="listbox" aria-label="Communities"></ul>
    <div class="daily"><h3>The graph</h3><div id="g-sum" class="muted" style="font-size:12.5px"></div></div>
   </div>
  </aside>
  <main id="case">
    <div class="banner" id="banner"></div>
    <section class="panel" id="map-panel" hidden>
      <div class="tl-head"><h2>Every community in the graph</h2><span class="tl-note" id="map-note"></span></div>
      <div id="map"></div>
      <div class="tl-legend" id="map-legend"></div>
    </section>
    <div class="empty" id="case-empty">Select a case on the left to see how it unfolded.</div>
    <div id="case-body" hidden>
      <h1 class="headline" id="c-head"></h1>
      <div class="cmdline" id="c-cmd"></div>
      <dl class="facts">
        <div><dt>Closed</dt><dd id="c-closed"></dd></div>
        <div><dt>Entities</dt><dd id="c-size"></dd></div>
        <div><dt id="c-why">Why it was flagged</dt><dd><div class="meters" id="c-meters"></div></dd></div>
      </dl>
      <section class="panel">
        <div class="tl-head"><h2 id="tl-h">How it unfolded</h2><div class="tl-tools"><span class="tl-note" id="tl-note"></span>
          <div class="seg" role="group" aria-label="Layout"><button type="button" data-l="timeline" aria-pressed="true">Timeline</button><button type="button" data-l="network" aria-pressed="false">Links</button></div></div></div>
        <div class="tl-wrap" id="tl-wrap"></div>
        <div class="tl-legend" id="tl-legend"></div>
      </section>
      <div class="two">
        <section class="panel"><h2>The model's report</h2><div id="c-verdict"></div></section>
        <section class="panel"><h2 id="d-title">Entity</h2><div id="c-detail" class="muted">Select an entity in the timeline.</div></section>
      </div>
    </div>
  </main>
</div>
<div class="tip" id="tip" role="tooltip"></div>
<script>
"use strict";
const $ = id => document.getElementById(id);
const SVGNS = "http://www.w3.org/2000/svg";
function el(tag, attrs, text){ const e=document.createElement(tag); if(attrs) for(const [k,v] of Object.entries(attrs)){ if(k==='class') e.className=v; else e.setAttribute(k,v);} if(text!==undefined&&text!==null) e.textContent=String(text); return e; }
function sv(tag, attrs, text){ const e=document.createElementNS(SVGNS,tag); if(attrs) for(const [k,v] of Object.entries(attrs)) e.setAttribute(k,v); if(text!==undefined&&text!==null) e.textContent=String(text); return e; }
function utc(ts, withDate=true){ if(!ts) return ''; const s=new Date(ts*1000).toISOString(); return withDate ? s.slice(0,16).replace('T',' ') : s.slice(11,19); }
function ago(sec){ if(sec==null) return ''; sec=Math.max(0,Math.round(sec)); if(sec<90) return sec+' s ago'; if(sec<5400) return Math.round(sec/60)+' min ago'; if(sec<172800) return Math.round(sec/3600)+' h ago'; return Math.round(sec/86400)+' days ago'; }
function span(sec){ sec=Math.abs(sec); const d=Math.floor(sec/86400), h=Math.floor(sec%86400/3600), m=Math.round(sec%3600/60);
  if(d) return d+' d '+(h?h+' h ':'')+'later'; if(h) return h+' h '+(m?m+' min ':'')+'later'; return m+' min later'; }
function trunc(s,n){ s=String(s||''); return s.length>n ? s.slice(0,n-1)+'…' : s; }
function base(p){ p=String(p||''); if(/^\[[^\]]*\]$/.test(p)) return p;   // [kworker/0:1]: a thread name, not a path
  const i=p.lastIndexOf('/'); return i>=0&&i<p.length-1 ? p.slice(i+1) : p; }

// theme: the viewer's choice, kept in this browser only
(function(){ let t=null; try{ t=localStorage.getItem('kexdr-theme'); }catch(e){}
  if(!t) t = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  setTheme(t); $('theme').addEventListener('click',()=>setTheme(document.documentElement.dataset.theme==='dark'?'light':'dark',true)); })();
function setTheme(t, save){ document.documentElement.dataset.theme=t; $('theme').textContent = t==='dark' ? 'Light' : 'Dark';
  if(save){ try{ localStorage.setItem('kexdr-theme',t); }catch(e){} } }

// verdict vocabulary: status colour + icon + words, never colour alone
const ICON = {
  malicious:'M7.5 1 14 13H1z M7.5 5v4 M7.5 10.6v.4', benign:'M2.5 7.5 6 11l6.5-7', inconclusive:'M7.5 1.5a6 6 0 1 0 0 12a6 6 0 1 0 0-12 M5.5 6a2 2 0 1 1 2.6 1.9c-.4.2-.6.5-.6 1v.4 M7.5 11v.4',
  review:'M2 4h11v7H6l-3 2.5V11H2z', pending:'M7.5 1.5a6 6 0 1 0 0 12a6 6 0 1 0 0-12 M7.5 4v4l2.5 1.5'};
const VCOLOR = {malicious:'var(--crit)', suspicious:'var(--serious)', benign:'var(--good)', inconclusive:'var(--warn)', review:'var(--serious)', pending:'var(--ink-3)'};
function vkind(v){ if(!v) return 'pending'; if(v.action==='discarded_to_human_review'||v.action==='no_verdict_human_review') return 'review';
  return ['malicious','suspicious','benign','inconclusive'].includes(v.verdict) ? v.verdict : 'review'; }
const VWORD = {malicious:'Malicious', suspicious:'Suspicious', benign:'Benign', inconclusive:'Undecided', review:'For analysts', pending:'Not reviewed'};
ICON.suspicious = ICON.malicious;
function icon(kind){ const s=sv('svg',{viewBox:'0 0 15 15','aria-hidden':'true'});
  s.appendChild(sv('path',{d:ICON[kind],fill:'none',stroke:VCOLOR[kind],'stroke-width':'1.8','stroke-linecap':'round','stroke-linejoin':'round'})); return s; }
function vtag(v, cls){ const k=vkind(v); const d=el('span',{class:cls||'vd'}); d.appendChild(icon(k)); d.appendChild(document.createTextNode(VWORD[k])); if(cls) d.classList.add(k); return d; }
function headline(c){
  if(c.headline) return c.headline;
  const rule = c.alerts.some(a=>a.reason==='rule'), v=c.verdict, a=v&&v.action;
  if(a==='escalated') return 'The model raised an alert the rules did not';
  if(a==='alert_confirmed') return 'Rule alert, and the model agrees it is malicious';
  if(a==='verdict_recorded_alert_kept') return 'Rule alert; the model judged it benign';
  if(a==='withheld') return 'Rule alert withheld after a confident benign verdict';
  if(a==='alert_kept') return 'Rule alert; the model could not decide';
  if(a==='no_alert') return v.verdict==='benign' ? 'No alert: the model judged it benign' : 'No alert: the model could not decide';
  if(a==='discarded_to_human_review') return 'Handed to analysts: the model\'s report cited entities it was not shown';
  if(a==='no_verdict_human_review') return 'Handed to analysts: the model gave no verdict';
  if(v && !a){   // a verdict with no orchestrator action recorded
    const w={malicious:'judged it malicious',suspicious:'found it suspicious',benign:'judged it benign',inconclusive:'could not decide'}[v.verdict]||'reviewed it';
    return (rule ? 'Rule marks, and the model ' : 'The model ')+w; }
  return rule ? 'Rule alert, waiting for the model' : 'Flagged, waiting for the model';
}

// --------------------------------------------------------------- state & queue
let STATE=null, FILTER='alerts', SELECTED=null, CASE=null, CASE_SIG='', SEL_NODE=null;
let VIEW='cases', GRAPH=null, GFILTER='all', GSEL=null, GFIND='';
// each view keeps its own layout: cases read best in time order, the graph by its links
const LAYOUTS={cases:'timeline',graph:'network'};
try{ for(const v in LAYOUTS) LAYOUTS[v]=localStorage.getItem('kexdr-layout-'+v)||LAYOUTS[v]; }catch(e){}
function curSel(){ return VIEW==='graph' ? GSEL : SELECTED; }
document.querySelectorAll('#pane-cases .filters button').forEach(b=>b.addEventListener('click',()=>{
  FILTER=b.dataset.f; document.querySelectorAll('#pane-cases .filters button').forEach(x=>x.setAttribute('aria-pressed', x===b?'true':'false')); renderQueue(); }));
function inFilter(c,f){ if(f==='all') return true; if(f==='alerts') return c.alerts.length>0;
  if(f==='wait') return !c.triaged; if(f==='review') return vkind(c.verdict)==='review'; return true; }

async function refresh(){
  let s; try{ s = await (await fetch('/api/state',{cache:'no-store'})).json(); }
  catch(e){ $('updated').textContent='Cannot reach the dashboard server'; return; }
  STATE=s; $('updated').textContent = 'Updated '+new Date().toLocaleTimeString();
  const c=s.collector||{}, box=$('sensor');
  if(!c.last_heartbeat){ box.className='sensor warn'; $('sensor-t').textContent='No heartbeat from the sensor yet'; $('sensor-sub').textContent='Start the probe, or check the log folder'; }
  else if(c.possibly_detached){ box.className='sensor bad'; $('sensor-t').textContent= c.exec_hook_alive===false ? 'Sensor hook detached' : 'Sensor silent';
    $('sensor-sub').textContent='Last heartbeat '+ago(c.seconds_since); }
  else { box.className='sensor ok'; $('sensor-t').textContent = c.network_bound===false ? 'Sensor live, system calls only' : 'Sensor live';
    $('sensor-sub').textContent='Heartbeat '+ago(c.seconds_since); }
  const k=s.counts||{};
  const stages = [
    {n:k.candidates||0, l:'Communities closed and filed'}, {n:k.awaiting||0, l:'Waiting for the model'},
    {n:(k.rule||0)+(k.escalation||0), l:'Alerts raised', sub:(k.rule||0)+' by rules, '+(k.escalation||0)+' by the model'},
    {n:k.review||0, l:'Handed to analysts'}, {n:k.tombstones||0, l:'Exited processes remembered', memory:true}];
  const pl=$('pipeline'); pl.replaceChildren();
  for(const st of stages){ const d=el('div',{class:'stage'+(st.memory?' memory':'')}); d.appendChild(el('div',{class:'n'},st.n));
    d.appendChild(el('div',{class:'l'},st.l)); if(st.sub) d.appendChild(el('div',{class:'split'},st.sub)); pl.appendChild(d); }
  const lg=$('daily-legend'); lg.replaceChildren();
  const series = [{key:'rule',label:'Rule alerts',color:'var(--ink-3)'},{key:'escalation',label:'Raised by the model',color:'var(--model)'}];
  if(series.length>1) for(const se of series){ const sp=el('span'); const i=el('i'); i.style.background=se.color; sp.appendChild(i); sp.appendChild(document.createTextNode(se.label)); lg.appendChild(sp); }
  const ban=$('banner'); if(s.waiting){ ban.style.display='block'; ban.textContent='Waiting for data: '+s.waiting+'.'; } else ban.style.display='none';
  for(const f of ['alerts','all','wait','review']) $('c-'+f).textContent=(s.cases||[]).filter(x=>inFilter(x,f)).length;
  renderQueue(); renderDaily(s.daily||[]);
  if(VIEW!=='cases') return;
  if(!SELECTED){ const first=(s.cases||[]).find(x=>inFilter(x,FILTER)) || (s.cases||[])[0]; if(first) select(first.id); }
  else { const cur=(s.cases||[]).find(x=>x.id===SELECTED); const sig=cur?JSON.stringify([cur.verdict,cur.alerts]):''; if(sig!==CASE_SIG) loadCase(SELECTED); }
}

function renderQueue(){
  const ul=$('cases'); ul.replaceChildren(); if(!STATE) return;
  const list=(STATE.cases||[]).filter(c=>inFilter(c,FILTER));
  if(!list.length){ const li=el('li',{class:'empty'});
    li.textContent = FILTER==='alerts' ? 'No alerts. Communities that close without a rule mark or an escalation stay under All cases.'
      : FILTER==='wait' ? 'Nothing is waiting: the model has seen every closed community.'
      : FILTER==='review' ? 'Nothing has been handed to analysts.'
      : 'No closed communities yet. A community is filed 30 minutes after its last activity.';
    li.style.cursor='default'; ul.appendChild(li); return; }
  for(const c of list){
    const li=el('li',{role:'option',tabindex:'0','aria-selected':c.id===SELECTED?'true':'false'});
    li.appendChild(el('div',{class:'ct',title:c.title||c.id}, c.title||c.id));
    const m=el('div',{class:'cm'}); m.appendChild(el('span',null,utc(c.closed_ts)));
    if(c.alerts.some(a=>a.reason==='rule')) m.appendChild(el('span',{class:'chip rule'},'Rule alert'));
    if(c.alerts.some(a=>a.reason==='escalation')) m.appendChild(el('span',{class:'chip ai'},'Raised by the model'));
    m.appendChild(vtag(c.verdict)); li.appendChild(m);
    li.addEventListener('click',()=>select(c.id)); li.addEventListener('keydown',e=>{ if(e.key==='Enter'||e.key===' '){ e.preventDefault(); select(c.id);} });
    ul.appendChild(li);
  }
}

function renderDaily(rows){
  const box=$('daily'); box.replaceChildren(); if(!rows.length){ box.appendChild(el('div',{class:'muted',style:'font-size:12.5px'},'No alerts yet.')); return; }
  const SER = [{key:'rule',label:'rule alert',color:'var(--ink-3)'},{key:'escalation',label:'raised by the model',color:'var(--model)'}];
  const days=[...new Set(rows.map(r=>r.day))].sort().slice(-30);
  const by={}; for(const r of rows){ (by[r.day]=by[r.day]||{})[r.reason]=r.n; }
  const W=340,H=70, slot=W/days.length, bw=Math.max(3,Math.min(22,slot*0.62)), max=Math.max(1,...days.map(d=>SER.reduce((a,se)=>a+(by[d][se.key]||0),0)));
  const s=sv('svg',{viewBox:`0 0 ${W} ${H+16}`,width:'100%',role:'img','aria-label':'Alerts per day, rule alerts and model escalations'});
  s.appendChild(sv('line',{x1:0,x2:W,y1:H,y2:H,stroke:'var(--line)'}));
  days.forEach((d,i)=>{ const x=i*slot+(slot-bw)/2;
    const g=sv('g'); const unit=(H-8)/max; let top=H;
    for(const se of SER){ const v=by[d][se.key]||0; if(!v) continue; const h=v*unit;
      if(top<H) top-=2; g.appendChild(sv('rect',{x,y:top-h,width:bw,height:Math.max(h,1.5),rx:2,fill:se.color})); top-=h; }
    g.appendChild(sv('rect',{x:i*slot,y:0,width:slot,height:H,fill:'transparent'}));
    g.addEventListener('mousemove',ev=>tip(ev,d,SER.map(se=>`${by[d][se.key]||0} ${se.label}`)));
    g.addEventListener('mouseleave',hideTip); s.appendChild(g); });
  s.appendChild(sv('text',{x:days.length>1?0:slot/2,y:H+13,'text-anchor':days.length>1?'start':'middle',fill:'var(--ink-3)','font-size':10.5},days[0]));
  if(days.length>1) s.appendChild(sv('text',{x:W,y:H+13,'text-anchor':'end',fill:'var(--ink-3)','font-size':10.5},days[days.length-1]));
  box.appendChild(s);
}

// --------------------------------------------------------------- case file
function select(id){ SELECTED=id; SEL_NODE=null; document.querySelectorAll('#cases li[role=option]').forEach((li,i)=>{});
  renderQueue(); loadCase(id); }
async function loadCase(id){
  const src = VIEW==='graph' ? '&src=graph' : '';
  let c; try{ const r=await fetch('/api/case?id='+encodeURIComponent(id)+src,{cache:'no-store'}); if(!r.ok) throw 0; c=await r.json(); }
  catch(e){ if(VIEW==='graph'&&GSEL===id){ $('case-body').hidden=true; $('case-empty').hidden=false; $('case-empty').textContent='This community is no longer in the graph.'; } return; }
  if(curSel()!==id) return;
  CASE=c; CASE_SIG=JSON.stringify([c.verdict?{verdict:c.verdict.verdict,confidence:c.verdict.confidence,action:c.verdict.action}:null,c.alerts.map(a=>({reason:a.reason,status:a.status,ts:a.ts}))]);
  const cur=(STATE&&STATE.cases||[]).find(x=>x.id===id); if(cur) CASE_SIG=JSON.stringify([cur.verdict,cur.alerts]);
  $('case-empty').hidden=true; $('case-body').hidden=false;
  $('c-head').textContent=headline(c); $('c-cmd').textContent=c.title||c.id; $('c-cmd').title=c.id;
  $('c-closed').textContent=utc(c.closed_ts)+' UTC';
  const own=c.nodes.filter(n=>!n.outside).length, out=c.nodes.length-own;
  $('c-size').textContent=(c.hidden ? (own+c.hidden)+', the '+own+' that matter most drawn' : own)+(out?' (+'+out+' from neighbouring communities)':'');
  renderMeters(c); renderGraph(c); renderVerdict(c);
  const main=c.nodes.find(n=>!n.outside&&n.group==='proc'&&n.marks.length)||c.nodes.find(n=>!n.outside&&n.group==='proc')||c.nodes[0];
  showNode(SEL_NODE&&c.nodes.find(n=>n.id===SEL_NODE)||main);
}

const THETA={ghost:.5,memory:.7,network:.6};
function renderMeters(c){
  const box=$('c-meters'); box.replaceChildren(); const sc=c.scores||{};
  $('c-why').textContent = c.facts ? 'What it holds' : 'Why it was flagged';
  if(c.facts){ for(const f of c.facts){ const m=el('div',{class:'meter'}); const l=el('div',{class:'lbl'});
      l.appendChild(el('span',null,f.label)); l.appendChild(el('b',null,f.value)); m.appendChild(l);
      if(f.note) m.appendChild(el('div',{class:'mono muted',style:'font-size:11.5px;margin-top:3px'},f.note)); box.appendChild(m); } return; }
  const marks=[...new Set(c.nodes.filter(n=>!n.outside).flatMap(n=>n.marks))];
  const rm=el('div',{class:'meter'}); rm.appendChild(el('div',{class:'lbl'},'')); rm.firstChild.appendChild(el('span',null,'Rule marks')); rm.firstChild.appendChild(el('b',null,sc.rule_marks||0));
  const hints=[...new Set(c.nodes.filter(n=>!n.outside).flatMap(n=>n.hints||[]))].filter(h=>!marks.includes(h));
  rm.appendChild(el('div',{class:'mono muted',style:'font-size:11.5px;margin-top:3px'},(marks.length?marks.join(', '):'none')+(hints.length?'; hints: '+hints.join(', '):''))); box.appendChild(rm);
  for(const [k,name] of [['ghost','Recalled'],['memory','Memory signal'],['network','Network risk']]){
    const v=+(sc[k]||0), m=el('div',{class:'meter'+(v>THETA[k]?' over':'')});
    const l=el('div',{class:'lbl'}); l.appendChild(el('span',null,name)); l.appendChild(el('b',null,v.toFixed(1))); m.appendChild(l);
    const bar=el('div',{class:'bar',title:`flagged above ${THETA[k]}`}); const f=el('div',{class:'fill'}); f.style.width=(v*100)+'%'; bar.appendChild(f);
    const t=el('div',{class:'tick'}); t.style.left=`calc(${THETA[k]*100}% - 1px)`; bar.appendChild(t); m.appendChild(bar); box.appendChild(m); }
}

// the timeline: time left to right, one lane per kind of entity, long gaps folded
const LANES=[['ghost','Recalled from memory'],['proc','Processes'],['obj','Files and memory'],['net','Network']];
function laneOf(n){ return n.group==='ghost'?'ghost':n.group==='proc'?'proc':(n.group==='net'||n.group==='net_in_agg'||n.group==='gw'||n.group==='src'||n.group==='host')?'net':'obj'; }
function nodeName(n){ if(n.group==='net'||n.group==='gw') return n.logical_dst ? n.logical_dst+(n.port?':'+n.port:'') : n.name;
  if(n.group==='proc'||n.group==='ghost') return n.cmd ? (base(String(n.cmd).split(' ')[0])||n.name) : (n.path ? base(n.path) : n.name); return base(n.path||n.name); }
function kindWord(n){ return {proc:'Process',ghost:'Recalled from memory',file:'File',memobj:'Memory object',net:'Network destination',net_in_agg:'Inbound source',gw:'Gateway',src:'Inbound peer',host:'This host'}[n.group]||n.group; }

function renderTimeline(c){
  const wrap=$('tl-wrap'); wrap.replaceChildren();
  const nodes=c.nodes.map(n=>Object.assign({},n,{t:(n.t==null?c.closed_ts:n.t)}));
  if(!nodes.length){ wrap.appendChild(el('div',{class:'empty'},'This case has no entities to draw.')); return; }
  nodes.sort((a,b)=>a.t-b.t);
  // columns: events within a second share one; a pause of 30 min or more is folded
  // events closer than `win` seconds share a column; the window widens until the
  // case fits in a readable number of columns
  let cols=[], gaps=0;
  for(const win of [0,1,5,30,120,600,3600]){
    cols=[]; gaps=0;
    for(const n of nodes){ const last=cols[cols.length-1];
      if(last && n.t-last.t0<=win){ last.items.push(n); last.t1=n.t; }
      else { const gap = last && n.t-last.t1>=1800 ? n.t-last.t1 : 0; if(gap) gaps++; cols.push({t0:n.t,t1:n.t,items:[n],gap}); } }
    if(cols.length<=36) break; }
  const laneIdx=Object.fromEntries(LANES.map((l,i)=>[l[0],i]));
  const used=LANES.filter(l=>nodes.some(n=>laneOf(n)===l[0]));
  const rowsPer={}; for(const l of used) rowsPer[l[0]]=1;
  for(const col of cols){ const cnt={}; for(const n of col.items){ const L=laneOf(n); n._row=(cnt[L]=(cnt[L]||0)+1)-1; rowsPer[L]=Math.max(rowsPer[L],cnt[L]); } }
  const LEFT=150, TOP=34, ROWH=58, LANEPAD=10, GAPW=96;
  const avail=Math.max(420,(wrap.clientWidth||900)-LEFT-30);
  const labW=Math.max(...nodes.map(n=>Math.min(n.similar?15:20,String(nodeName(n)).length)+(n.similar?String(n.similar).length+2:0)))*6.4+16;
  const COLW=Math.max(Math.max(92,Math.min(150,labW)),Math.min(150,(avail-gaps*GAPW)/Math.max(1,cols.length)));
  let x=LEFT+COLW/2; const gapMarks=[];
  cols.forEach((col,i)=>{ if(col.gap){ gapMarks.push({x:x-COLW/2+GAPW/2-6,gap:col.gap}); x+=GAPW; } col.x=x; x+=COLW; });
  const width=Math.max(x-COLW/2+30, avail+LEFT);
  let y=TOP; const laneY={};
  for(const [k] of used){ laneY[k]={y0:y,h:rowsPer[k]*ROWH+LANEPAD*2}; y+=laneY[k].h+6; }
  const height=y+6;
  const s=sv('svg',{class:'tl',width,height,viewBox:`0 0 ${width} ${height}`,role:'img','aria-label':'Timeline of the case: entities by kind over time'});
  // lanes
  for(const [k,name] of used){ const L=laneY[k];
    s.appendChild(sv('rect',{class:'lane-bg',x:0,y:L.y0,width,height:L.h,rx:6,opacity:.55}));
    const t=sv('text',{class:'lane-label',x:14,y:L.y0+L.h/2+4},name); s.appendChild(t); }
  // positions
  const pos={};
  for(const col of cols) for(const n of col.items){ const L=laneY[laneOf(n)]; const rows=rowsPer[laneOf(n)];
    const yy=L.y0+LANEPAD+ROWH/2-6+n._row*ROWH + (rows>1?0:(L.h-LANEPAD*2-ROWH)/2);
    pos[n.id]={x:col.x,y:yy,n}; }
  // time ticks: the first column, and the first after each fold or day change
  let lastDay='';
  cols.forEach((col,i)=>{ const day=utc(col.t0).slice(0,10); if(i===0||col.gap||day!==lastDay||cols.length<=12){
      s.appendChild(sv('text',{class:'tick',x:col.x,y:16,'text-anchor':'middle'},(day!==lastDay?day.slice(5)+' ':'')+utc(col.t0,false).slice(0,5))); lastDay=day; } });
  // folds
  for(const g of gapMarks){ const gg=sv('g',{class:'gap'});
    gg.appendChild(sv('rect',{x:g.x-14,y:TOP-6,width:28,height:height-TOP}));
    for(const dx of [-6,6]){ let d=`M${g.x+dx} ${TOP-4}`; for(let yy=TOP-4; yy<height-4; yy+=10) d+=` l${dx>0?4:-4} 5 l${dx>0?-4:4} 5`; gg.appendChild(sv('path',{d})); }
    const lbl=sv('text',{x:g.x,y:TOP-12,'text-anchor':'middle'},span(g.gap)); gg.appendChild(lbl); s.appendChild(gg); }
  // edges
  const edgeEls=[]; const eg=sv('g');
  // name the recalled links on the drawing only while they are few; the legend and the
  // tooltips carry the rest
  const synCount=c.edges.filter(e=>e.synthetic).length, labelSyn=synCount<=4;
  for(const e of c.edges){ const a=pos[e.from], b=pos[e.to]; if(!a||!b) continue;
    let d, lx, ly;
    if(e.from===e.to){ d=`M${a.x-7} ${a.y-11} C ${a.x-28} ${a.y-50}, ${a.x+28} ${a.y-50}, ${a.x+7} ${a.y-11}`; lx=a.x; ly=a.y-46; }
    else { const dx=b.x-a.x, dy=b.y-a.y, same=Math.abs(dx)<4;
      const c1 = same ? [a.x+42, a.y+dy*0.3] : [a.x+dx*0.5, a.y];
      const c2 = same ? [b.x+42, b.y-dy*0.3] : [b.x-dx*0.5, b.y];
      const pull=(p,c,r)=>{ const vx=c[0]-p.x, vy=c[1]-p.y, L=Math.hypot(vx,vy)||1; return [p.x+vx/L*r, p.y+vy/L*r]; };
      const s0=pull(a,c1,14), e0=pull(b,c2,16);
      d=`M${s0[0]} ${s0[1]} C ${c1[0]} ${c1[1]}, ${c2[0]} ${c2[1]}, ${e0[0]} ${e0[1]}`;
      // a label sits nearer the effect than the cause, clear of any fold
      lx = same ? a.x+40 : a.x+dx*0.72; ly = same ? (a.y+b.y)/2 : a.y+dy*0.8-8; }
    const p=sv('path',{class:'edge'+(e.synthetic?' syn':''),d,'marker-end':e.from===e.to?'':'url(#arr'+(e.synthetic?'s':'')+')'});
    const t=sv('title',null,e.label+(e.attribution?' ('+e.attribution+')':'')); p.appendChild(t); eg.appendChild(p);
    edgeEls.push({e,p});
    if((e.synthetic && labelSyn) || e.from===e.to)
      eg.appendChild(sv('text',{class:'elabel'+(e.synthetic?' syn':''),x:lx,y:ly,'text-anchor':'middle'},e.label)); }
  const defs=sv('defs');
  for(const [id,col] of [['arr','var(--ink-3)'],['arrs','var(--ghost)']]){ const m=sv('marker',{id,viewBox:'0 0 10 10',refX:'9',refY:'5',markerWidth:'7',markerHeight:'7',orient:'auto'});
    m.appendChild(sv('path',{d:'M0 0 L10 5 L0 10 z',fill:col})); defs.appendChild(m); }
  s.appendChild(defs); s.appendChild(eg);
  // nodes
  const cited=new Set((c.verdict&&c.verdict.cited)||[]);
  const nodeEls={};
  for(const id in pos){ const {x:nx,y:ny,n}=pos[id]; const g=drawNode(n,nx,ny,cited); s.appendChild(g); nodeEls[id]={g,n}; }
  wrap.appendChild(s);
  renderTimeline.edges=edgeEls; renderTimeline.nodes=nodeEls;
  // note and legend
  const syn=c.edges.filter(e=>e.synthetic).length;
  $('tl-note').textContent = (gaps ? gaps+' pause'+(gaps>1?'s':'')+' of 30 min or more folded. ' : '') + (syn ? syn+' link'+(syn>1?'s':'')+' restored from memory.' : '');
  renderLegend();
}
function renderLegend(){
  const lg=$('tl-legend'); lg.replaceChildren();
  const item=(draw,label)=>{ const sp=el('span'); const g=sv('svg',{viewBox:'0 0 18 18','aria-hidden':'true'}); draw(g); sp.appendChild(g); sp.appendChild(document.createTextNode(label)); lg.appendChild(sp); };
  item(g=>g.appendChild(sv('circle',{cx:9,cy:9,r:6,fill:'var(--proc)'})),'Process');
  item(g=>g.appendChild(sv('circle',{cx:9,cy:9,r:6,fill:'none',stroke:'var(--ghost)','stroke-width':2,'stroke-dasharray':'3 2'})),'Recalled from memory');
  item(g=>g.appendChild(sv('rect',{x:3,y:3,width:12,height:12,rx:2,fill:'var(--obj)'})),'File');
  item(g=>g.appendChild(sv('rect',{x:4,y:4,width:10,height:10,rx:1,fill:'var(--net)',transform:'rotate(45 9 9)'})),'Network');
  item(g=>g.appendChild(sv('path',{d:'M1 9 H17',stroke:'var(--ghost)','stroke-width':2,'stroke-dasharray':'4 3'})),'Link restored from memory');
  item(g=>g.appendChild(sv('circle',{cx:9,cy:9,r:7,fill:'none',stroke:'var(--crit)','stroke-width':2})),'Rule mark (alert)');
  item(g=>g.appendChild(sv('circle',{cx:9,cy:9,r:7,fill:'none',stroke:'var(--warn)','stroke-width':2,'stroke-dasharray':'3 3'})),'Priority hint (no alert)');
  item(g=>g.appendChild(sv('circle',{cx:9,cy:9,r:4.5,fill:'var(--model)'})),'Cited by the model');
  item(g=>{ g.appendChild(sv('circle',{cx:9,cy:9,r:6,fill:'var(--ink-3)',opacity:.45})); },'From a neighbouring community');
}
function tipLines(n){ const L=[]; if(n.cmd) L.push(n.cmd); else if(n.path) L.push(n.path); else if(n.logical_dst||n.ip) L.push((n.logical_dst||n.ip)+(n.port?':'+n.port:''));
  if(n.similar) L.push(n.similar+' more like it, not drawn');
  if(n.payload) L.push(trunc(String(n.payload).split('\n')[0],110));
  if(n.t) L.push(utc(n.t)+' UTC'); if(n.marks.length) L.push('Rule marks: '+n.marks.join(', ')); if(n.hints&&n.hints.length) L.push('Priority hints: '+n.hints.join(', ')); if(n.recall_route) L.push('Recalled by '+n.recall_route+(n.recall_age_days?' after '+n.recall_age_days+' days':'')); return L; }
function highlight(id){ const E=renderTimeline.edges||[], N=renderTimeline.nodes||{}; const nb=new Set([id]);
  for(const {e,p} of E){ const on = id && (e.from===id||e.to===id); p.classList.toggle('hi',!!on); if(on){ nb.add(e.from); nb.add(e.to);} }
  for(const k in N){ N[k].g.classList.toggle('sel',k===id); N[k].g.classList.toggle('dim', !!id && !nb.has(k) && false); } }

function showNode(n){ if(!n) return; SEL_NODE=n.id; highlight(n.id);
  $('d-title').textContent=kindWord(n)+(n.outside?' (neighbouring community)':'');
  const box=$('c-detail'); box.className=''; box.replaceChildren(); const dl=el('dl',{class:'kv'});
  const row=(k,v,mono)=>{ if(v===undefined||v===null||v==='') return; dl.appendChild(el('dt',null,k)); dl.appendChild(el('dd',mono?{class:'mono'}:null,v)); };
  if(n.cmd) row('Command line',n.cmd,true); else if(n.path) row('Path',n.path,true); else if(!(n.logical_dst||n.ip)) row('Name',n.name,true);
  if(n.group==='proc' && !n.cmd) row('Command line','not recorded: this process was seen only as the parent of another');
  const inbound = n.group==='net_in_agg'||n.group==='src'||(n.group==='ghost'&&String(n.id).startsWith('ghost_src_'));
  if(n.logical_dst||n.ip) row(inbound?'Remote address':'Destination', n.logical_dst ? n.logical_dst+(n.ip?' ('+n.ip+(n.port?':'+n.port:'')+')':'') : n.ip+(n.port?':'+n.port:''), true);
  row('Protocol',n.protocol); row('Destination named by',n.destination==='named'?'the traffic itself (SNI, Host, DNS)':n.destination==='degraded'?'address only':n.destination==='unresolved'?'unresolved (encrypted name)':n.destination);
  row('PID',n.pid); row('Container (cgroup)',n.cg);
  row(n.group==='ghost'?(n.exited===false?'Last active':'Exited'):'First seen', n.group==='ghost'?(n.exit_ts?utc(n.exit_ts)+' UTC':''):(n.t?utc(n.t)+' UTC':''));
  if(n.marks.length) row('Rule marks', n.marks.map((m,i)=>m+(n.mark_why[i]?' ('+n.mark_why[i]+')':'')).join('; '));
  if(n.hints&&n.hints.length) row('Priority hints', n.hints.map((m,i)=>m+(n.hint_why[i]?' ('+n.hint_why[i]+')':'')).join('; ')+' (no alert of their own)');
  if(n.injection_signal) row('Memory signal', n.wx_promoted?'writable memory made executable (mprotect)':'writable and executable mapping');
  if(n.recall_route) row('Recalled', (n.recall_route==='artifact'?'through a shared artifact':'through the lineage ledger')+(n.recall_age_days!=null?', '+n.recall_age_days+' days later':''));
  row('Matched on',n.matched_key,true); row('Binary hash',n.binary_hash,true); row('Memory object',n.memfd_name,true);
  row('Memory mapping',n.risk_mmap); if(n.risk_priv) row('Privilege change', n.risk_priv===true?'yes':n.risk_priv);
  if(n.similar) row('Like it', n.similar+' more entities of this kind in the community, not drawn');
  row('Entity id',n.id,true); box.appendChild(dl);
  if(n.variants && n.variants.length){
    box.appendChild(el('h3',{class:'pl-h'}, (n.cmd?'Other command lines':'Other paths')+' among the '+n.similar+' not drawn'));
    box.appendChild(el('pre',{class:'payload'}, n.variants.join('\n')+(n.variants.length>=30?'\n…':''))); }
  if(n.payload){   // what the sensor decoded from this entity's traffic, credentials zeroed
    const net = laneOf(n)==='net' || (n.group==='ghost' && n.ip);
    box.appendChild(el('h3',{class:'pl-h'}, net ? 'Captured traffic' : 'Captured data'));
    box.appendChild(el('pre',{class:'payload'}, n.payload)); } }

function md(text){ // the model's report, as text nodes: bold, inline code, bullets, paragraphs
  const out=el('div',{class:'report'}); let ul=null;
  const inline=(parent,line)=>{ const re=/(\*\*[^*]+\*\*|`[^`]+`)/g; let i=0,m;
    while((m=re.exec(line))){ if(m.index>i) parent.appendChild(document.createTextNode(line.slice(i,m.index)));
      const t=m[0]; parent.appendChild(t[0]==='`'?el('code',null,t.slice(1,-1)):el('strong',null,t.slice(2,-2))); i=m.index+t.length; }
    if(i<line.length) parent.appendChild(document.createTextNode(line.slice(i))); };
  for(const raw of String(text||'').split('\n')){ const line=raw.trim();
    if(!line){ ul=null; continue; }
    if(/^[-*] /.test(line)){ if(!ul){ ul=el('ul'); out.appendChild(ul);} const li=el('li'); inline(li,line.slice(2)); ul.appendChild(li); continue; }
    ul=null; const h=line.match(/^#+\s*(.*)$/); const p=el('p'); if(h){ const st=el('strong'); inline(st,h[1]); p.appendChild(st);} else inline(p,line); out.appendChild(p); }
  return out; }

function renderVerdict(c){
  const box=$('c-verdict'); box.replaceChildren(); const v=c.verdict;
  const row=el('div',{class:'verdict-row'}); row.appendChild(vtag(v,'vbadge'));
  if(v && typeof v.confidence==='number') row.appendChild(el('span',{class:'conf'},'confidence '+v.confidence.toFixed(2)));
  if(v && v.grounded===false && v.action==='discarded_to_human_review') row.appendChild(el('span',{class:'conf'},'report cited entities the model was not shown'));
  box.appendChild(row);
  if(!v){ box.appendChild(el('p',{class:'muted'}, 'The model has not reviewed this community yet. Rule alerts stand on their own; the verdict appears here when triage reaches it.')); return; }
  if(v.summary) box.appendChild(md(v.summary));
  else if(v.reason) box.appendChild(el('p',{class:'muted'},'No usable verdict: '+v.reason));
  else box.appendChild(el('p',{class:'muted'},'The model gave no written report.'));
  if(v.cited && v.cited.length){ const cd=el('div',{class:'cited'}); cd.appendChild(el('span',{class:'muted',style:'font-size:12.5px'},'Cited:'));
    for(const id of v.cited){ const n=c.nodes.find(x=>x.id===id); const b=el('button',{type:'button',title:id},n?nodeName(n):id);
      b.addEventListener('click',()=>{ if(n) showNode(n); }); b.addEventListener('mouseenter',()=>highlight(id)); b.addEventListener('mouseleave',()=>highlight(SEL_NODE)); cd.appendChild(b); }
    box.appendChild(cd); }
}

// tooltip
function tip(ev,title,lines){ const t=$('tip'); t.replaceChildren(); t.appendChild(el('b',null,title)); for(const l of lines) t.appendChild(el('div',{class:'mono',style:'word-break:break-all'},l));
  t.style.display='block'; const r=t.getBoundingClientRect(); let x=ev.clientX+14, y=ev.clientY+14;
  if(x+r.width>innerWidth-8) x=ev.clientX-r.width-14; if(y+r.height>innerHeight-8) y=ev.clientY-r.height-14; t.style.left=x+'px'; t.style.top=y+'px'; }
function hideTip(){ $('tip').style.display='none'; }
addEventListener('resize',()=>{ if(CASE) { renderGraph(CASE); highlight(SEL_NODE); } if(VIEW==='graph') renderMap(); });

// --------------------------------------------------------------- layouts
function renderGraph(c){
  const LAYOUT=LAYOUTS[VIEW];
  document.querySelectorAll('.seg button').forEach(b=>b.setAttribute('aria-pressed', b.dataset.l===LAYOUT?'true':'false'));
  $('tl-h').textContent = LAYOUT==='network' ? 'How it is linked' : 'How it unfolded';
  if(LAYOUT==='network') renderNetwork(c); else renderTimeline(c); }
document.querySelectorAll('.seg button').forEach(b=>b.addEventListener('click',()=>{ LAYOUTS[VIEW]=b.dataset.l;
  try{ localStorage.setItem('kexdr-layout-'+VIEW,b.dataset.l); }catch(e){} if(CASE){ renderGraph(CASE); highlight(SEL_NODE); } }));

function drawNode(n, nx, ny, cited, label=true, maxc=20){
  const g=sv('g',{class:'node'+(n.outside?' out':''),tabindex:'0',role:'button','aria-label':kindWord(n)+' '+nodeName(n)});
  const k=n.group;
  if(n.marks.length) g.appendChild(sv('circle',{cx:nx,cy:ny,r:17,fill:'none',stroke:'var(--crit)','stroke-width':2.2}));
  else if(n.hints&&n.hints.length) g.appendChild(sv('circle',{cx:nx,cy:ny,r:17,fill:'none',stroke:'var(--warn)','stroke-width':2,'stroke-dasharray':'3 3'}));
  if(cited.has(n.id)) g.appendChild(sv('circle',{cx:nx+13,cy:ny-13,r:4.5,fill:'var(--model)',stroke:'var(--panel)','stroke-width':1.5}));
  let shape;
  if(k==='proc') shape=sv('circle',{cx:nx,cy:ny,r:11,fill:'var(--proc)'});
  else if(k==='ghost') shape=sv('circle',{cx:nx,cy:ny,r:11,fill:'color-mix(in srgb, var(--ghost) 18%, var(--panel))',stroke:'var(--ghost)','stroke-width':2.2,'stroke-dasharray':'4 3'});
  else if(k==='host') shape=sv('circle',{cx:nx,cy:ny,r:12,fill:'var(--panel)',stroke:'var(--ink)','stroke-width':2.5});
  else if(laneOf(n)==='net') shape=sv('rect',{x:nx-9,y:ny-9,width:18,height:18,rx:2,fill:'var(--net)',transform:`rotate(45 ${nx} ${ny})`});
  else shape=sv('rect',{x:nx-9,y:ny-9,width:18,height:18,rx:3,fill:k==='memobj'?'none':'var(--obj)',stroke:'var(--obj)','stroke-width':k==='memobj'?2.2:0});
  shape.setAttribute('class','shape'); g.appendChild(shape);
  if(n.outside) shape.setAttribute('stroke-dasharray','3 3');
  if(label) g.appendChild(sv('text',{class:'nl',x:nx,y:ny+27,'text-anchor':'middle'},trunc(nodeName(n),n.similar?Math.min(15,maxc):maxc)+(n.similar?' +'+n.similar:'')));
  g.addEventListener('mousemove',ev=>tip(ev,kindWord(n)+(n.outside?' (neighbouring community)':''),tipLines(n)));
  g.addEventListener('mouseleave',hideTip);
  g.addEventListener('click',()=>showNode(n)); g.addEventListener('keydown',ev=>{ if(ev.key==='Enter'||ev.key===' '){ ev.preventDefault(); showNode(n);} });
  g.addEventListener('focus',()=>highlight(n.id)); g.addEventListener('blur',()=>highlight(SEL_NODE));
  return g; }

// links: a force layout, the same marks as the timeline; it starts from the timeline's
// order, so a case keeps roughly the same shape each time it is drawn
function renderNetwork(c){
  const wrap=$('tl-wrap'); wrap.replaceChildren();
  const nodes=c.nodes.map(n=>Object.assign({},n,{t:(n.t==null?c.closed_ts:n.t)}));
  if(!nodes.length){ wrap.appendChild(el('div',{class:'empty'},'This case has no entities to draw.')); return; }
  const ids=new Set(nodes.map(n=>n.id)), deg={};
  for(const e of c.edges) if(ids.has(e.from)&&ids.has(e.to)){ deg[e.from]=(deg[e.from]||0)+1; if(e.from!==e.to) deg[e.to]=(deg[e.to]||0)+1; }
  // entities with no drawn link go in a row of their own below the drawing
  const linked=nodes.filter(n=>deg[n.id]), loose=nodes.filter(n=>!deg[n.id]);
  const W=Math.max(560,(wrap.clientWidth||900)), N=linked.length, M=40, MX=90;
  let H1=N ? Math.max(300,Math.min(760,200+N*6)) : 0;
  const perRow=Math.max(1,Math.floor((W-60)/130)), H2=loose.length ? 46+Math.ceil(loose.length/perRow)*62 : 0;
  const order=[...linked].sort((a,b)=>a.t-b.t), rank={}; order.forEach((n,i)=>rank[n.id]=i);
  const li={ghost:0,proc:1,obj:2,net:3};
  const P=linked.map(n=>({x:MX+(W-2*MX)*(N>1?rank[n.id]/(N-1):.5)+((rank[n.id]*37)%23-11), y:M+(H1-2*M)*(li[laneOf(n)]+.5)/4+((rank[n.id]*53)%29-14)}));
  const idx={}; linked.forEach((n,i)=>idx[n.id]=i);
  const E=c.edges.filter(e=>e.from in idx&&e.to in idx&&e.from!==e.to).map(e=>[idx[e.from],idx[e.to]]);
  const k=N?Math.sqrt((W-2*MX)*(H1-2*M)/N)*0.75:1; let temp=W/8; const cx=W/2, cy=H1/2;
  for(let it=0; it<N && it<360; it++){
    const D=P.map(()=>({x:0,y:0}));
    for(let i=0;i<N;i++) for(let j=i+1;j<N;j++){ let dx=P[i].x-P[j].x, dy=P[i].y-P[j].y, d=Math.hypot(dx,dy)||.01; const f=k*k/d;
      dx/=d; dy/=d; D[i].x+=dx*f; D[i].y+=dy*f; D[j].x-=dx*f; D[j].y-=dy*f; }
    for(const [a,b] of E){ let dx=P[a].x-P[b].x, dy=P[a].y-P[b].y, d=Math.hypot(dx,dy)||.01; const f=d*d/k;
      dx/=d; dy/=d; D[a].x-=dx*f; D[a].y-=dy*f; D[b].x+=dx*f; D[b].y+=dy*f; }
    // a pull to the middle keeps separate pieces of the community close together
    for(let i=0;i<N;i++){ D[i].x-=(P[i].x-cx)*0.25; D[i].y-=(P[i].y-cy)*0.25; }
    for(let i=0;i<N;i++){ const d=Math.hypot(D[i].x,D[i].y)||.01, m=Math.min(d,temp);
      P[i].x=Math.min(W-MX,Math.max(MX,P[i].x+D[i].x/d*m)); P[i].y=Math.min(H1-M,Math.max(M-10,P[i].y+D[i].y/d*m)); }
    temp=Math.max(1,temp*0.985); }
  // the drawing keeps only the height it uses
  if(N){ const y0=Math.min(...P.map(p=>p.y)), y1=Math.max(...P.map(p=>p.y)); const sh=M+30-y0; for(const p of P) p.y+=sh; H1=Math.max(140,y1-y0+2*M+46); }
  const H=H1+H2+(N?0:10);
  const pos={}; linked.forEach((n,i)=>pos[n.id]={x:P[i].x,y:P[i].y,n});
  const s=sv('svg',{class:'tl',width:W,height:H,viewBox:`0 0 ${W} ${H}`,role:'img','aria-label':'The case as a graph: entities and the links between them'});
  const defs=sv('defs');
  for(const [id,col] of [['arr','var(--ink-3)'],['arrs','var(--ghost)']]){ const m=sv('marker',{id,viewBox:'0 0 10 10',refX:'9',refY:'5',markerWidth:'7',markerHeight:'7',orient:'auto'});
    m.appendChild(sv('path',{d:'M0 0 L10 5 L0 10 z',fill:col})); defs.appendChild(m); }
  s.appendChild(defs);
  if(loose.length){ const y0=H1+(N?8:0);
    s.appendChild(sv('rect',{class:'lane-bg',x:0,y:y0,width:W,height:H-y0,rx:6,opacity:.55}));
    s.appendChild(sv('text',{class:'lane-label',x:14,y:y0+20},'Not linked to the other entities drawn'+(c.hidden?' (their links run to entities left out)':'')));
    loose.forEach((n,i)=>{ pos[n.id]={x:70+(i%perRow)*130, y:y0+50+Math.floor(i/perRow)*62, n}; }); }
  const eg=sv('g'), edgeEls=[]; const synCount=c.edges.filter(e=>e.synthetic).length, labelSyn=synCount<=4;
  for(const e of c.edges){ const a=pos[e.from], b=pos[e.to]; if(!a||!b) continue; let d,lx,ly;
    if(e.from===e.to){ d=`M${a.x-7} ${a.y-11} C ${a.x-28} ${a.y-50}, ${a.x+28} ${a.y-50}, ${a.x+7} ${a.y-11}`; lx=a.x; ly=a.y-46; }
    else { const dx=b.x-a.x, dy=b.y-a.y, L=Math.hypot(dx,dy)||1; d=`M${a.x+dx/L*14} ${a.y+dy/L*14} L ${b.x-dx/L*16} ${b.y-dy/L*16}`; lx=(a.x+b.x)/2; ly=(a.y+b.y)/2-5; }
    const p=sv('path',{class:'edge'+(e.synthetic?' syn':''),d,'marker-end':e.from===e.to?'':'url(#arr'+(e.synthetic?'s':'')+')'});
    p.appendChild(sv('title',null,e.label+(e.attribution?' ('+e.attribution+')':''))); eg.appendChild(p); edgeEls.push({e,p});
    if((e.synthetic&&labelSyn)||e.from===e.to) eg.appendChild(sv('text',{class:'elabel'+(e.synthetic?' syn':''),x:lx,y:ly,'text-anchor':'middle'},e.label)); }
  s.appendChild(eg);
  const cited=new Set((c.verdict&&c.verdict.cited)||[]), nodeEls={};
  // in a crowded drawing only the entities that tie it together are named; the rest
  // name themselves on hover
  const named=n=>!deg[n.id]||N<=36||deg[n.id]>1||n.marks.length||cited.has(n.id)||n.group==='ghost'||n.group==='host'||n.group==='proc';
  for(const id in pos){ const {x,y,n}=pos[id]; const g=drawNode(n,x,y,cited,named(n),deg[id]?20:17); s.appendChild(g); nodeEls[id]={g,n}; }
  wrap.appendChild(s); renderTimeline.edges=edgeEls; renderTimeline.nodes=nodeEls;
  $('tl-note').textContent = c.edges.length+' link'+(c.edges.length===1?'':'s')+' among '+nodes.length+' entities drawn.'+(synCount?' '+synCount+' restored from memory.':'')+(N>36?' Hover an entity for its name.':'');
  renderLegend(); }

// --------------------------------------------------------------- the whole graph
function setView(v, keepHash){
  VIEW=v; document.querySelectorAll('#views button').forEach(b=>b.setAttribute('aria-selected', b.dataset.v===v?'true':'false'));
  $('pane-cases').hidden = v!=='cases'; $('pane-graph').hidden = v!=='graph'; $('map-panel').hidden = v!=='graph';
  if(!keepHash){ try{ history.replaceState(null,'',v==='graph'?'#graph':location.pathname); }catch(e){} }
  CASE=null; SEL_NODE=null; $('case-body').hidden=true; $('case-empty').hidden=false;
  if(v==='graph'){ $('case-empty').textContent='Select a community on the map or in the list.'; refreshGraph(); if(GSEL) loadCase(GSEL); }
  else { $('case-empty').textContent='Select a case on the left to see how it unfolded.'; if(SELECTED) loadCase(SELECTED); else refresh(); } }
document.querySelectorAll('#views button').forEach(b=>b.addEventListener('click',()=>setView(b.dataset.v)));
document.querySelectorAll('#pane-graph .filters button').forEach(b=>b.addEventListener('click',()=>{ GFILTER=b.dataset.g;
  document.querySelectorAll('#pane-graph .filters button').forEach(x=>x.setAttribute('aria-pressed', x===b?'true':'false')); renderComms(); renderMap(); }));
$('g-find').addEventListener('input',()=>{ GFIND=$('g-find').value.trim().toLowerCase(); renderComms(); renderMap(); });

function flagged(r){ const v=r.verdict&&r.verdict.verdict; return v==='malicious'||v==='suspicious'||r.alerts.some(a=>a.reason==='escalation'); }
function gIn(r,f){ if(f==='open') return r.open; if(f==='marks') return r.marks>0; if(f==='model') return flagged(r); return true; }
function gShown(){ if(!GRAPH||!GRAPH.available) return []; return GRAPH.communities.filter(r=>gIn(r,GFILTER)&&(!GFIND||(r.title||'').toLowerCase().includes(GFIND)||r.search.includes(GFIND)||r.id.includes(GFIND))); }

async function refreshGraph(){
  let g; try{ g=await (await fetch('/api/graph',{cache:'no-store'})).json(); } catch(e){ return; }
  GRAPH=g; if(VIEW!=='graph') return;
  if(!g.available){ $('comms').replaceChildren(el('li',{class:'empty',style:'cursor:default'},g.why)); $('map').replaceChildren(el('div',{class:'empty'},g.why));
    $('map-note').textContent=''; $('g-sum').textContent=''; return; }
  for(const f of ['all','open','marks','model']) $('g-'+f).textContent=g.communities.filter(r=>gIn(r,f)).length;
  const T=g.totals; $('g-sum').textContent=T.entities.toLocaleString()+' entities in '+T.communities.toLocaleString()+' communities, '+T.open+' still open. Written '+ago(Date.now()/1000-g.written)+'.'
    +(g.omitted?' '+g.omitted+' smallest not listed.':'');
  renderComms(); renderMap();
  if(!GSEL||!g.communities.some(r=>r.id===GSEL)){ const first=gShown()[0]||g.communities[0]; if(first) gselect(first.id); } }

function renderComms(){
  const ul=$('comms'); ul.replaceChildren(); const list=gShown();
  if(!list.length){ ul.appendChild(el('li',{class:'empty',style:'cursor:default'}, GFIND?'Nothing in the graph matches.':'No community of this kind in the graph.')); return; }
  for(const r of list.slice(0,600)){
    const li=el('li',{role:'option',tabindex:'0','aria-selected':r.id===GSEL?'true':'false'});
    li.appendChild(el('div',{class:'ct',title:r.title||r.id}, r.title||r.id));
    const m=el('div',{class:'cm'}); m.appendChild(el('span',{class:'chip'+(r.open?' open':'')},r.open?'Open':'Closed'));
    m.appendChild(el('span',null,r.size.toLocaleString()+(r.size===1?' entity':' entities')));
    if(r.marks) m.appendChild(el('span',{class:'chip rule'},'Rule marks'));
    if(r.alerts.some(a=>a.reason==='escalation')) m.appendChild(el('span',{class:'chip ai'},'Raised by the model'));
    if(r.verdict) m.appendChild(vtag(r.verdict)); li.appendChild(m);
    li.addEventListener('click',()=>gselect(r.id)); li.addEventListener('keydown',e=>{ if(e.key==='Enter'||e.key===' '){ e.preventDefault(); gselect(r.id);} });
    ul.appendChild(li); }
  if(list.length>600) ul.appendChild(el('li',{class:'empty',style:'cursor:default'},(list.length-600)+' more; narrow the list with a filter or a search.')); }

function gselect(id){ GSEL=id; SEL_NODE=null; renderComms(); renderMap(); loadCase(id); }

// the map: one tile per community, area by the square root of its entities, so a few
// large communities do not hide the small ones
function squarify(items,X,Y,W,H){ const tot=items.reduce((a,b)=>a+b.w,0)||1, sc=W*H/tot; const rest=items.map(i=>Object.assign({},i,{a:i.w*sc})); const out=[];
  const worst=(row,s)=>{ const sum=row.reduce((a,b)=>a+b.a,0), mx=Math.max(...row.map(r=>r.a)), mn=Math.min(...row.map(r=>r.a)); return Math.max(s*s*mx/(sum*sum), sum*sum/(s*s*mn)); };
  let x=X,y=Y,w=W,h=H;
  while(rest.length){ const sh=Math.max(1,Math.min(w,h)); let row=[rest[0]], wr=worst(row,sh), i=1;
    while(i<rest.length){ const nr=row.concat(rest[i]), nw=worst(nr,sh); if(nw>wr) break; row=nr; wr=nw; i++; }
    rest.splice(0,row.length); const sum=row.reduce((a,b)=>a+b.a,0);
    if(w>=h){ const cw=sum/Math.max(h,1e-6); let yy=y; for(const r of row){ const rh=r.a/cw; out.push(Object.assign(r,{x,y:yy,w:cw,h:rh})); yy+=rh; } x+=cw; w-=cw; }
    else { const rh=sum/Math.max(w,1e-6); let xx=x; for(const r of row){ const rw=r.a/rh; out.push(Object.assign(r,{x:xx,y,w:rw,h:rh})); xx+=rw; } y+=rh; h-=rh; } }
  return out; }

function renderMap(){
  const box=$('map'); if(!GRAPH||!GRAPH.available) return; box.replaceChildren();
  const list=gShown(); const MAXC=400, shown=list.slice(0,MAXC);
  if(!shown.length){ box.appendChild(el('div',{class:'empty'},'No community of this kind in the graph.')); $('map-note').textContent=''; return; }
  const W=Math.max(420,box.clientWidth-32||860), H=Math.round(Math.max(150,Math.min(380,W*0.34,90+36*Math.sqrt(shown.length))));
  const items=[...shown].sort((a,b)=>b.size-a.size).map(r=>({r,w:Math.sqrt(Math.max(1,r.size))}));
  const cells=squarify(items,0,0,W,H);
  const s=sv('svg',{class:'map',viewBox:`0 0 ${W} ${H}`,height:H,role:'img','aria-label':'Map of the graph: one tile per community, larger tiles hold more entities'});
  for(const c of cells){ const r=c.r, g=sv('g',{class:'cell '+(r.open?'open':'closed')+(r.marks?' mark':'')+(r.id===GSEL?' sel':''),tabindex:'0',role:'button','aria-label':(r.title||r.id)+', '+r.size+' entities'});
    const ins=1; g.appendChild(sv('rect',{x:c.x+ins,y:c.y+ins,width:Math.max(0,c.w-2*ins),height:Math.max(0,c.h-2*ins),rx:3}));
    let ty=c.y+16; const kind=r.verdict?vkind(r.verdict):null, showIcon=(kind==='malicious'||kind==='suspicious')&&c.w>26&&c.h>22;
    if(showIcon){ const ic=icon(kind); ic.setAttribute('x',c.x+6); ic.setAttribute('y',c.y+5); ic.setAttribute('width',13); ic.setAttribute('height',13); g.appendChild(ic); }
    const room=Math.floor((c.w-(showIcon?30:14))/6.9);
    if(c.h>24&&room>=5){ g.appendChild(sv('text',{class:'cl',x:c.x+(showIcon?23:7),y:ty},trunc(base(String(r.title||r.id).split(' ')[0])||r.id,room)));
      if(c.h>40&&c.w>70) g.appendChild(sv('text',{class:'cs',x:c.x+7,y:ty+16},r.size.toLocaleString()+(r.size===1?' entity':' entities'))); }
    const lines=[r.title||r.id, r.size.toLocaleString()+' entities, '+(r.open?'still open':'closed')+(r.filed?', filed for review':'')];
    if(r.marks) lines.push('Rule marks: '+r.tags.join(', ')); if(r.verdict) lines.push('Model: '+VWORD[vkind(r.verdict)]); if(r.last) lines.push('Last activity '+utc(r.last)+' UTC');
    g.addEventListener('mousemove',ev=>tip(ev,'Community',lines)); g.addEventListener('mouseleave',hideTip);
    g.addEventListener('click',()=>gselect(r.id)); g.addEventListener('keydown',ev=>{ if(ev.key==='Enter'||ev.key===' '){ ev.preventDefault(); gselect(r.id);} });
    s.appendChild(g); }
  box.appendChild(s);
  $('map-note').textContent = (list.length>MAXC?'The '+MAXC+' largest of '+list.length+' shown. ':'')+'Tile area grows with the square root of a community\'s entities.';
  const lg=$('map-legend'); if(!lg.childNodes.length){
    const item=(draw,label)=>{ const sp=el('span'); const g=sv('svg',{viewBox:'0 0 18 18','aria-hidden':'true'}); draw(g); sp.appendChild(g); sp.appendChild(document.createTextNode(label)); lg.appendChild(sp); };
    item(g=>g.appendChild(sv('rect',{x:2,y:3,width:14,height:12,rx:2,fill:'color-mix(in srgb,var(--proc) 16%,var(--panel))'})),'Open: still active');
    item(g=>g.appendChild(sv('rect',{x:2,y:3,width:14,height:12,rx:2,fill:'var(--hover)'})),'Closed');
    item(g=>g.appendChild(sv('rect',{x:2,y:3,width:14,height:12,rx:2,fill:'var(--hover)',stroke:'var(--crit)','stroke-width':2})),'Rule marks');
    item(g=>{ const ic=icon('malicious'); ic.setAttribute('width',15); ic.setAttribute('height',15); ic.setAttribute('x',1.5); ic.setAttribute('y',1.5); g.appendChild(ic); },'Flagged by the model'); } }

if(location.hash==='#graph') setView('graph',true);
refresh(); setInterval(refresh,5000);
setInterval(()=>{ if(VIEW==='graph') refreshGraph(); },20000);
</script></body></html>"""


def _title(nodes):
    """A one-line name for a case: the command of its most telling process.  A rule
    that matched the command line says more than a setuid signal, which every
    container start raises; then a hint, then a process recalled from memory."""
    def cmd(n):
        x = n.get("extra") or {}
        return x.get("cmd") or x.get("path") or str(n.get("label", "")).split("\n")[0]

    def is_proc(n):
        return n.get("group") == "proc" or (n.get("group") == "ghost"
                                            and (n.get("extra") or {}).get("cmd"))

    def text_marks(n):
        return [m for m in _alerting(n.get("extra") or {})
                if "kernel signal" not in str(m.get("reason", ""))
                and "setuid" not in str(m.get("reason", ""))]
    own = [n for n in nodes if not (n.get("extra") or {}).get("outside_community")]
    for test in (lambda n: is_proc(n) and text_marks(n),
                 lambda n: is_proc(n) and _hints(n.get("extra") or {}),
                 lambda n: n.get("group") == "ghost" and (n.get("extra") or {}).get("cmd"),
                 lambda n: is_proc(n) and _alerting(n.get("extra") or {}),
                 lambda n: n.get("group") == "ghost",
                 lambda n: n.get("group") == "proc",
                 lambda n: True):
        for n in own:
            if test(n) and cmd(n):
                return cmd(n)[:120]
    return ""


def _node_times(nodes, edges, fallback):
    """When each entity acted: a Ghost when it exited, others at their first edge."""
    first = {}
    for e in edges:
        t = e.get("last_ts")
        if not isinstance(t, (int, float)):
            continue
        for k in (e.get("from"), e.get("to")):
            if k is not None:
                first[k] = min(first.get(k, t), t)
    out = {}
    for n in nodes:
        x = n.get("extra") or {}
        t = x.get("exit_ts") if n.get("group") == "ghost" else None
        out[n["id"]] = t if isinstance(t, (int, float)) else first.get(n["id"], fallback)
    return out


CASE_MAX_NODES = 90


def _sig(n):
    """Entities that look alike: same kind, same program, path or address, same marks."""
    x = n.get("extra") or {}
    g = n.get("group")
    name = x.get("cmd") or x.get("path") or x.get("logical_dst") or x.get("ip") or \
        str(n.get("label", "")).split("\n")[0]
    if g in ("proc", "ghost") and x.get("cmd"):
        name = str(x["cmd"]).split(" ")[0]
        if not (name.startswith("[") and name.endswith("]")):    # [kworker/0:1] is a name
            name = os.path.basename(name)
    elif g == "proc":
        name = "<no command line>"     # a parent seen only as a PID: one kind, not hundreds
    marks = tuple(sorted(m.get("tag", "") for m in x.get("attck_evidence") or []
                         if isinstance(m, dict)))
    return (g, name, marks, bool(x.get("outside_community")))


def _trim(nodes, edges, keep=()):
    """At most CASE_MAX_NODES drawn.  Entities that look alike are grouped and drawn in
    turn, one of each kind first (rule-marked, Ghosts, processes, network ahead of
    files), so a community of 700 identical sshd workers still shows what else is
    there.  Each kind's first drawn entity carries how many like it were left out."""
    if len(nodes) <= CASE_MAX_NODES:
        return nodes, edges, 0
    def rank(n):
        x = n.get("extra") or {}
        known = x.get("cmd") or x.get("path") or x.get("ip") or x.get("logical_dst")
        return (0 if x.get("attck_evidence") else 1, 1 if x.get("outside_community") else 0,
                0 if known else 1, {"ghost": 0, "proc": 1, "net": 2}.get(n.get("group"), 3))
    keep = set(keep)
    def detail(n):       # within a kind, the most informative first: the full command line
        x = n.get("extra") or {}
        return -len(str(x.get("cmd") or x.get("path") or x.get("payload") or ""))
    groups = {}
    for n in sorted(nodes, key=lambda n: (rank(n), detail(n))):
        groups.setdefault(_sig(n), []).append(n)
    order = sorted(groups.values(), key=lambda g: rank(g[0]))
    chosen = [n for n in nodes if n["id"] in keep][:CASE_MAX_NODES]
    ids = {n["id"] for n in chosen}
    depth = 0
    while len(chosen) < CASE_MAX_NODES and any(len(g) > depth for g in order):
        for g in order:
            if len(g) > depth and g[depth]["id"] not in ids:
                chosen.append(g[depth])
                ids.add(g[depth]["id"])
                if len(chosen) >= CASE_MAX_NODES:
                    break
        depth += 1
    out, stand_in = [], {}
    for g in order:
        drawn = [n for n in g if n["id"] in ids]
        for k, n in enumerate(drawn):
            if k == 0 and len(g) > len(drawn):
                # the command lines (or paths) of the look-alikes not drawn, distinct
                own = (n.get("extra") or {}).get("cmd") or (n.get("extra") or {}).get("path")
                seen_v, variants = {own}, []
                for m in g:
                    if m["id"] in ids:
                        continue
                    v = (m.get("extra") or {}).get("cmd") or (m.get("extra") or {}).get("path")
                    if v and v not in seen_v:
                        seen_v.add(v)
                        variants.append(str(v)[:300])
                        if len(variants) >= 30:
                            break
                n = dict(n, extra=dict(n.get("extra") or {}, _similar=len(g) - len(drawn),
                                       _variants=variants))
            out.append(n)
        if drawn:   # a look-alike that is not drawn is stood in for by its kind's first
            for n in g:
                if n["id"] not in ids:
                    stand_in[n["id"]] = drawn[0]["id"]
    ke, seen = [], set()
    for e in edges:
        a_, b_ = stand_in.get(e.get("from"), e.get("from")), stand_in.get(e.get("to"), e.get("to"))
        if a_ not in ids or b_ not in ids:
            continue
        k = (a_, b_, e.get("label"))
        if k in seen:
            continue
        seen.add(k)
        ke.append(dict(e, **{"from": a_, "to": b_}) if (a_, b_) != (e.get("from"), e.get("to")) else e)
    return out, ke, len(nodes) - len(out)


def _alerting(x):
    return [m for m in x.get("attck_evidence") or [] if isinstance(m, dict) and not m.get("priority_only")]


def _hints(x):
    return [m for m in x.get("attck_evidence") or [] if isinstance(m, dict) and m.get("priority_only")]


def _view_node(n, t):
    x = n.get("extra") or {}
    out = {"id": n["id"], "group": n.get("group"), "name": str(n.get("label", "")).split("\n")[0],
           "similar": x.get("_similar", 0), "variants": x.get("_variants") or [],
           "t": t, "outside": bool(x.get("outside_community")),
           "marks": [m.get("tag") for m in _alerting(x)],
           "mark_why": [m.get("reason") for m in _alerting(x)],
           # marks of priority-only rules: they raise no alert
           "hints": [m.get("tag") for m in _hints(x)],
           "hint_why": [m.get("reason") for m in _hints(x)]}
    for k in ("cmd", "path", "pid", "cg", "ip", "port", "logical_dst", "protocol", "destination",
              "binary_hash", "payload", "memfd_name", "recall_route", "recall_age_days",
              "matched_key", "exit_ts", "exited", "injection_signal", "wx_promoted",
              "risk_mmap", "risk_priv"):
        v = x.get(k)
        if v not in (None, "", []):
            out[k] = v
    return out


# ----------------------------------------------------------------- the whole graph
# The orchestrator rewrites the graph report every few minutes (atomically).  Its data
# block holds every community of the current graph, open ones included; the dashboard
# reads it and draws it itself, so the graph is part of the console rather than a page
# of its own.  Verdicts and alerts come from the store, not from the report.
GRAPH_LIST_MAX = 3000


def _report_snapshots(text):
    """The report's `var data = {...}`: the first such literal that parses to the
    snapshot dict (the bundled vis-network code has assignments of its own)."""
    dec = json.JSONDecoder()
    for m in re.finditer(r"\bvar\s+data\s*=\s*", text):
        if text[m.end():m.end() + 1] != "{":
            continue
        try:
            val, _ = dec.raw_decode(text, m.end())
        except ValueError:
            continue
        if isinstance(val, dict) and ("overview" in val or any(str(k).startswith("comm_") for k in val)):
            return val
    return None


def _load_graph(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        data = _report_snapshots(f.read())
    if data is None:
        return None
    ov = {}
    for n in (data.get("overview") or {}).get("nodes", []):
        nid = str(n.get("id", ""))
        if nid.startswith("c_"):
            ov["comm_" + nid[2:]] = n.get("extra") or {}
    comms = {}
    for cid, snap in data.items():
        if not str(cid).startswith("comm_") or not isinstance(snap, dict):
            continue
        nodes = []
        for n in snap.get("nodes") or []:
            if not isinstance(n, dict) or "id" not in n:
                continue
            x = dict(n.get("extra") or {})
            x.pop("ai_analysis", None)     # the report's copy of a verdict; the store has it
            nodes.append({"id": n["id"], "group": n.get("group"), "label": n.get("label", ""),
                          "extra": x})
        edges = [{"from": e.get("from"), "to": e.get("to"), "label": str(e.get("label", "")),
                  "extra": dict(e.get("extra") or {}),
                  "last_ts": e.get("last_ts") if isinstance(e.get("last_ts"), (int, float)) else None}
                 for e in snap.get("edges") or [] if isinstance(e, dict)]
        own = [n for n in nodes if not n["extra"].get("outside_community")]
        known = [e["last_ts"] for e in edges if e["last_ts"]]
        names = []
        for n in own:
            x = n["extra"]
            for v in (x.get("cmd"), x.get("path"), x.get("logical_dst"), x.get("ip")):
                if v and v not in names:
                    names.append(str(v))
            if len(names) >= 40:
                break
        marks = sorted({m.get("tag", "") for n in own for m in _alerting(n["extra"])})
        comms[cid] = {
            "nodes": nodes, "edges": edges,
            "size": int(ov.get(cid, {}).get("count") or len(own)),
            "open": ov.get(cid, {}).get("closed") is False,
            "marks": sum(1 for n in own if _alerting(n["extra"])), "tags": marks,
            "last": max(known) if known else None, "title": _title(nodes),
            "search": " ".join(names).lower()[:400]}
    return comms


class State:
    def __init__(self, db, logs, report, heartbeat_interval):
        self.db, self.logs, self.report = db, logs, report
        self.hb_interval = heartbeat_interval
        self._graph, self._graph_key, self._graph_lock = None, None, threading.Lock()

    def _report_graph(self):
        """The report's communities, parsed once per version of the file."""
        try:
            st = os.stat(self.report)
        except OSError:
            return None, None
        key = (st.st_mtime_ns, st.st_size)
        with self._graph_lock:
            if key != self._graph_key:
                try:
                    g = _load_graph(self.report)
                except (OSError, ValueError, RecursionError):
                    g = None
                self._graph, self._graph_key = g, key
            return self._graph, st.st_mtime

    def _store_status(self, cids):
        """Latest verdict, alerts and whether it was filed, for each community id."""
        verdict, alerts, filed = {}, {}, set()
        if not cids or not os.path.exists(self.db):
            return verdict, alerts, filed
        con = self._con()
        try:
            for i in range(0, len(cids), 400):
                part = cids[i:i + 400]
                marks = ",".join("?" * len(part))
                for cid, verd, conf, action in con.execute(
                        "SELECT community_id, verdict, confidence, action FROM verdicts "
                        f"WHERE community_id IN ({marks}) ORDER BY id", part):
                    verdict[cid] = {"verdict": verd, "confidence": conf, "action": action}
                for cid, reason, status, ts in con.execute(
                        f"SELECT cid, reason, status, ts FROM alerts WHERE cid IN ({marks})", part):
                    alerts.setdefault(cid, []).append({"reason": reason, "status": status, "ts": ts})
                filed |= {r[0] for r in con.execute(
                    f"SELECT cid FROM candidates WHERE cid IN ({marks})", part)}
        except sqlite3.Error:
            pass
        finally:
            con.close()
        return verdict, alerts, filed

    def graph(self):
        comms, written = self._report_graph()
        if comms is None:
            return {"available": False,
                    "why": "The orchestrator has not written the graph yet; it does so every "
                           "five minutes." if not os.path.exists(self.report)
                    else "The graph file could not be read."}
        verdict, alerts, filed = self._store_status(list(comms))
        rows = []
        for cid, c in comms.items():
            v = verdict.get(cid)
            rows.append({"id": cid, "title": c["title"], "size": c["size"], "open": c["open"],
                         "marks": c["marks"], "tags": c["tags"], "last": c["last"],
                         "filed": cid in filed, "verdict": v, "alerts": alerts.get(cid, []),
                         "search": c["search"]})
        def prio(r):
            v = (r["verdict"] or {}).get("verdict")
            return (0 if r["marks"] or r["alerts"] else 1, 0 if v in ("malicious", "suspicious") else 1,
                    0 if r["open"] else 1, -r["size"])
        rows.sort(key=prio)
        return {"available": True, "written": written,
                "totals": {"communities": len(rows), "entities": sum(r["size"] for r in rows),
                           "open": sum(1 for r in rows if r["open"]),
                           "marked": sum(1 for r in rows if r["marks"])},
                "communities": rows[:GRAPH_LIST_MAX], "omitted": max(0, len(rows) - GRAPH_LIST_MAX)}

    def graph_case(self, cid):
        """A community of the current graph.  One that was filed is shown as filed, with
        its scores, verdict and alerts; any other as the graph holds it now."""
        filed = self.case(cid)
        comms, _ = self._report_graph()
        c = (comms or {}).get(cid)
        if filed:
            if c:
                filed["state"] = "open" if c["open"] else "closed"
            return filed
        if not c:
            return None
        nodes, edges = c["nodes"], c["edges"]
        times = _node_times(nodes, edges, c["last"])
        nodes, edges, hidden = _trim(nodes, edges)
        verdict, alerts, _ = self._store_status([cid])
        v = verdict.get(cid)
        state = "open" if c["open"] else "closed"
        if c["open"]:
            head = ("Rule marks in a community that is still active" if c["marks"]
                    else "Still active: filed for review once it goes quiet")
        else:
            head = ("Closed with rule marks, not in the review store" if c["marks"]
                    else "Closed below every threshold, so not filed for review")
        facts = [{"label": "State", "value": "Open" if c["open"] else "Closed"},
                 {"label": "Rule marks", "value": str(c["marks"]),
                  "note": ", ".join(c["tags"]) if c["tags"] else "none"}]
        return {"id": cid, "closed_ts": c["last"], "title": c["title"], "scores": {},
                "reasons": [], "triaged": bool(v), "verdict": v if v else None,
                "alerts": alerts.get(cid, []), "hidden": hidden, "state": state,
                "headline": None if v else head, "facts": facts,
                "nodes": [_view_node(n, times.get(n["id"])) for n in nodes],
                "edges": [{"from": e.get("from"), "to": e.get("to"),
                           "label": str(e.get("label", "")).replace("\n", " "),
                           "t": e.get("last_ts"),
                           "synthetic": bool((e.get("extra") or {}).get("synthetic")),
                           "attribution": (e.get("extra") or {}).get("attribution")}
                          for e in edges]}

    def _con(self):
        return sqlite3.connect(ro_uri(self.db), uri=True, timeout=10)

    def collector(self):
        """The newest HEARTBEAT record in the newest log files."""
        files = sorted(glob.glob(os.path.join(self.logs, "*", "*.json")))[-2:]
        last = None
        for path in reversed(files):
            try:
                with open(path, "rb") as f:
                    f.seek(max(0, os.path.getsize(path) - 2_000_000))
                    for line in f.read().splitlines():
                        if b'"HEARTBEAT"' in line:
                            try:
                                rec = json.loads(line)
                            except (ValueError, RecursionError):
                                continue
                            if isinstance(rec, dict) and rec.get("type") == "HEARTBEAT":
                                last = rec
            except OSError:
                continue
            if last:
                break
        if not last:
            return {"last_heartbeat": None, "possibly_detached": False}
        ts = last.get("timestamp")
        t = None
        if isinstance(ts, str):
            try:
                t = calendar.timegm(time.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S"))   # UTC
            except ValueError:
                pass
        elif isinstance(ts, (int, float)) and not isinstance(ts, bool) and 0 < ts < 1e11:
            t = float(ts)
        ts = ts if isinstance(ts, str) else (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
                                             if t else None)
        since = (time.time() - t) if t else None
        return {"last_heartbeat": ts, "seconds_since": since,
                "exec_hook_alive": last.get("exec_hook_alive"),
                "network_bound": last.get("network_bound"),
                "possibly_detached": bool(last.get("exec_hook_alive") is False
                                          or (since is not None and since > 3 * self.hb_interval))}

    def snapshot(self):
        out = {"collector": self.collector(), "counts": {}, "cases": [], "daily": []}
        if not os.path.exists(self.db):
            out["waiting"] = "the orchestrator has not created its store yet"
            return out
        con = self._con()
        try:
            q = lambda sql, *a: con.execute(sql, a).fetchall()
            out["counts"] = {
                "candidates": q("SELECT COUNT(*) FROM candidates")[0][0],
                "awaiting": q("SELECT COUNT(*) FROM candidates WHERE triaged=0")[0][0],
                "rule": q("SELECT COUNT(*) FROM alerts WHERE reason='rule'")[0][0],
                "escalation": q("SELECT COUNT(*) FROM alerts WHERE reason='escalation'")[0][0],
                "review": q("SELECT COUNT(DISTINCT community_id) FROM verdicts WHERE action IN "
                            "('discarded_to_human_review','no_verdict_human_review')")[0][0],
                "tombstones": q("SELECT COUNT(*) FROM tombstones")[0][0],
            }
            # Every community can be filed for review, so the store can hold far more
            # cases than a page can show.  The page gets the newest cases, and besides
            # them every recent alert, every case left to analysts and the oldest cases
            # still waiting, so none of those drops out of view behind routine ones.
            pick = []
            for sql in ("SELECT cid FROM candidates ORDER BY closed_ts DESC LIMIT 400",
                        "SELECT DISTINCT a.cid FROM alerts a JOIN candidates c ON c.cid = a.cid "
                        "ORDER BY a.id DESC LIMIT 400",
                        "SELECT community_id FROM verdicts WHERE action IN "
                        "('discarded_to_human_review','no_verdict_human_review') "
                        "GROUP BY community_id ORDER BY MAX(id) DESC LIMIT 200",
                        "SELECT cid FROM candidates WHERE triaged=0 "
                        "ORDER BY closed_ts, cid LIMIT 200"):
                pick += [r[0] for r in q(sql)]
            pick = list(dict.fromkeys(pick))
            alerts, verdict, rows = {}, {}, []
            for i in range(0, len(pick), 400):
                part = pick[i:i + 400]
                marks = ",".join("?" * len(part))
                for cid, reason, status, ts in q(
                        f"SELECT cid, reason, status, ts FROM alerts WHERE cid IN ({marks})", *part):
                    alerts.setdefault(cid, []).append({"reason": reason, "status": status, "ts": ts})
                for cid, verd, conf, action in q(
                        "SELECT community_id, verdict, confidence, action FROM verdicts "
                        f"WHERE community_id IN ({marks}) ORDER BY id", *part):
                    verdict[cid] = {"verdict": verd, "confidence": conf, "action": action}
                rows += q("SELECT cid, closed_ts, masses, reasons, snapshot, triaged FROM "
                          f"candidates WHERE cid IN ({marks})", *part)
            rows.sort(key=lambda r: (r[1] or 0, r[0]), reverse=True)
            for cid, closed, masses, reasons, snap, triaged in rows:
                try:
                    nodes = json.loads(snap).get("nodes", [])
                except (ValueError, AttributeError):
                    nodes = []
                out["cases"].append({
                    "id": cid, "closed_ts": closed, "title": _title(nodes),
                    "size": sum(1 for n in nodes
                                if not (n.get("extra") or {}).get("outside_community")),
                    "scores": json.loads(masses) if masses else {},
                    "reasons": json.loads(reasons) if reasons else [],
                    "alerts": alerts.get(cid, []), "verdict": verdict.get(cid),
                    "triaged": bool(triaged)})
            out["daily"] = [{"day": d, "reason": r, "n": n} for d, r, n in q(
                "SELECT day, reason, COUNT(*) FROM alerts GROUP BY day, reason ORDER BY day")]
        except sqlite3.Error as e:
            out["waiting"] = f"the store is not ready: {e}"
        finally:
            con.close()
        return out

    def case(self, cid):
        if not os.path.exists(self.db):
            return None
        con = self._con()
        try:
            r = con.execute("SELECT closed_ts, masses, reasons, snapshot, triaged FROM candidates "
                            "WHERE cid=?", (cid,)).fetchone()
            if not r:
                return None
            closed, masses, reasons, snap, triaged = r
            d = json.loads(snap) if snap else {}
            nodes, edges = d.get("nodes", []), d.get("edges", [])
            times = _node_times(nodes, edges, closed)
            title = _title(nodes)
            v = con.execute("SELECT verdict, confidence, grounded, action, payload, ts FROM verdicts "
                            "WHERE community_id=? ORDER BY id DESC LIMIT 1", (cid,)).fetchone()
            verdict = None
            if v:
                try:
                    p = json.loads(v[4] or "{}")
                except ValueError:
                    p = {}
                verdict = {"verdict": v[0], "confidence": v[1], "grounded": bool(v[2]),
                           "action": v[3], "ts": v[5], "summary": p.get("summary_markdown"),
                           "cited": p.get("cited_entities") or [],
                           "reason": p.get("reason")}
            # the entities the model cited are always drawn, so its report can point at them
            nodes, edges, hidden = _trim(nodes, edges,
                                         keep=set((verdict or {}).get("cited") or []))
            alerts = [{"reason": a, "status": s_, "ts": t} for a, s_, t in con.execute(
                "SELECT reason, status, ts FROM alerts WHERE cid=? ORDER BY id", (cid,))]
            return {"id": cid, "closed_ts": closed, "title": title,
                    "scores": json.loads(masses) if masses else {},
                    "reasons": json.loads(reasons) if reasons else [],
                    "triaged": bool(triaged), "verdict": verdict, "alerts": alerts,
                    "hidden": hidden,
                    "nodes": [_view_node(n, times.get(n["id"])) for n in nodes],
                    "edges": [{"from": e.get("from"), "to": e.get("to"),
                               "label": str(e.get("label", "")).replace("\n", " "),
                               "t": e.get("last_ts"),
                               "synthetic": bool((e.get("extra") or {}).get("synthetic")),
                               "attribution": (e.get("extra") or {}).get("attribution")}
                              for e in edges]}
        except (sqlite3.Error, ValueError):
            return None
        finally:
            con.close()


def host_allowed(host_header, extra=()):
    """The dashboard serves command lines and paths, so it answers only requests that
    name it by an IP address, by localhost, or by a name in KEXDR_DASHBOARD_ALLOWED_HOSTS.
    A web page that rebinds its own domain name to 127.0.0.1 (DNS rebinding) sends that
    name in Host, and is refused."""
    host = (host_header or "").strip().lower()
    if not host:
        return False
    if host.startswith("["):                       # [v6]:port
        name = host[1:host.find("]")] if "]" in host else host[1:]
    else:
        name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    if name in ("localhost",) or name in extra:
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def handler_for(state):
    extra = {h.strip().lower() for h in
             os.environ.get("KEXDR_DASHBOARD_ALLOWED_HOSTS", "").split(",") if h.strip()}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype):
            try:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Security-Policy",
                                 "default-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                 "frame-ancestors 'none'")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass                                   # the browser went away

        def do_GET(self):
            if not host_allowed(self.headers.get("Host"), extra):
                self._send(403, b"forbidden host; set KEXDR_DASHBOARD_ALLOWED_HOSTS to "
                                b"reach the dashboard by name", "text/plain")
                return
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            elif path == "/api/state":
                try:
                    body = json.dumps(state.snapshot(), default=str).encode()
                except Exception as e:     # one odd record must not blank the page
                    body = json.dumps({"collector": {}, "counts": {}, "cases": [],
                                       "daily": [], "waiting": f"cannot read the store: "
                                       f"{type(e).__name__}"}).encode()
                self._send(200, body, "application/json")
            elif path == "/api/graph":
                try:
                    body = json.dumps(state.graph(), default=str).encode()
                except Exception as e:
                    body = json.dumps({"available": False, "why": f"cannot read the graph: "
                                       f"{type(e).__name__}"}).encode()
                self._send(200, body, "application/json")
            elif path == "/api/case":
                qs = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
                cid = (qs.get("id") or [""])[0][:64]
                try:
                    c = state.graph_case(cid) if (qs.get("src") or [""])[0] == "graph" else state.case(cid)
                except Exception:
                    c = None
                if c is None:
                    self._send(404, b'{"error": "no such case"}', "application/json")
                else:
                    self._send(200, json.dumps(c, default=str).encode(), "application/json")
            elif path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")    # none; avoids a console error
            else:
                self._send(404, b"not found", "text/plain")

        do_HEAD = do_GET          # same status and headers, no body
    return H


def main():
    ap = argparse.ArgumentParser(description="keXDR live dashboard (read-only)")
    ap.add_argument("--db", default="data/hippocampus.db")
    ap.add_argument("--logs", default="data/logs")
    ap.add_argument("--report", default="data/report/report.html")
    ap.add_argument("--bind", default=os.environ.get("KEXDR_DASHBOARD_BIND", "127.0.0.1"))
    try:
        port = int(os.environ.get("KEXDR_DASHBOARD_PORT") or 8080)
    except ValueError:
        port = 8080
    ap.add_argument("--port", type=int, default=port)
    # the probe's interval: a sensor is "possibly detached" after three missed heartbeats
    try:
        hb = float(os.environ.get("KEXDR_HEARTBEAT_INTERVAL_S") or 30.0)
    except ValueError:
        hb = 30.0
    ap.add_argument("--heartbeat-interval", type=float, default=hb if hb > 0 else 30.0)
    args = ap.parse_args()
    state = State(args.db, args.logs, args.report, args.heartbeat_interval)
    srv = ThreadingHTTPServer((args.bind, args.port), handler_for(state))
    print(f"[dashboard] http://{args.bind}:{args.port}/", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
