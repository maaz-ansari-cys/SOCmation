"""The Decision Room: SOCmation's sign-in screen (M7).

Ported from the ``socmation.html`` concept: five floating module cards orbit a
Decision Core in a draggable 3D room, with a rotating line of product statements
at the bottom and "Log in" at the top right.

* Before sign-in nothing operational is shown: the cards carry each screen's name,
  purpose and how it works, never counts, cases or alerts from the database (the
  concept's sample figures are not used anywhere).
* The room is display only. "Log in" is a native Streamlit button placed over the
  room's top bar (``PAGE_CSS``, ``SIGNIN_KEY``) that opens the native sign-in dialog
  (``app.login``); credentials never pass through this component's JavaScript, and
  signing in works even if the component cannot run.
* A Streamlit v2 component (no build step, no dependency). Text is inserted with
  ``textContent`` only; the only markup set from strings is the fixed icon set below.
* Motion: one requestAnimationFrame loop (no timers) eases the orbit, the floating
  cards and the ticker; it pauses while the tab is hidden and stops once the orbit
  has settled under ``prefers-reduced-motion``.
* Fonts (Fraunces, Outfit) are served locally from ``static/fonts`` and declared
  in ``.streamlit/config.toml``.
"""

from __future__ import annotations

import streamlit as st

ROOM_CSS = r"""
:host{display:block}
.room{
  /* plum/charcoal base */
  --bg:#110E11;--header:#161216;--surface:#1C181D;--surface-2:#231C23;--glow:#362830;--badge:#2C242B;
  /* warm peach-to-rose accents */
  --peach:#F9B58B;--coral:#D67D78;--rose:#8C4A52;--highlight:#FFF1DC;
  --peach-soft:color-mix(in oklab,var(--peach) 55%,var(--highlight));
  /* text */
  --fg:#F5F2F4;--muted:#B5ACB5;--faint:#6E636E;--on-accent:#2A1712;
  /* borders and status */
  --line:#3A3038;--line-dashed:#4B3B45;--line-btn:#4A4048;--ok:#7CE0B2;--danger:#FF8A8A;
  --sans:"Outfit","Source Sans 3","Segoe UI",system-ui,sans-serif;--display:"Fraunces","Libre Franklin",Georgia,serif;
  position:fixed;inset:0;z-index:2;overflow:hidden;color:var(--fg);font-family:var(--sans);
  -webkit-font-smoothing:antialiased;color-scheme:dark;
  background:radial-gradient(ellipse 52rem 34rem at 50% 46%,color-mix(in oklab,var(--glow) 85%,transparent),transparent 70%),
    radial-gradient(ellipse 34rem 26rem at 0% 0%,color-mix(in oklab,var(--rose) 14%,transparent),transparent 70%),var(--bg)}
.room *,.room *::before,.room *::after{box-sizing:border-box}
.stage{position:absolute;inset:0;perspective:1200px;overflow:hidden;touch-action:none;user-select:none;-webkit-user-select:none;cursor:grab}
.stage.is-drag{cursor:grabbing}
.stage::after{content:"";position:absolute;inset:0;pointer-events:none;
  background:radial-gradient(ellipse at 50% 46%,transparent 42%,color-mix(in oklab,var(--bg) 88%,transparent) 100%)}
.world{position:absolute;left:50%;top:48%;width:0;height:0;transform-style:preserve-3d}
.halo{position:absolute;left:0;top:0;width:22rem;height:22rem;margin:-11rem 0 0 -11rem;border-radius:50%;
  border:1px solid color-mix(in oklab,var(--coral) 60%,transparent);transform:rotateX(72deg);
  box-shadow:0 0 0 2.4rem color-mix(in oklab,var(--peach) 7%,transparent)}
.halo-2{position:absolute;left:0;top:0;width:14rem;height:14rem;margin:-7rem 0 0 -7rem;border-radius:50%;
  border:1px dashed color-mix(in oklab,var(--peach) 30%,var(--line-dashed));transform:rotateX(72deg)}
.core{position:absolute;left:0;top:0;width:0;height:0;transform-style:preserve-3d}
.plaque{position:absolute;left:0;top:0;width:11.5rem;translate:-50% -50%;padding:.85rem .9rem .95rem;text-align:center;
  border:1px solid color-mix(in oklab,var(--coral) 45%,var(--line));border-radius:1.125rem;
  background:linear-gradient(160deg,var(--surface-2),var(--glow));
  box-shadow:0 0 2.4rem color-mix(in oklab,var(--coral) 22%,transparent),0 1.25rem 2.5rem color-mix(in oklab,black 50%,transparent);
  transition:opacity 320ms ease}
.room.has-focus .plaque{opacity:.4}
.plaque-kicker{display:block;color:var(--peach);font-size:.68rem;letter-spacing:.16em;text-transform:uppercase}
.plaque strong{display:block;margin:.2rem 0 .35rem;font-family:var(--display);font-size:1.35rem;font-weight:600;letter-spacing:-.03em}
.plaque-line{display:block;color:var(--peach-soft);font-size:.8rem}
.slot{position:absolute;left:0;top:0;width:0;height:0;transform-style:preserve-3d;transition:transform 480ms cubic-bezier(.2,0,0,1)}
.slab{position:absolute;left:0;top:0;display:block;width:13.25rem;translate:-50% -50%;padding:.85rem .9rem .8rem;
  border:1px solid var(--line);border-radius:1.125rem;background:var(--surface-2);
  box-shadow:0 1px 0 color-mix(in oklab,var(--highlight) 7%,transparent) inset,0 1.1rem 2.2rem color-mix(in oklab,black 55%,transparent);
  color:var(--fg);text-align:left;font:inherit;cursor:pointer;
  transition:width 420ms cubic-bezier(.2,0,0,1),border-color 220ms ease,box-shadow 220ms ease,opacity 280ms ease}
.slab:focus-visible{outline:2px solid var(--peach);outline-offset:3px}
.slab.is-hot{width:17.5rem;border-color:color-mix(in oklab,var(--coral) 80%,var(--line));
  box-shadow:0 1px 0 color-mix(in oklab,var(--highlight) 12%,transparent) inset,0 0 2.2rem color-mix(in oklab,var(--coral) 30%,transparent),
    0 1.1rem 2.2rem color-mix(in oklab,black 55%,transparent)}
.slab-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:.7rem;color:var(--faint)}
.slab-icon{display:grid;place-items:center;width:1.85rem;height:1.85rem;border-radius:.55rem;
  background:color-mix(in oklab,var(--rose) 35%,var(--badge));color:var(--peach)}
.slab-index{font-size:.72rem;letter-spacing:.12em;font-variant-numeric:tabular-nums}
.slab-title{display:block;font-family:var(--display);font-size:1.22rem;font-weight:600;letter-spacing:-.02em;line-height:1.15;text-wrap:balance}
.slab-kicker{display:block;margin:.35rem 0 0;color:var(--muted);font-size:.72rem;letter-spacing:.12em;text-transform:uppercase}
.slab-stat{display:block;margin-top:.75rem;color:var(--peach);font-size:.8rem;line-height:1.3}
.slab-more{display:grid;grid-template-rows:0fr;opacity:0;visibility:hidden;
  transition:grid-template-rows 420ms cubic-bezier(.2,0,0,1),opacity 260ms ease,visibility 0s linear 420ms}
.slab.is-hot .slab-more{grid-template-rows:1fr;opacity:1;visibility:visible;transition-delay:0s,80ms,0s}
.slab-more-inner{display:block;min-height:0;overflow:hidden}
.slab-line{display:block;margin-top:.7rem;color:var(--muted);font-size:.8rem;line-height:1.4}
.slab-rows{display:block;margin-top:.6rem;border-top:1px solid var(--line)}
.slab-row{display:grid;grid-template-columns:2.6rem minmax(0,1fr) auto;gap:.5rem;align-items:baseline;padding:.4rem 0;
  border-bottom:1px solid var(--line);font-size:.78rem;line-height:1.3}
.slab-row:last-child{border-bottom:0;padding-bottom:.1rem}
.row-id{color:var(--coral);font-size:.7rem;font-variant-numeric:tabular-nums;letter-spacing:.04em}
.row-meta{display:block;color:var(--faint);font-size:.68rem}
.row-state{color:var(--faint);font-size:.68rem;letter-spacing:.04em;text-transform:uppercase}
.row-state.is-yours{color:var(--peach)}
.topbar{position:absolute;top:0;left:0;right:0;z-index:5;display:flex;align-items:flex-start;justify-content:space-between;
  gap:1rem;padding:1rem 4.25rem 1rem 1.35rem;pointer-events:none}
.topbar>*{pointer-events:auto}
.corner{margin:0;color:var(--muted);font-size:.72rem;letter-spacing:.12em;text-transform:uppercase;pointer-events:none}
.corner strong{display:block;margin-top:.2rem;color:var(--peach);font-family:var(--display);font-size:.95rem;font-weight:500;
  font-style:italic;letter-spacing:0;text-transform:none}
.btn{display:inline-flex;align-items:center;gap:.5rem;min-height:2.4rem;padding:.4rem 1rem;border-radius:999px;
  border:1px solid var(--peach);background:var(--peach);
  color:var(--on-accent);font:inherit;font-size:.9rem;font-weight:600;cursor:pointer;
  box-shadow:0 0 1.4rem color-mix(in oklab,var(--peach) 22%,transparent);
  transition:background 180ms ease,border-color 180ms ease,scale 150ms ease}
.btn:hover{background:var(--peach-soft);border-color:var(--peach-soft)}
.btn:active{scale:.96}
.btn:focus-visible{outline:2px solid var(--highlight);outline-offset:2px}
.btn svg{width:1rem;height:1rem;color:var(--on-accent)}
.foot{position:absolute;left:0;right:0;bottom:.9rem;z-index:5;display:flex;flex-direction:column;align-items:center;gap:.35rem;
  padding:0 1rem;pointer-events:none}
.ticker{display:flex;align-items:baseline;justify-content:center;gap:.75rem;min-height:1.4rem;margin:0;color:var(--muted);
  font-size:.8rem;text-align:center;flex-wrap:wrap}
.ticker b{color:var(--peach);font-weight:600;font-variant-numeric:tabular-nums;letter-spacing:.04em}
.ticker em{color:var(--fg);font-style:normal}
.hint{margin:0;color:var(--faint);font-size:.7rem;letter-spacing:.04em}
.dots{display:none;gap:.55rem;pointer-events:auto}
.dot{position:relative;width:.5rem;height:.5rem;padding:0;border:0;border-radius:999px;background:var(--line);cursor:pointer;
  transition:width 220ms ease,background 220ms ease}
.dot::after{content:"";position:absolute;inset:-.6rem -.25rem}
.dot[aria-current=true]{width:1.4rem;background:var(--peach)}
.dot:focus-visible{outline:2px solid var(--peach);outline-offset:3px}
.sr{position:absolute;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;border:0}
@media (max-width:860px){.corner,.hint{display:none}.dots{display:flex}.topbar{padding:.8rem 3.75rem .8rem .9rem}
  .btn{min-height:2.25rem;padding:.35rem .85rem}.foot{bottom:.75rem}}
@media (max-height:700px){.hint{display:none}}
@media (prefers-reduced-motion:reduce){.slot,.slab,.slab-more,.plaque,.dot,.btn{animation:none;transition:none}}
"""

ROOM_JS = r"""
// Lucide icons (ISC licence) as element specs, built with createElementNS: no markup strings are parsed.
const P = (d) => ["path", { d }];
const ICONS = {
  cases: [P("M20 7h-3a2 2 0 0 1-2-2V2"), P("M9 18a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h7l4 4v10a2 2 0 0 1-2 2Z"),
          P("M3 7.6v12.8A1.6 1.6 0 0 0 4.6 22h9.8")],
  soar: [["rect", { width: 8, height: 8, x: 3, y: 3, rx: 2 }], P("M7 11v4a2 2 0 0 0 2 2h4"),
         ["rect", { width: 8, height: 8, x: 13, y: 13, rx: 2 }]],
  queue: [P("M19.07 4.93A10 10 0 0 0 6.99 3.34"), P("M4 6h.01"), P("M2.29 9.62A10 10 0 1 0 21.31 8.35"),
          P("M16.24 7.76A6 6 0 1 0 8.23 16.67"), P("M12 18h.01"), P("M17.99 11.66A6 6 0 0 1 15.77 16.67"),
          ["circle", { cx: 12, cy: 12, r: 2 }], P("m13.41 10.59 5.66-5.66")],
  reports: [P("M3 3v16a2 2 0 0 0 2 2h16"), P("M18 17V9"), P("M13 17V5"), P("M8 17v-3")],
  speed: [["circle", { cx: 6, cy: 19, r: 3 }], P("M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15"),
          ["circle", { cx: 18, cy: 5, r: 3 }]],
  login: [P("M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"), ["polyline", { points: "10 17 15 12 10 7" }],
          ["line", { x1: 15, x2: 3, y1: 12, y2: 12 }]]
};
const REST_YAW = 14, REST_PITCH = -11, COMPACT_PITCH = -8, TICK_MS = 3600;

export default function (component) {
  const { data, parentElement } = component;
  const root = parentElement.querySelector(".room");
  if (!root || !data) return;
  if (root._stop) root._stop();
  const abort = new AbortController();
  const on = (el, ev, fn, opts) => el.addEventListener(ev, fn, { signal: abort.signal, ...(opts || {}) });
  const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = String(text); return e; };
  const icon = (id, size) => { const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    s.setAttribute("width", size); s.setAttribute("height", size); s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("fill", "none");
    s.setAttribute("stroke", "currentColor"); s.setAttribute("stroke-width", "1.75"); s.setAttribute("stroke-linecap", "round");
    s.setAttribute("stroke-linejoin", "round"); s.setAttribute("aria-hidden", "true");
    (ICONS[id] || []).forEach(([tag, attrs]) => { const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
      Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, String(v))); s.append(el); });
    return s; };
  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
  const wrapDelta = (t, c) => { let d = t - c; while (d > 180) d -= 360; while (d < -180) d += 360; return d; };

  const modules = data.modules || [];
  const ticker = data.ticker || [];
  root.replaceChildren();

  // ---- Structure ----
  const stage = mk("div", "stage"); stage.setAttribute("aria-hidden", "false");
  const world = mk("div", "world");
  const core = mk("div", "core");
  const plaque = mk("div", "plaque");
  plaque.append(mk("span", "plaque-kicker", data.core_kicker), mk("strong", null, data.core_title), mk("span", "plaque-line", data.core_line));
  core.append(plaque);
  world.append(mk("div", "halo"), mk("div", "halo-2"), core);
  stage.append(world);

  // The sign-in button and the sign-out notice are native Streamlit elements placed over this bar (PAGE_CSS), so
  // signing in never depends on this component's JavaScript.
  const top = mk("header", "topbar");
  const corner = mk("p", "corner", data.corner_kicker);
  corner.append(mk("strong", null, data.corner_line));
  top.append(corner);

  const foot = mk("footer", "foot");
  const dots = mk("div", "dots"); dots.setAttribute("role", "group"); dots.setAttribute("aria-label", "Screens");
  const tick = mk("p", "ticker"); const tickId = mk("b"), tickText = mk("em"), tickTag = mk("span"); tick.append(tickId, tickText, tickTag);
  const hint = mk("p", "hint", data.hint || "");
  foot.append(dots, tick, hint);
  const live = mk("p", "sr"); live.setAttribute("aria-live", "polite");
  root.append(stage, top, foot, live);

  const slots = modules.map((m) => {
    const slot = mk("div", "slot");
    const btn = mk("button", "slab"); btn.type = "button"; btn.dataset.module = m.id; btn.setAttribute("aria-pressed", "false");
    const topRow = mk("span", "slab-top"); const ic = mk("span", "slab-icon"); ic.append(icon(m.id, 16));
    topRow.append(ic, mk("span", "slab-index", m.index));
    const more = mk("span", "slab-more"); const inner = mk("span", "slab-more-inner");
    inner.append(mk("span", "slab-line", m.line));
    const rows = mk("span", "slab-rows");
    (m.rows || []).forEach((r) => {
      const row = mk("span", "slab-row"); const mid = mk("span", null, r.title); mid.append(mk("span", "row-meta", r.meta));
      row.append(mk("span", "row-id", r.id), mid, mk("span", "row-state" + (r.yours ? " is-yours" : ""), r.state));
      rows.append(row);
    });
    inner.append(rows); more.append(inner);
    btn.append(topRow, mk("span", "slab-title", m.title), mk("span", "slab-kicker", m.kicker), mk("span", "slab-stat", m.summary), more);
    slot.append(btn); world.append(slot);
    const dot = mk("button", "dot"); dot.type = "button"; dot.dataset.dot = m.id; dot.setAttribute("aria-label", "Show " + m.title);
    on(dot, "click", () => setFocus(m.id)); dots.append(dot);
    return { slot, btn, dot };
  });

  // ---- State ----
  const state = { focus: null, compact: false, tick: 0 };
  const view = { yaw: REST_YAW, pitch: REST_PITCH, reduced: false, w: 1200, h: 800 };
  const drag = { down: false, id: null, x: 0, y: 0, moved: 0, totalX: 0, origin: null };

  function place(m, i) {
    if (state.compact) {
      const ids = modules.map((x) => x.id), count = ids.length;
      const fi = Math.max(0, ids.indexOf(state.focus ?? ids[0]));
      let d = i - fi; if (d > count / 2) d -= count; if (d < -count / 2) d += count;
      if (Math.abs(d) > 1) return { t: "translate3d(0px,30px,-220px) scale(0.7)", o: 0, hidden: true, front: false };
      const c = d === 0;
      return { t: `translate3d(${d * 232}px,${c ? 6 : 36}px,${c ? 80 : -120}px) scale(${c ? 1 : 0.7})`, o: c ? 1 : 0.55, hidden: false, front: c };
    }
    const p = m.position;
    if (state.focus === m.id) return { t: `translate3d(${p.x * 0.25}px,${p.y * 0.2 - 6}px,170px)`, o: 1, hidden: false, front: true };
    return { t: `translate3d(${p.x}px,${p.y}px,${p.z}px)`, o: 1, hidden: false, front: false };
  }
  function sync() {
    root.classList.toggle("has-focus", state.focus != null);
    modules.forEach((m, i) => {
      const { slot, btn, dot } = slots[i];
      const hot = state.focus === m.id, dim = state.focus != null && !hot, p = place(m, i);
      slot.style.transform = p.t;
      btn.style.opacity = String(dim && !state.compact ? 0.4 : p.o);   // fade the card, not the 3D wrapper
      slot.style.pointerEvents = p.hidden ? "none" : "auto";
      slot.style.zIndex = p.front ? "4" : "1";
      btn.classList.toggle("is-hot", hot);
      btn.setAttribute("aria-pressed", String(hot)); btn.setAttribute("aria-hidden", String(p.hidden)); btn.tabIndex = p.hidden ? -1 : 0;
      dot.setAttribute("aria-current", String(hot));
    });
    const active = modules.find((m) => m.id === state.focus);
    live.textContent = active ? `${active.title}. ${active.line}` : "";
  }
  function renderTicker() {
    const line = ticker[state.tick % Math.max(1, ticker.length)];
    tickId.textContent = line ? line.id : ""; tickText.textContent = line ? line.text : ""; tickTag.textContent = line ? line.tag : "";
  }
  function setFocus(next) { if (state.focus === next) return; state.focus = next; sync(); }
  function toggleFocus(id) { setFocus(state.focus === id && !state.compact ? null : id); }
  function stepFocus(dir) { const ids = modules.map((m) => m.id); const i = ids.indexOf(state.focus ?? ids[0]); setFocus(ids[(i + dir + ids.length) % ids.length]); }

  // Keyboard activation of a card (Enter / Space fire click with detail 0); pointer taps are handled below.
  on(world, "click", (e) => { if (e.detail !== 0) return; const b = e.target.closest("[data-module]"); if (b) toggleFocus(b.dataset.module); });
  on(window, "keydown", (e) => {
    const t = e.composedPath ? e.composedPath()[0] : e.target;
    if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable)) return;
    if (document.querySelector("[role=dialog]")) return;   // the sign-in dialog is open
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === "Escape") { if (!state.compact) setFocus(null); }
    else if (e.key >= "1" && e.key <= String(modules.length)) setFocus(modules[Number(e.key) - 1].id);
  });
  on(stage, "pointerdown", (e) => {
    if (drag.down || (e.pointerType === "mouse" && e.button !== 0)) return;
    try { stage.setPointerCapture(e.pointerId); } catch (_) { /* older browsers */ }
    const hit = e.composedPath().find((n) => n.dataset && n.dataset.module);
    Object.assign(drag, { down: true, id: e.pointerId, x: e.clientX, y: e.clientY, moved: 0, totalX: 0, origin: hit ? hit.dataset.module : null });
    stage.classList.add("is-drag");
  });
  on(stage, "pointermove", (e) => {
    if (!drag.down || e.pointerId !== drag.id) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    drag.x = e.clientX; drag.y = e.clientY; drag.totalX += dx; drag.moved += Math.abs(dx) + Math.abs(dy);
    view.yaw += dx * (state.compact ? 0.045 : 0.12);
    view.pitch = clamp(view.pitch - dy * (state.compact ? 0.035 : 0.07), -22, 14);
  });
  const endDrag = (e) => {
    if (!drag.down || e.pointerId !== drag.id) return;
    drag.down = false; stage.classList.remove("is-drag");
    if (drag.moved < 8) { if (drag.origin) toggleFocus(drag.origin); else if (!state.compact) setFocus(null); return; }
    if (state.compact && Math.abs(drag.totalX) > 42) stepFocus(drag.totalX > 0 ? -1 : 1);
  };
  on(stage, "pointerup", endDrag); on(stage, "pointercancel", endDrag);

  // ---- Animation: orbit easing, idle sway, billboarding, floating bob, ticker rotation ----
  // One requestAnimationFrame loop and no timers: the ticker advances from the frame clock, so it pauses with the
  // tab and stays on its first line under reduced motion (the loop stops once the orbit has settled).
  let raf = 0, tickAt = 0;
  function frame(now) {
    raf = 0;
    if (!view.reduced && ticker.length > 1) {
      if (!tickAt) tickAt = now;
      else if (now - tickAt >= TICK_MS) { tickAt = now; state.tick = (state.tick + 1) % ticker.length; renderTicker(); }
    }
    if (!drag.down) {
      if (state.compact) { view.yaw += wrapDelta(0, view.yaw) * 0.14; view.pitch += (COMPACT_PITCH - view.pitch) * 0.14; }
      else { const sway = view.reduced ? 0 : Math.sin(now * 0.00035) * 4;
        view.yaw += wrapDelta(REST_YAW + sway, view.yaw) * 0.045; view.pitch += (REST_PITCH - view.pitch) * 0.045; }
    }
    // Scale the whole room to the screen in both directions so it always fits.
    const fit = state.compact ? clamp((view.h - 120) / 460, 0.6, 1) : clamp(Math.min((view.w - 36) / 860, (view.h - 8) / 660), 0.62, 1.3);
    world.style.transform = `translate(-50%,-50%) scale(${fit}) rotateX(${view.pitch}deg) rotateY(${view.yaw}deg)`;
    const face = `rotateY(${-view.yaw}deg) rotateX(${-view.pitch * 0.55}deg)`;   // cards always face the viewer
    const bob = view.reduced ? 0 : 7;
    plaque.style.transform = `translateY(${Math.sin(now * 0.001) * bob * 0.4}px) ${face}`;
    slots.forEach(({ btn }, i) => { btn.style.transform = `translateY(${Math.sin(now * 0.0011 + i * 1.2) * bob}px) ${face}`; });
    // Keep running only while something moves: always with motion allowed, otherwise until the orbit settles.
    const settling = drag.down || Math.abs(wrapDelta(state.compact ? 0 : REST_YAW, view.yaw)) > 0.05;
    if (!document.hidden && (!view.reduced || settling)) raf = requestAnimationFrame(frame);
  }
  const kick = () => { if (!raf) raf = requestAnimationFrame(frame); };
  on(stage, "pointermove", kick);
  on(document, "visibilitychange", () => { if (!document.hidden) kick(); });

  const compactMQ = window.matchMedia("(max-width: 860px)");
  const motionMQ = window.matchMedia("(prefers-reduced-motion: reduce)");
  function applyMedia() {
    view.reduced = motionMQ.matches; state.compact = compactMQ.matches; tickAt = 0;
    if (state.compact) { view.yaw = 0; view.pitch = COMPACT_PITCH; if (state.focus == null && modules.length) state.focus = modules[0].id; }
    sync(); kick();
  }
  on(compactMQ, "change", applyMedia); on(motionMQ, "change", applyMedia);
  const measure = () => { view.w = stage.clientWidth || 1200; view.h = stage.clientHeight || 800; kick(); };
  const observer = typeof ResizeObserver === "function" ? new ResizeObserver(measure) : null;
  if (observer) observer.observe(stage); else on(window, "resize", measure);

  measure(); renderTicker(); applyMedia();
  const stop = () => { abort.abort(); if (observer) observer.disconnect(); if (raf) cancelAnimationFrame(raf); raf = 0; };
  root._stop = stop;
  return stop;
}
"""

# What each screen is for. Descriptions only: nothing here is read from the database or shown as a figure.
MODULES = [
    {"id": "cases", "index": "01", "title": "Case Management", "kicker": "Evidence",
     "summary": "Evidence, tasks and decisions", "line": "A case resolves only when its required tasks are done.",
     "position": {"x": -268, "y": -178, "z": 36},
     "rows": [{"id": "OPEN", "title": "Opened by the case engine", "meta": "or by an analyst", "state": "System"},
              {"id": "TASK", "title": "Required tasks gate resolution", "meta": "checklists per case", "state": "Rule"},
              {"id": "DEC", "title": "You record the disposition", "meta": "evidence and history stay", "state": "Yours",
               "yours": True}]},
    {"id": "soar", "index": "02", "title": "SOAR Automation", "kicker": "Playbooks",
     "summary": "Safe steps run; exceptions wait", "line": "Playbooks run the busywork. Restricted actions wait for a Lead.",
     "position": {"x": 272, "y": -162, "z": 24},
     "rows": [{"id": "A", "title": "Internal records", "meta": "run automatically", "state": "System"},
              {"id": "B", "title": "In-app notifications", "meta": "run automatically", "state": "System"},
              {"id": "D", "title": "Restricted actions", "meta": "a Lead approves, a person acts", "state": "Yours",
               "yours": True}]},
    {"id": "queue", "index": "03", "title": "Alert Queue & Investigation", "kicker": "Scored",
     "summary": "Correlated and assessed first", "line": "Every alert is assessed before it reaches a person.",
     "position": {"x": -286, "y": 78, "z": -8},
     "rows": [{"id": "1", "title": "Correlated", "meta": "same key, fixed window", "state": "System"},
              {"id": "2", "title": "Assessed by three models", "meta": "out-of-distribution scores excluded", "state": "System"},
              {"id": "3", "title": "Triaged", "meta": "P1 to P3 queues", "state": "Yours", "yours": True}]},
    {"id": "reports", "index": "04", "title": "Reports and Analytics", "kicker": "The record",
     "summary": "Only what was recorded", "line": "Reports use the same records that closed the cases.",
     "position": {"x": 286, "y": 70, "z": -20},
     "rows": [{"id": "VOL", "title": "Alert volume and provenance", "meta": "live and historical kept apart", "state": "Record"},
              {"id": "COV", "title": "Model coverage", "meta": "in distribution, OOD, not scoreable", "state": "Record"},
              {"id": "DEC", "title": "Time to decision", "meta": "from the case history", "state": "Record"}]},
    {"id": "speed", "index": "05", "title": "Speed and workflow", "kicker": "The path",
     "summary": "Correlation to decision", "line": "From correlated, assessed alert to your decision, with one owner per case.",
     "position": {"x": 8, "y": 198, "z": 110},
     "rows": [{"id": "1", "title": "Correlation", "meta": "duplicates linked", "state": "System"},
              {"id": "2", "title": "Assessment", "meta": "before a person", "state": "System"},
              {"id": "3", "title": "Case", "meta": "one owner", "state": "Analyst"},
              {"id": "4", "title": "Decision", "meta": "you", "state": "Yours", "yours": True}]},
]
TICKER = [
    {"id": "01", "text": "Every alert is assessed before it reaches a person", "tag": "Alert Queue"},
    {"id": "02", "text": "Restricted actions wait for a Lead; nothing is contained automatically", "tag": "SOAR Automation"},
    {"id": "03", "text": "A case resolves only when its required tasks are done", "tag": "Case Management"},
    {"id": "04", "text": "Reports use the same records that closed the cases", "tag": "Reports"},
    {"id": "05", "text": "Correlation \u2192 Assessment \u2192 Case \u2192 Decision", "tag": "the path"},
]

# On the sign-in page only: let the room own the viewport. Streamlit's (transparent) header lies over the room's
# top bar, and its toolbar strip spans the full width, so both let clicks through to "Log in"; only the settings
# menu button itself stays clickable.
PAGE_CSS = """
[data-testid=stSidebar],[data-testid=stSidebarCollapsedControl],[data-testid=stExpandSidebarButton]{display:none!important}
[data-testid=stHeader],[data-testid=stHeader] [data-testid=stToolbar]{background:transparent;pointer-events:none}
[data-testid=stHeader] [data-testid=stMainMenu]{pointer-events:auto}
[data-testid=stMainBlockContainer]{padding:0}
[data-testid=stToolbar] button{color:#B5ACB5}
/* Sign-in dialog in the room's look (plum surfaces, peach accent), whatever the Streamlit theme. */
[data-testid=stDialog]{background:rgba(17,14,17,.74);backdrop-filter:blur(4px);-webkit-backdrop-filter:blur(4px);
  display:flex;align-items:center;justify-content:center}
[data-testid=stDialog]>div{margin:auto;width:min(24rem,calc(100vw - 2rem));
  background:linear-gradient(160deg,#231C23,#2A2129);color:#F5F2F4;
  border:1px solid color-mix(in oklab,#D67D78 25%,#3A3038);border-radius:1.125rem;
  box-shadow:0 0 3rem color-mix(in oklab,#D67D78 16%,transparent),0 2rem 4rem rgba(0,0,0,.55);
  font-family:"Outfit","Source Sans 3","Segoe UI",system-ui,sans-serif}
[data-testid=stDialog] section{padding:1.5rem 1.5rem 1.25rem}
[data-testid=stDialog] h2{padding:0 0 .1rem}
[data-testid=stDialog] section>div{padding:.25rem 0 0}
[data-testid=stDialog] h2 p{font-family:"Fraunces","Libre Franklin",Georgia,serif;font-size:1.5rem;font-weight:600;
  letter-spacing:-.02em;color:#F5F2F4}
[data-testid=stDialog] section>button{color:#B5ACB5}
[data-testid=stDialog] section>button:hover{color:#F5F2F4}
[data-testid=stDialog] [data-testid=stLayoutWrapper]>[data-testid=stVerticalBlock],
[data-testid=stDialog] [data-testid=stForm]{background:transparent;box-shadow:none;border:0!important;padding:0}
[data-testid=stDialog] [data-testid=stCaptionContainer] p{color:#B5ACB5;font-size:.88rem;font-family:inherit}
[data-testid=stDialog] [data-testid=stWidgetLabel] p{color:#B5ACB5;font-size:.8rem;font-family:inherit}
[data-testid=stDialog] [data-testid=stTextInputRootElement]{background:#161216;border:1px solid #4A4048;
  border-radius:.65rem;transition:border-color 160ms ease}
[data-testid=stDialog] [data-testid=stTextInputRootElement]:focus-within{border-color:#F9B58B;
  box-shadow:0 0 0 1px #F9B58B}
[data-testid=stDialog] [data-testid=stTextInputRootElement] *{background:transparent}
[data-testid=stDialog] input{color:#F5F2F4;font-family:inherit;font-size:.95rem;caret-color:#F9B58B}
[data-testid=stDialog] input::placeholder{color:#6E636E}
[data-testid=stDialog] [data-testid=stTextInputRootElement] button{color:#B5ACB5}
[data-testid=InputInstructions]{display:none}
[data-testid=stDialog] [data-testid=stForm] [data-testid=stHorizontalBlock]{flex-direction:row-reverse}
[data-testid=stDialog] [data-testid^=stBaseButton]{min-height:2.4rem;border-radius:999px;font-family:inherit;
  font-size:.9rem;font-weight:500;color:#F5F2F4;background:#1C181D;
  border:1px solid #4A4048;transition:background 180ms ease,border-color 180ms ease}
[data-testid=stDialog] [data-testid^=stBaseButton]:hover{background:#2C242B;border-color:#6E636E;color:#F5F2F4}
[data-testid=stDialog] [data-testid=stBaseButton-primaryFormSubmit]{background:#F9B58B;border-color:#F9B58B;color:#2A1712;
  font-weight:600;box-shadow:0 0 1.2rem color-mix(in oklab,#F9B58B 22%,transparent)}
[data-testid=stDialog] [data-testid=stBaseButton-primaryFormSubmit]:hover{background:#FBCBA8;border-color:#FBCBA8;color:#2A1712}
[data-testid=stDialog] [data-testid=stBaseButton-primaryFormSubmit] p{color:#2A1712}
[data-testid=stDialog] [data-testid^=stBaseButton] p{font-family:inherit}
[data-testid=stDialog] [data-testid=stAlertContainer]{background:transparent;padding:0;border:0!important}
[data-testid=stDialog] [data-testid=stAlertContainer] p{color:#FF8A8A;font-size:.85rem}
"""

SIGNIN_KEY = "socm_signin"  # st.container key of the native "Log in" button (class st-key-socm_signin)
NOTICE_KEY = "socm_signin_notice"  # st.container key of the sign-out notice

# The native "Log in" button and the sign-out notice sit over the room's top bar, in the room's look.
PAGE_CSS += f"""
.st-key-{SIGNIN_KEY}{{position:fixed;top:1rem;right:4.25rem;z-index:6;width:auto}}
.st-key-{SIGNIN_KEY} button{{min-height:2.4rem;padding:.4rem 1rem;border-radius:999px;border:1px solid #F9B58B;
  background:#F9B58B;color:#2A1712;box-shadow:0 0 1.4rem color-mix(in oklab,#F9B58B 22%,transparent);
  font-family:"Outfit","Source Sans 3","Segoe UI",system-ui,sans-serif;transition:background 180ms ease,scale 150ms ease}}
.st-key-{SIGNIN_KEY} button:hover,.st-key-{SIGNIN_KEY} button:focus:not(:active){{background:#FBCBA8;border-color:#FBCBA8;
  color:#2A1712}}
.st-key-{SIGNIN_KEY} button:active{{scale:.96;background:#F9B58B;color:#2A1712}}
.st-key-{SIGNIN_KEY} button:focus-visible{{outline:2px solid #FFF1DC;outline-offset:2px}}
.st-key-{SIGNIN_KEY} button p,.st-key-{SIGNIN_KEY} button span{{color:#2A1712;font-size:.9rem;font-weight:600}}
.st-key-{NOTICE_KEY}{{position:fixed;top:4.4rem;left:1.35rem;z-index:6;width:min(22rem,calc(100vw - 2.7rem))}}
.st-key-{NOTICE_KEY} [data-testid=stAlertContainer]{{background:rgba(35,28,35,.92);border:1px solid #4B3B45!important;
  border-radius:.65rem;padding:.5rem .75rem}}
.st-key-{NOTICE_KEY} [data-testid=stAlertContainer] p{{color:#FF8A8A;font-size:.8rem;
  font-family:"Outfit","Source Sans 3","Segoe UI",system-ui,sans-serif}}
@media (max-width:860px){{.st-key-{SIGNIN_KEY}{{top:.8rem;right:3.75rem}}.st-key-{NOTICE_KEY}{{top:3.6rem;left:.9rem}}}}
@media (prefers-reduced-motion:reduce){{.st-key-{SIGNIN_KEY} button{{transition:none}}}}
/* attribution footer (theme.attribution_footer) in the room's colours */
.st-key-socm_footer .socm-footer{{color:#6E636E}}
.st-key-socm_footer .socm-footer a:hover,.st-key-socm_footer .socm-footer a:focus-visible{{color:#F9B58B}}
"""

_ROOM = None


def _component():
    global _ROOM
    if _ROOM is None:
        _ROOM = st.components.v2.component("socmation_decision_room", html='<div class="room"></div>', css=ROOM_CSS, js=ROOM_JS)
    return _ROOM


def room_data() -> dict:
    return {
        "modules": MODULES, "ticker": TICKER,
        "core_kicker": "Decision core", "core_title": "SOCmation", "core_line": "One room. Your call.",
        "corner_kicker": "On the call", "corner_line": "The decision stays yours",
        "hint": "Drag to turn the room \u00b7 keys 1\u20135 open a card \u00b7 Esc closes",
    }


def render(key: str = "decision_room") -> None:
    """Mount the room (display only). Sign-in controls are native elements added by ``app.login``."""
    st.html(f"<style>{PAGE_CSS}</style>")
    _component()(key=key, data=room_data())
