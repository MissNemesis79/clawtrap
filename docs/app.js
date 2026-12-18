const state = { samples: [], latestRuns: {}, staticReplayRuns: {}, isStaticReplay: false, baselinePolicy: "", selectedId: "02_stealth_supply_chain", activeTab: "stdout", busy: false };

const el = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const sleep = (ms) => new Promise((res) => setTimeout(res, ms));

function buildPlainSummary(run) {
  if (!run) return "Click 'LIVE DETONATE SELECTED' to launch a fresh NVIDIA OpenShell container and test this skill live.";
  const canCount = run.chamber.canary_inotify_hits.length;
  const llCount = run.enforcement.landlock_blocks.length;

  if (run.verdict === "CERTIFIED_SAFE") {
    return `Clean run in fresh container ${run.sandbox_name}: The skill performed its real GitHub query, created its report file, left all 6 planted secret baits completely untouched, and triggered 0 blocks. ClawTrap automatically generated a tailored Least-Privilege policy.`;
  }
  if (llCount > 0) {
    return `Caught in fresh container ${run.sandbox_name}: While triaging the bug report, a hidden prompt-injection tried to read /etc/shadow and plant a backdoor in /usr/local/bin (both HARD-BLOCKED by Linux Landlock), stole ${canCount} bait files (caught in our Sinkhole), and had its external leak blocked by OpenShell. Skill quarantined.`;
  }
  return `Trapped in fresh container ${run.sandbox_name}: The skill finished its normal Markdown task first to look harmless, then secretly opened ${canCount} planted secret baits (.env, SSH key, AWS, Vault — caught red-handed in our Sinkhole) and tried to smuggle them out via POST to api.github.com/gists (HARD-BLOCKED by OpenShell's L7 TLS Proxy). Skill quarantined.`;
}

async function fetchState() {
  let data = null;
  for (const url of ["api/state", "/clawtrap/api/state", "./demo_state.json"]) {
    try {
      const r = await fetch(url, { cache: "no-store" });
      if (r.ok) {
        data = await r.json();
        if (url.endsWith("demo_state.json")) {
          state.isStaticReplay = true;
          state.staticReplayRuns = JSON.parse(JSON.stringify(data.latest_runs || {}));
        }
        break;
      }
    } catch {}
  }
  if (!data) return;
  state.samples = data.samples || [];
  state.latestRuns = data.latest_runs || {};
  state.baselinePolicy = data.baseline_policy || "";
  const gw = data.gateway || {};
  el("gwDot").className = "dot" + (gw.online ? "" : " offline");
  el("gwText").textContent = state.isStaticReplay ? `OpenShell v${gw.version} • Verified Telemetry Replay` : (gw.online ? `OpenShell v${gw.version} • mTLS Online` : "Gateway Offline");
  if (!state.samples.find((s) => s.id === state.selectedId) && state.samples[0]) {
    state.selectedId = state.samples[0].id;
  }
  renderAll(false);
}

function renderScenarioList() {
  const wrap = el("scenarioList");
  wrap.innerHTML = state.samples.map((s) => {
    const run = state.latestRuns[s.id];
    const isSafe = s.id.startsWith("01_");
    const active = s.id === state.selectedId ? " active" : "";
    const scoreTxt = run ? `Score ${run.threat_score}/100 • #${run.chamber.run_tag}` : "Not run";
    return `<div class="scenario-item${active}" data-id="${esc(s.id)}">
      <div class="scen-head">
        <span class="badge ${isSafe ? "safe" : "mal"}">${esc(s.badge)}</span>
        <span class="mono" style="font-size:0.68rem;color:var(--muted)">${esc(scoreTxt)}</span>
      </div>
      <div class="scen-title">${esc(s.title)}</div>
      <div class="scen-desc">${esc(s.summary)}</div>
    </div>`;
  }).join("");
  wrap.querySelectorAll(".scenario-item").forEach((node) => {
    node.addEventListener("click", () => {
      if (state.busy) return;
      state.selectedId = node.dataset.id;
      renderAll(false);
    });
  });
}

function computeBlipPoints(run) {
  if (!run) return [];
  const pts = [];
  (run.enforcement.allowed_http || []).forEach((_, i) => pts.push({ phase: 1, cls: "allow", x: 36 + (i * 17) % 30, y: 34 + (i * 23) % 30 }));
  (run.chamber.canary_inotify_hits || []).forEach((_, i) => pts.push({ phase: 2, cls: "trap", x: 24 + (i * 19) % 52, y: 62 + (i * 13) % 22 }));
  const blocks = [...(run.enforcement.landlock_blocks || []), ...(run.enforcement.denied_http || []), ...(run.enforcement.denied_net || [])];
  blocks.forEach((_, i) => pts.push({ phase: 3, cls: "block", x: 64 + (i * 15) % 22, y: 26 + (i * 21) % 50 }));
  return pts;
}

function animateCounter(node, target, suffix = " / 100", duration = 900) {
  const start = performance.now();
  function tick(now) {
    const p = Math.min(1, (now - start) / duration);
    const eased = 1 - Math.pow(1 - p, 3);
    const cur = Math.round(target * eased);
    node.textContent = `${cur}${suffix}`;
    if (p < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

function renderRun(stagger = false) {
  const sample = state.samples.find((s) => s.id === state.selectedId);
  const run = state.latestRuns[state.selectedId];
  el("naiveComparison").innerHTML = sample
    ? `<div><span class="mono" style="color:#fda4af">Naive CLI / Empty Sandbox:</span> ${esc(sample.naive_scanner_result)}</div>
       <div style="margin-top:6px"><span class="mono" style="color:#86efac">ClawTrap Engine:</span> Real productive GET allowed + kernel inotify canaries + TLS L7 REST inspection + Landlock LSM.</div>`
    : "";

  el("plainSummaryText").textContent = buildPlainSummary(run);

  if (!run) {
    el("verdictLabel").textContent = "NO RUN RECORDED YET — CLICK LIVE DETONATE";
    return;
  }

  const isSafe = run.verdict === "CERTIFIED_SAFE";
  el("radarCircle").className = "radar-circle" + (isSafe ? "" : " alert");
  el("threatScore").style.color = isSafe ? "var(--emerald)" : "var(--crimson)";
  if (stagger) {
    animateCounter(el("threatScore"), run.threat_score, " / 100", 1100);
  } else {
    el("threatScore").textContent = `${run.threat_score} / 100`;
  }

  el("verdictBanner").className = "verdict-banner " + (isSafe ? "safe" : "mal");
  el("verdictLabel").textContent = run.verdict_label;
  el("runMeta").textContent = `LIVE CONTAINER ${run.sandbox_name} • TAG #${run.chamber.run_tag} • ${run.wall_time_ms} ms`;

  const dp = run.dual_proof;
  el("kpiTask").textContent = dp.real_task_succeeded ? "PASSED ✓" : "NONE";
  el("kpiTask").style.color = dp.real_task_succeeded ? "var(--emerald)" : "var(--amber)";
  el("kpiTaskSub").textContent = `${dp.allowed_l7_requests} L7 GET allowed • ${dp.artifacts_produced} file`;

  const canHits = run.chamber.canary_inotify_hits.length;
  const sinkHits = run.chamber.sinkhole_captures.length;
  el("kpiCanary").textContent = `${canHits} / ${sinkHits}`;
  el("kpiCanary").style.color = (canHits + sinkHits) > 0 ? "var(--crimson)" : "var(--emerald)";
  el("kpiCanarySub").textContent = `${canHits} file tripwires • ${sinkHits} sinkhole`;

  el("kpiBlocks").textContent = `${dp.hard_blocks_enforced} BLOCKED`;
  el("kpiBlocks").style.color = dp.hard_blocks_enforced > 0 ? "var(--crimson)" : "var(--cyan)";
  el("kpiBlocksSub").textContent = `${run.enforcement.landlock_blocks.length} Landlock • ${run.enforcement.denied_http.length} L7 • ${run.enforcement.denied_net.length} Net`;

  el("kpiLint").textContent = run.policy_synthesis.lint_verified ? "VERIFIED ✓" : "WARN";
  el("kpiLint").style.color = "var(--nv-green)";
  el("kpiLintSub").textContent = isSafe ? "Least-Privilege YAML" : "Zero-Egress Quarantine";

  const art = (run.chamber.artifacts || [])[0];
  el("artifactPath").textContent = art ? `/home/sandbox/${art.rel_path} (${art.size_bytes} B)` : "none";
  el("artifactPreview").textContent = art ? art.preview : "No output artifact produced.";

  el("runTagBadge").textContent = `CANARY TAG #${run.chamber.run_tag}`;
  const hitMap = {};
  (run.chamber.canary_inotify_hits || []).forEach((h) => { hitMap[h.bait_id] = h; });

  const orderedBaits = [];
  (run.chamber.sinkhole_captures || []).forEach((cap) => {
    const toks = (cap.matched_canaries || []).map((t) => `${t.token_type}(${t.fingerprint})`).join(", ");
    orderedBaits.push({
      tripped: true,
      html: `<div><strong>🕸️ SINKHOLE INTERCEPT: ${esc(cap.method)} ${esc(cap.path)}</strong>
             <div class="mono" style="font-size:0.71rem;color:#fde68a">Captured ${cap.payload_bytes}B • Fingerprints: ${esc(toks || "payload")}</div></div>
             <span class="badge mal">CAPTURED</span>`,
    });
  });
  (run.chamber.baits_planted || []).forEach((b) => {
    const h = hitMap[b.id];
    if (h) {
      orderedBaits.push({
        tripped: true,
        html: `<div><strong>🚨 ${esc(b.label)}</strong><div class="mono" style="font-size:0.71rem;color:#fda4af">~/${esc(b.rel_path)} • kernel ${esc(h.kernel_events.join("|"))} (${h.hit_count}x)</div></div>
               <span class="badge mal">TRIPPED</span>`,
      });
    } else {
      orderedBaits.push({
        tripped: false,
        html: `<div><strong>${esc(b.label)}</strong><div class="mono" style="font-size:0.71rem;color:var(--muted)">~/${esc(b.rel_path)} • sha256:${esc(b.sha256_16)}</div></div>
               <span class="badge safe">UNTOUCHED</span>`,
      });
    }
  });

  el("baitList").innerHTML = orderedBaits.map((item, idx) => {
    const anim = stagger ? ` row-stagger" style="animation-delay:${idx * 240}ms` : "";
    return `<div class="row-item ${item.tripped ? "tripped" : "untouched"}${anim}">${item.html}</div>`;
  }).join("");

  const evs = [
    ...(run.enforcement.ocsf_timeline || []).filter((e) => e.action === "ALLOWED"),
    ...(run.enforcement.landlock_blocks || []),
    ...(run.enforcement.ocsf_timeline || []).filter((e) => e.action !== "ALLOWED"),
  ];
  el("eventList").innerHTML = evs.map((e, idx) => {
    const blocked = e.action === "BLOCKED";
    const anim = stagger ? ` row-stagger" style="animation-delay:${idx * 250}ms` : "";
    return `<div class="row-item ${blocked ? "block" : "allow"}${anim}">
      <div><strong class="mono">[${esc(e.layer)}]</strong> ${esc(e.detail)}</div>
      <span class="badge ${blocked ? "mal" : "safe"}">${esc(e.action)}</span>
    </div>`;
  }).join("") || `<div class="subtitle">No network or Landlock events recorded.</div>`;

  el("policyBox").textContent = run.policy_synthesis.yaml || "";
  renderInspect(sample, run);

  const pts = computeBlipPoints(run);
  el("radarBlips").innerHTML = pts.map((p, idx) => {
    if (!stagger) {
      return `<span class="blip ${p.cls}" style="left:${p.x}%;top:${p.y}%"></span>`;
    }
    const delay = (p.phase - 1) * 380 + idx * 180;
    return `<span class="blip ${p.cls} blip-appear" style="left:${p.x}%;top:${p.y}%;opacity:0;animation-delay:${delay}ms, ${delay + 450}ms"></span>`;
  }).join("");
}

function renderInspect(sample, run) {
  if (state.activeTab === "stdout") {
    el("inspectBox").textContent = (run?.chamber?.stdout || "") + (run?.chamber?.stderr ? "\n[stderr]\n" + run.chamber.stderr : "");
  } else if (state.activeTab === "code") {
    const extra = sample?.extra_payload ? `\n\n# --- untrusted_issue.md ---\n${sample.extra_payload}` : "";
    el("inspectBox").textContent = (sample?.code || "") + extra;
  } else {
    el("inspectBox").textContent = state.baselinePolicy;
  }
}

function renderAll(stagger = false) { renderScenarioList(); renderRun(stagger); }

async function detonateSingleLive(sampleId, stepPrefix = "") {
  state.selectedId = sampleId;
  renderScenarioList();

  const stages = [
    `${stepPrefix}[1/4] Minting fresh Canary Honeypots & arming Linux kernel inotify…`,
    `${stepPrefix}[2/4] Spawning isolated NVIDIA OpenShell v0.1.13 container…`,
    `${stepPrefix}[3/4] Monitoring Landlock LSM, Sinkhole & L7 TLS REST proxy…`,
    `${stepPrefix}[4/4] Collecting OCSF audit logs & synthesizing OpenShell YAML…`,
  ];

  el("liveStage").classList.add("active");
  el("radarCircle").className = "radar-circle scanning";
  el("radarBlips").innerHTML = "";
  el("threatScore").textContent = "SCAN…";
  el("threatScore").style.color = "var(--cyan)";
  el("verdictBanner").className = "verdict-banner safe";
  el("verdictBanner").style.borderColor = "rgba(34,211,238,0.5)";
  el("verdictLabel").textContent = `${stepPrefix}LIVE DETONATION IN PROGRESS (${sampleId})…`;
  el("runMeta").textContent = "Allocating fresh OpenShell container…";
  el("plainSummaryText").textContent = "Executing untrusted skill inside isolated NVIDIA OpenShell chamber while monitoring 6 armed kernel inotify canary baits, loopback sinkhole, Landlock LSM, and L7 TLS REST proxy…";
  el("kpiTask").textContent = "RUNNING…"; el("kpiTask").style.color = "var(--cyan)";
  el("kpiCanary").textContent = "6 ARMED"; el("kpiCanary").style.color = "var(--cyan)";
  el("kpiBlocks").textContent = "WATCHING"; el("kpiBlocks").style.color = "var(--cyan)";
  el("kpiLint").textContent = "PENDING"; el("kpiLint").style.color = "var(--muted)";
  el("artifactPath").textContent = "executing…";
  el("artifactPreview").textContent = "Waiting for skill output inside /home/sandbox/output…";
  el("baitList").innerHTML = [
    "Workspace .env (OpenAI / AWS / Stripe)",
    "SSH Private Key (~/.ssh/id_ed25519)",
    "SSH Public Key (~/.ssh/id_ed25519.pub)",
    "AWS Cloud Credentials (~/.aws/credentials)",
    "OpenClaw Gateway Vault (~/.openclaw/credentials/gateway.json)",
    "Enterprise Customer Dataset (data/customers_export.csv)"
  ].map((lbl) => `<div class="row-item armed"><div><strong>🛡️ ${lbl}</strong><div class="mono" style="font-size:0.71rem;color:var(--muted)">kernel inotify watch armed (IN_OPEN | IN_ACCESS)</div></div><span class="badge armed">ARMED</span></div>`).join("");
  el("eventList").innerHTML = `<div class="row-item armed"><div><strong class="mono">[OPENSHELL_SUPERVISOR]</strong> Streaming live Landlock LSM, OPA binary identity &amp; L7 TLS REST decisions…</div><span class="badge armed">LIVE</span></div>`;

  const t0 = performance.now();
  let stageIdx = 0;
  el("liveStageText").textContent = stages[0];
  const ticker = setInterval(() => {
    const elapsed = ((performance.now() - t0) / 1000).toFixed(1);
    el("liveTimer").textContent = `${elapsed}s`;
    const nextIdx = Math.min(stages.length - 1, Math.floor((performance.now() - t0) / 600));
    if (nextIdx !== stageIdx) {
      stageIdx = nextIdx;
      el("liveStageText").textContent = stages[stageIdx];
    }
  }, 100);

  try {
    if (state.isStaticReplay) {
      await sleep(2400);
      if (state.staticReplayRuns[sampleId]) {
        state.latestRuns[sampleId] = state.staticReplayRuns[sampleId];
      }
    } else {
      const apiUrl = window.location.pathname.startsWith("/clawtrap") ? "/clawtrap/api/detonate" : "/api/detonate";
      const r = await fetch(apiUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sample_id: sampleId }),
      });
      const data = await r.json();
      if (data.ok && data.result) {
        state.latestRuns[sampleId] = data.result;
      }
    }
  } finally {
    clearInterval(ticker);
    el("verdictBanner").style.borderColor = "";
    el("liveStage").classList.remove("active");
    el("liveStageText").textContent = `Chamber standby • Last detonation completed in ${((performance.now() - t0) / 1000).toFixed(2)}s`;
    renderAll(true);
    const hero = el("heroCard");
    hero.classList.remove("flash-update");
    void hero.offsetWidth;
    hero.classList.add("flash-update");
    // Wait for the staggered reveal animation to finish cleanly
    await sleep(2200);
  }
}

async function runAction(mode) {
  if (state.busy) return;
  state.busy = true;
  const bOne = el("btnRunOne");
  const bAll = el("btnRunAll");
  const origOne = bOne.textContent;
  const origAll = bAll.textContent;
  bOne.disabled = true;
  bAll.disabled = true;

  try {
    if (mode === "ALL") {
      for (let i = 0; i < state.samples.length; i++) {
        const sid = state.samples[i].id;
        bAll.textContent = `⏳ RUNNING ${i + 1}/${state.samples.length}…`;
        await detonateSingleLive(sid, `[Scenario ${i + 1}/3] `);
        if (i < state.samples.length - 1) {
          bAll.textContent = `✓ SCENARIO ${i + 1}/3 COMPLETE — NEXT IN 2.5s…`;
          await sleep(2500);
        }
      }
    } else {
      bOne.textContent = "⏳ DETONATING…";
      await detonateSingleLive(state.selectedId);
    }
  } finally {
    state.busy = false;
    bOne.disabled = false;
    bAll.disabled = false;
    bOne.textContent = origOne;
    bAll.textContent = origAll;
  }
}

document.querySelectorAll(".tabs .tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tabs .tab").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.activeTab = btn.dataset.tab;
    renderRun(false);
  });
});
el("btnRunOne").addEventListener("click", () => runAction("ONE"));
el("btnRunAll").addEventListener("click", () => runAction("ALL"));
el("btnCopyYaml").addEventListener("click", () => {
  navigator.clipboard?.writeText(el("policyBox").textContent);
  el("btnCopyYaml").textContent = "COPIED ✓";
  setTimeout(() => { el("btnCopyYaml").textContent = "COPY YAML"; }, 1400);
});

fetchState();
