(() => {
  const views = [...document.querySelectorAll(".demo-view")];
  const breadcrumb = document.getElementById("view-breadcrumb");
  const modal = document.getElementById("demo-modal");
  const modalContent = document.getElementById("modal-content");
  const toasts = document.getElementById("demo-toasts");
  const activityList = document.getElementById("activity-list");
  const activityViewList = document.getElementById("activity-view-list");

  function showToast(message) {
    const toast = document.createElement("div");
    toast.className = "demo-toast";
    toast.textContent = message;
    toasts.append(toast);
    window.setTimeout(() => toast.remove(), 3400);
  }

  function openModal(content) {
    modalContent.innerHTML = content;
    modal.hidden = false;
    modal.querySelector("input, button")?.focus();
  }

  function closeModal() {
    modal.hidden = true;
    modalContent.replaceChildren();
  }

  function switchView(name) {
    const target = document.getElementById(`view-${name}`);
    if (!target) return;
    views.forEach((view) => view.classList.toggle("active", view === target));
    document.querySelectorAll(".demo-nav-item").forEach((item) => {
      item.classList.toggle("active", item.dataset.view === name);
    });
    breadcrumb.textContent = name.charAt(0).toUpperCase() + name.slice(1);
    if (name === "repositories") syncRepositories();
    if (name === "activity") syncActivity();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function syncRepositories() {
    const target = document.getElementById("repository-view-grid");
    if (target) target.innerHTML = document.getElementById("repo-grid").innerHTML;
  }

  function syncActivity() {
    if (activityViewList) activityViewList.innerHTML = activityList.innerHTML;
  }

  function addActivity(title, description, kind = "activity-scan") {
    const row = document.createElement("div");
    row.className = "activity-item";
    const icon = document.createElement("span");
    icon.className = `activity-icon ${kind}`;
    icon.textContent = kind === "activity-verified" ? "✓" : "⌕";
    const text = document.createElement("span");
    const strong = document.createElement("strong");
    strong.textContent = title;
    const small = document.createElement("small");
    small.textContent = description;
    text.append(strong, small);
    const time = document.createElement("time");
    time.textContent = "now";
    row.append(icon, text, time);
    activityList.prepend(row);
    if (activityViewList) activityViewList.prepend(row.cloneNode(true));
  }

  function runScan(repository) {
    const label = repository ? `Scan started for ${repository}.` : "Scan queued for all connected repositories.";
    showToast(label);
    addActivity("Scan started", repository || "All connected repositories");
    window.setTimeout(() => {
      addActivity("Scan completed", `${repository || "Workspace"} · no new critical findings`, "activity-verified");
      showToast(`Scan complete — ${repository || "all repositories"} look good.`);
    }, 1700);
  }

  function findingDetails(title) {
    openModal(`<p class="eyebrow">SECURITY FINDING · DEMO DATA</p>
      <h2 id="modal-title">${escapeHTML(title)}</h2>
      <p class="demo-subtitle">A vulnerable input is used without the required validation. Fullcowl can verify a reproduction, propose a patch, then run tests and policy checks before requesting approval.</p>
      <div class="detail-grid"><div><small>REPOSITORY</small><strong>api-service</strong></div><div><small>SEVERITY</small><strong class="high-text">High</strong></div><div><small>STATUS</small><strong>Needs review</strong></div><div><small>ASSIGNEE</small><strong>Unassigned</strong></div></div>
      <div class="demo-code"><small>DETECTION EVIDENCE</small><code>src/security/handler.py:84<br>Untrusted input reaches a sensitive operation.</code></div>
      <div class="modal-actions"><button class="demo-button" data-action="assign">Assign to me</button><button class="demo-button demo-button-primary" data-action="start-fix">Start verified fix</button></div>`);
  }

  function escapeHTML(value) {
    const element = document.createElement("span");
    element.textContent = value;
    return element.innerHTML;
  }

  function addRepository(name, owner) {
    const tile = document.createElement("div");
    tile.className = "repo-tile";
    const mark = document.createElement("span");
    mark.className = "repo-mark mark-purple";
    mark.textContent = name.slice(0, 1).toUpperCase();
    const meta = document.createElement("span");
    meta.className = "repo-meta";
    const strong = document.createElement("strong");
    strong.textContent = name;
    const small = document.createElement("small");
    small.textContent = `${owner} / ${name}`;
    meta.append(strong, small);
    const status = document.createElement("span");
    status.className = "repo-status";
    status.innerHTML = "<i></i> Healthy";
    const branch = document.createElement("small");
    branch.className = "repo-branch";
    branch.innerHTML = "main <b>·</b> awaiting first scan";
    const findings = document.createElement("span");
    findings.className = "repo-finding-count";
    findings.innerHTML = "<b>0</b> open";
    const scan = document.createElement("button");
    scan.className = "repo-scan";
    scan.dataset.action = "scan";
    scan.dataset.repo = name;
    scan.innerHTML = "Scan <span>↗</span>";
    tile.append(mark, meta, status, branch, findings, scan);
    document.getElementById("repo-grid").append(tile);
    document.getElementById("repo-count").textContent = document.querySelectorAll("#repo-grid .repo-tile").length;
    document.querySelectorAll(".nav-count")[1].textContent = document.querySelectorAll("#repo-grid .repo-tile").length;
    syncRepositories();
    showToast(`${owner}/${name} connected in this preview.`);
    addActivity("Repository connected", `${owner}/${name}`);
  }

  document.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;
    const nav = target.closest("[data-view]");
    if (nav) {
      switchView(nav.dataset.view);
      return;
    }
    const finding = target.closest("[data-finding]");
    if (finding) {
      findingDetails(finding.dataset.finding);
      return;
    }
    const action = target.closest("[data-action]");
    if (action) {
      const { action: name, repo, integration } = action.dataset;
      if (name === "scan") runScan(repo);
      if (name === "add-repo") openModal(`<p class="eyebrow">SOURCE CONTROL</p><h2 id="modal-title">Connect a repository</h2><p class="demo-subtitle">Add a repository to this sample workspace. Nothing will be connected outside this preview.</p><form id="repo-form"><label>Repository owner<input name="owner" required placeholder="acme"></label><label>Repository name<input name="name" required placeholder="payments-api"></label><div class="modal-actions"><button type="button" class="demo-button" data-action="close-modal">Cancel</button><button class="demo-button demo-button-primary" type="submit">Add repository</button></div></form>`);
      if (name === "close-modal") closeModal();
      if (name === "assign") {
        addActivity("Finding assigned", "SQL injection in search endpoint · Jordan Davis", "activity-review");
        closeModal();
        showToast("Finding assigned to you (preview only).");
      }
      if (name === "start-fix") {
        addActivity("Fix workflow started", "SQL injection in search endpoint · reproduction queued");
        closeModal();
        showToast("Reproduction queued. No repository changes will be made.");
      }
      if (name === "finding-menu") {
        showToast("Finding actions: open details, assign, or start a fix.");
      }
      if (name === "oidc") openModal(`<p class="eyebrow">IDENTITY & ACCESS</p><h2 id="modal-title">Configure OIDC</h2><p class="demo-subtitle">Preview your identity provider setup. Values stay in this browser and are not submitted.</p><form id="oidc-form"><label>Provider display name<input required placeholder="Acme SSO"></label><label>Issuer URL<input type="url" required placeholder="https://login.example.com"></label><label>Client ID<input required placeholder="fullcowl-web"></label><label>Allowed email domain<input required placeholder="acme.com"></label><div class="modal-actions"><button type="button" class="demo-button" data-action="close-modal">Cancel</button><button class="demo-button demo-button-primary" type="submit">Preview connection</button></div></form>`);
      if (name === "integration") showToast(`${integration} integration settings opened (preview only).`);
      if (name === "new-policy") openModal(`<p class="eyebrow">WORKSPACE GUARDRAIL</p><h2 id="modal-title">Create a policy</h2><p class="demo-subtitle">Choose a policy template to see how workspace controls fit into the dashboard.</p><form id="policy-form"><label>Policy name<input required placeholder="Require signed attestations"></label><label>Enforcement<select><option>Block merge</option><option>Require approval</option><option>Notify only</option></select></label><div class="modal-actions"><button type="button" class="demo-button" data-action="close-modal">Cancel</button><button class="demo-button demo-button-primary" type="submit">Add policy</button></div></form>`);
      if (name === "save-settings") showToast("Workspace settings saved in this preview.");
      if (name === "export") {
        const content = "Fullcowl demo activity export\\nNo real workspace events are included.";
        const link = document.createElement("a");
        link.href = URL.createObjectURL(new Blob([content], { type: "text/plain" }));
        link.download = "fullcowl-demo-activity.txt";
        link.click();
        URL.revokeObjectURL(link.href);
        showToast("Demo activity export downloaded.");
      }
      if (name === "profile") showToast("Signed in as Jordan Davis · Admin (demo account).");
      return;
    }
    const toggle = target.closest(".toggle");
    if (toggle) {
      toggle.classList.toggle("active");
      toggle.setAttribute("aria-pressed", String(toggle.classList.contains("active")));
      showToast(`Policy ${toggle.classList.contains("active") ? "enabled" : "disabled"} in this preview.`);
    }
  });

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    if (form.id === "repo-form") {
      event.preventDefault();
      const data = new FormData(form);
      addRepository(String(data.get("name")).trim(), String(data.get("owner")).trim());
      closeModal();
    }
    if (form.id === "oidc-form") {
      event.preventDefault();
      closeModal();
      showToast("OIDC settings validated for this demo. Nothing was saved.");
    }
    if (form.id === "policy-form") {
      event.preventDefault();
      closeModal();
      showToast("Policy added to the preview.");
    }
  });

  document.getElementById("finding-search")?.addEventListener("input", filterFindings);
  document.getElementById("severity-filter")?.addEventListener("change", filterFindings);

  function filterFindings() {
    const query = document.getElementById("finding-search").value.toLowerCase();
    const severity = document.getElementById("severity-filter").value;
    let visible = 0;
    document.querySelectorAll("#findings-table tr").forEach((row) => {
      const matches = row.textContent.toLowerCase().includes(query) && (!severity || row.dataset.severity === severity);
      row.hidden = !matches;
      if (matches) visible += 1;
    });
    document.querySelector(".table-empty").hidden = visible > 0;
  }

  modal.addEventListener("click", (event) => {
    if (event.target === modal) closeModal();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeModal();
  });
  syncRepositories();
  syncActivity();
})();
