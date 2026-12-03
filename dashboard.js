(() => {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const API = "/api/files";
  let key = "";
  let files = [];

  // ---------- helpers
  const store = {
    get() { try { return sessionStorage.getItem("fv_key") || localStorage.getItem("fv_key") || ""; } catch { return ""; } },
    set(k, remember) { try { (remember ? localStorage : sessionStorage).setItem("fv_key", k); } catch {} },
    clear() { try { sessionStorage.removeItem("fv_key"); localStorage.removeItem("fv_key"); } catch {} },
  };
  const el = (tag, props = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v);
    }
    kids.flat().forEach(c => n.append(c));
    return n;
  };
  const fmtSize = b => {
    if (b < 1024) return b + " B";
    const u = ["KB", "MB", "GB", "TB"]; let i = -1;
    do { b /= 1024; i++; } while (b >= 1024 && i < u.length - 1);
    return (b >= 100 ? b.toFixed(0) : b.toFixed(1)) + " " + u[i];
  };
  const fmtDate = iso => {
    const d = new Date(iso); if (isNaN(d)) return iso;
    return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  };
  function toast(msg, bad) {
    const t = el("div", { class: "toast" + (bad ? " bad" : ""), text: msg });
    $("#toasts").append(t);
    setTimeout(() => t.remove(), bad ? 6000 : 3000);
  }
  async function errText(res) {
    try { const j = await res.json(); if (j.error) return j.error; } catch {}
    return "Request failed (" + res.status + ").";
  }
  const authHeaders = () => ({ "X-API-Key": key });
  async function api(path, opts = {}) {
    const res = await fetch(path, { ...opts, headers: { ...authHeaders(), ...(opts.headers || {}) } });
    if (res.status === 401) { lock("That key was rejected. Sign in again."); throw new Error("401"); }
    return res;
  }

  // ---------- sign in / out
  function showLogin(msg) {
    $("#app").hidden = true; $("#login").hidden = false;
    const e = $("#login-error");
    e.hidden = !msg; e.textContent = msg || "";
    $("#key-input").focus();
  }
  function lock(msg) { key = ""; store.clear(); files = []; showLogin(msg); }
  async function enter(k, remember, silent) {
    key = k.trim();
    if (!key) return showLogin();
    let res;
    try { res = await fetch(API, { headers: authHeaders() }); }
    catch { return showLogin("Can't reach the server. Check your connection and try again."); }
    if (res.status === 401) { key = ""; store.clear(); return showLogin(silent ? "" : "That key was rejected. Check for extra spaces and try again."); }
    if (!res.ok) return showLogin(await errText(res));
    store.set(key, remember);
    $("#login").hidden = true; $("#app").hidden = false;
    $("#key-chip").textContent = key.slice(0, 7) + "…";
    files = (await res.json()).files;
    render(); buildSnippets();
  }
  $("#login-form").addEventListener("submit", e => {
    e.preventDefault();
    enter($("#key-input").value, $("#remember").checked);
    $("#key-input").value = "";
  });
  $("#lock").addEventListener("click", () => lock());

  // ---------- tabs
  const tabs = [...document.querySelectorAll(".tabs button")];
  function selectTab(btn) {
    tabs.forEach(b => {
      const on = b === btn;
      b.setAttribute("aria-selected", on); b.tabIndex = on ? 0 : -1;
      $("#view-" + b.dataset.view).hidden = !on;
    });
  }
  tabs.forEach((b, i) => {
    b.addEventListener("click", () => selectTab(b));
    b.addEventListener("keydown", e => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const n = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
      selectTab(n); n.focus();
    });
  });

  // ---------- files list
  async function refresh(quiet) {
    try {
      const res = await api(API);
      if (!res.ok) throw new Error(await errText(res));
      files = (await res.json()).files;
      render();
      if (!quiet) toast("List updated");
    } catch (e) { if (e.message !== "401") toast(e.message, true); }
  }
  function render() {
    const q = $("#search").value.trim().toLowerCase();
    const shown = files.filter(f => f.name.toLowerCase().includes(q));
    const total = files.reduce((s, f) => s + f.size, 0);
    $("#summary").textContent = files.length
      ? files.length + (files.length === 1 ? " file" : " files") + ", " + fmtSize(total) + " stored"
      : "";
    const body = $("#files-body"); body.replaceChildren();
    $("#empty").hidden = shown.length > 0;
    $("#files-table").hidden = shown.length === 0;
    if (!shown.length && files.length) {
      $("#empty").replaceChildren(el("strong", { text: "No file matches “" + q + "”" }), el("span", { class: "muted", text: "Try a shorter search." }));
    } else if (!files.length) {
      $("#empty").replaceChildren(el("strong", { text: "Nothing stored yet" }), el("span", { class: "muted", text: "Drop a file above, or send one from a script with your API key." }));
    }
    for (const f of shown) body.append(row(f));
    const names = $("#rows-names"); names.replaceChildren();
    files.filter(f => /\.(csv|xlsx)$/i.test(f.name)).forEach(f => names.append(el("option", { value: f.name })));
  }
  function row(f) {
    const del = el("button", { class: "btn small danger", type: "button", text: "Delete" });
    let timer;
    del.addEventListener("click", async () => {
      if (!del.classList.contains("armed")) {
        del.classList.add("armed"); del.textContent = "Confirm delete";
        timer = setTimeout(() => { del.classList.remove("armed"); del.textContent = "Delete"; }, 4000);
        return;
      }
      clearTimeout(timer); del.disabled = true;
      try {
        const res = await api(API + "/" + f.id, { method: "DELETE" });
        if (!res.ok) throw new Error(await errText(res));
        toast("Deleted " + f.name); refresh(true);
      } catch (e) { if (e.message !== "401") { toast(e.message, true); del.disabled = false; } }
    });
    return el("tr", {},
      el("td", { class: "name", title: f.name }, f.name),
      el("td", { class: "num", text: fmtSize(f.size) }),
      el("td", { class: "when", text: fmtDate(f.uploaded_at) }),
      el("td", { class: "num dl", text: String(f.downloads) }),
      el("td", { class: "actions" },
        el("button", { class: "btn small", type: "button", text: "Download", onclick: () => download(f) }),
        el("button", { class: "btn small", type: "button", text: "Replace", onclick: () => pickReplace(f) }),
        del));
  }
  $("#search").addEventListener("input", render);
  $("#refresh").addEventListener("click", () => refresh());

  // ---------- download
  async function download(f) {
    try {
      toast("Preparing " + f.name);
      const res = await api(API + "/" + f.id + "/download");
      if (!res.ok) throw new Error(await errText(res));
      const url = URL.createObjectURL(await res.blob());
      const a = el("a", { href: url, download: f.name });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
      refresh(true);
    } catch (e) { if (e.message !== "401") toast(e.message, true); }
  }

  // ---------- upload (new + replace) with progress
  function send(method, url, file, onProgress) {
    return new Promise((resolve, reject) => {
      const x = new XMLHttpRequest();
      x.open(method, url);
      x.setRequestHeader("X-API-Key", key);
      x.upload.onprogress = e => e.lengthComputable && onProgress(e.loaded / e.total);
      x.onload = () => {
        let j = {}; try { j = JSON.parse(x.responseText); } catch {}
        if (x.status === 401) { lock("That key was rejected. Sign in again."); return reject(new Error("401")); }
        x.status < 300 ? resolve(j) : reject(new Error(j.error || "Upload failed (" + x.status + ")."));
      };
      x.onerror = () => reject(new Error("Network error. The file was not uploaded."));
      const fd = new FormData(); fd.append("file", file);
      x.send(fd);
    });
  }
  async function uploadAll(list, replaceId) {
    const jobs = [...list].map(file => {
      const stat = el("span", { class: "qstat", text: "Waiting" });
      const bar = el("b");
      const li = el("li", {}, el("span", { class: "qname", title: file.name }, file.name), stat, el("div", { class: "bar" }, bar));
      $("#queue").prepend(li);
      return { file, stat, bar, li };
    });
    let ok = 0;
    for (const j of jobs) {
      try {
        j.stat.textContent = "Uploading";
        const url = replaceId ? API + "/" + replaceId : API;
        await send(replaceId ? "PUT" : "POST", url, j.file, p => {
          j.bar.style.width = (p * 100).toFixed(0) + "%";
          j.stat.textContent = (p * 100).toFixed(0) + "% of " + fmtSize(j.file.size);
        });
        j.bar.style.width = "100%"; j.li.classList.add("done");
        j.stat.textContent = (replaceId ? "Replaced, " : "Uploaded, ") + fmtSize(j.file.size);
        ok++;
      } catch (e) {
        if (e.message === "401") return;
        j.li.classList.add("failed"); j.stat.classList.add("fail"); j.stat.textContent = e.message;
      }
    }
    if (ok) { toast((replaceId ? "Replaced " : "Uploaded ") + ok + (ok === 1 ? " file" : " files")); refresh(true); }
    setTimeout(() => $("#queue").querySelectorAll("li.done").forEach(n => n.remove()), 8000);
  }
  const drop = $("#drop"), picker = $("#file-input");
  drop.addEventListener("click", () => picker.click());
  drop.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); picker.click(); } });
  picker.addEventListener("change", () => { if (picker.files.length) uploadAll(picker.files); picker.value = ""; });
  let depth = 0;
  const setOver = on => { drop.classList.toggle("over", on); $("#drop-title").textContent = on ? "Release to upload" : "Drop files here"; };
  window.addEventListener("dragover", e => e.preventDefault());
  window.addEventListener("drop", e => e.preventDefault());
  drop.addEventListener("dragenter", e => { e.preventDefault(); depth++; setOver(true); });
  drop.addEventListener("dragleave", () => { if (--depth <= 0) { depth = 0; setOver(false); } });
  drop.addEventListener("drop", e => {
    e.preventDefault(); depth = 0; setOver(false);
    const list = [...(e.dataTransfer.files || [])];
    if (list.length) uploadAll(list);
  });
  let replaceTarget = null;
  const rin = $("#replace-input");
  function pickReplace(f) { replaceTarget = f; rin.click(); }
  rin.addEventListener("change", () => { if (rin.files.length && replaceTarget) uploadAll(rin.files, replaceTarget.id); rin.value = ""; });

  // ---------- add rows
  function parseLine(text) { return parseCsv(text)[0] || []; }
  function parseCsv(text) {
    const rows = []; let row = [], cell = "", q = false, any = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (q) {
        if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; }
        else cell += c;
      } else if (c === '"') { q = true; any = true; }
      else if (c === ",") { row.push(cell); cell = ""; any = true; }
      else if (c === "\n" || c === "\r") {
        if (c === "\r" && text[i + 1] === "\n") i++;
        if (any || cell) { row.push(cell); rows.push(row); }
        row = []; cell = ""; any = false;
      } else { cell += c; any = true; }
    }
    if (any || cell) { row.push(cell); rows.push(row); }
    return rows;
  }
  $("#rows-form").addEventListener("submit", async e => {
    e.preventDefault();
    const err = $("#rows-error"); err.hidden = true;
    const name = $("#rows-name").value.trim();
    const rows = parseCsv($("#rows-text").value);
    const header = parseLine($("#rows-header").value);
    if (!/\.(csv|xlsx)$/i.test(name)) { err.textContent = "File name must end in .csv or .xlsx."; err.hidden = false; return; }
    if (!rows.length) { err.textContent = "Add at least one row."; err.hidden = false; return; }
    const btn = e.submitter; btn.disabled = true;
    try {
      const body = { rows }; if (header.length) body.header = header;
      const res = await api("/api/rows/" + encodeURIComponent(name), {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(j.error || "Request failed (" + res.status + ").");
      toast((j.created ? "Created " : "Added " + j.appended + (j.appended === 1 ? " row to " : " rows to ")) + j.file.name);
      $("#rows-text").value = ""; refresh(true);
    } catch (x) { if (x.message !== "401") { err.textContent = x.message; err.hidden = false; } }
    finally { btn.disabled = false; }
  });

  // ---------- connect snippets
  function buildSnippets() {
    const base = location.origin;
    const items = [
      ["Upload a file", `curl -H "X-API-Key: YOUR_API_KEY" \\\n  -F "file=@backup.zip" \\\n  ${base}/api/files`],
      ["Download a file", `curl -H "X-API-Key: YOUR_API_KEY" \\\n  -o backup.zip \\\n  ${base}/api/files/1/download`],
      ["Add rows to a CSV from Python", `from client import Vault\n\nvault = Vault("${base}", "YOUR_API_KEY")\nvault.append_row("accounts.csv",\n                 ["user1", "pass1", "user1@example.com"],\n                 header=["username", "password", "email"])`],
      ["Add rows with curl", `curl -X POST ${base}/api/rows/accounts.csv \\\n  -H "X-API-Key: YOUR_API_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '{"header":["username","password"],"rows":[["user1","pass1"]]}'`],
    ];
    const box = $("#snippets"); box.replaceChildren();
    for (const [title, code] of items) {
      const copy = el("button", { class: "btn small", type: "button", text: "Copy" });
      copy.addEventListener("click", async () => {
        try { await navigator.clipboard.writeText(code); copy.textContent = "Copied"; setTimeout(() => copy.textContent = "Copy", 1500); }
        catch { toast("Couldn't copy. Select the text and copy it manually.", true); }
      });
      box.append(el("div", { class: "snippet" }, el("header", {}, el("span", { text: title }), copy), el("pre", {}, el("code", { text: code }))));
    }
  }

  // ---------- start
  const saved = store.get();
  if (saved) enter(saved, !!localStorage.getItem("fv_key"), true); else showLogin();
})();
