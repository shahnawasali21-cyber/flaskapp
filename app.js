(() => {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const MAX_TEXT_BYTES = 2 * 1024 * 1024;
  const MAX_GRID_BYTES = 10 * 1024 * 1024;
  const MAX_GRID_CELLS = 100000;

  let csrf = "";
  let me = "";
  let cwd = "";           // folder shown in the Files view
  let ed = null;          // editor state while a file is open
  let signedIn = false;

  // ------------------------------------------------------------ helpers
  const el = (tag, props = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v);
    }
    kids.flat().forEach(c => c != null && n.append(c));
    return n;
  };
  const enc = p => p.split("/").map(encodeURIComponent).join("/");
  const decodePath = p => { try { return p.split("/").filter(Boolean).map(decodeURIComponent).join("/"); } catch { return ""; } };
  const extOf = p => { const n = p.split("/").pop(); return n.includes(".") ? n.split(".").pop().toLowerCase() : ""; };
  const parentOf = p => p.split("/").slice(0, -1).join("/");
  const joinPath = (a, b) => a ? a + "/" + b : b;
  const fmtSize = b => {
    if (b == null) return "";
    if (b < 1024) return b + " B";
    const u = ["KB", "MB", "GB", "TB"]; let i = -1;
    do { b /= 1024; i++; } while (b >= 1024 && i < u.length - 1);
    return (b >= 100 ? b.toFixed(0) : b.toFixed(1)) + " " + u[i];
  };
  const fmtDate = iso => {
    if (!iso) return "Never";
    const d = new Date(iso); if (isNaN(d)) return iso;
    return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  };
  function toast(msg, bad) {
    const t = el("div", { class: "toast" + (bad ? " bad" : ""), text: msg });
    $("#toasts").append(t);
    setTimeout(() => t.remove(), bad ? 6000 : 3000);
  }
  function showError(node, msg) { node.textContent = msg || ""; node.hidden = !msg; }

  async function api(method, url, { json, body, headers = {} } = {}) {
    const h = { "X-CSRF-Token": csrf, ...headers };
    let b = body;
    if (json !== undefined) { h["Content-Type"] = "application/json"; b = JSON.stringify(json); }
    const res = await fetch(url, { method, headers: h, body: b, credentials: "same-origin" });
    if (res.status === 401 && signedIn) { signOutLocal("Your session ended. Sign in again."); throw new Error("401"); }
    return res;
  }
  async function jsonOrThrow(res) {
    const j = await res.json().catch(() => ({}));
    if (!res.ok) { const e = new Error(j.error || "Request failed (" + res.status + ")."); e.status = res.status; e.data = j; throw e; }
    return j;
  }
  const etagOf = res => (res.headers.get("ETag") || "").replace(/^W\//, "").replace(/"/g, "");
  async function copyText(text, btn) {
    try { await navigator.clipboard.writeText(text); if (btn) { const o = btn.textContent; btn.textContent = "Copied"; setTimeout(() => btn.textContent = o, 1500); } }
    catch { toast("Couldn't copy. Select the text and copy it manually.", true); }
  }
  function armedDelete(btn, label, action) {
    let timer;
    btn.addEventListener("click", () => {
      if (!btn.classList.contains("armed")) {
        btn.classList.add("armed"); btn.textContent = "Confirm " + label.toLowerCase();
        timer = setTimeout(() => { btn.classList.remove("armed"); btn.textContent = label; }, 4000);
        return;
      }
      clearTimeout(timer); btn.disabled = true;
      Promise.resolve(action()).finally(() => { btn.disabled = false; btn.classList.remove("armed"); btn.textContent = label; });
    });
  }
  async function downloadFile(path) {
    try {
      const res = await api("GET", "/api/files/" + enc(path));
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || "Download failed.");
      const url = URL.createObjectURL(await res.blob());
      const a = el("a", { href: url, download: path.split("/").pop() });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
    } catch (e) { if (e.message !== "401") toast(e.message, true); }
  }

  // ------------------------------------------------------------ sign in / sign up
  let pendingEmail = "";
  function setNote(msg) { const n = $("#auth-note"); n.textContent = msg || ""; n.hidden = !msg; }
  function setAuthMode(mode) {
    $("#auth-tabs").hidden = false; $("#sent").hidden = true;
    for (const b of document.querySelectorAll("#auth-tabs button")) b.setAttribute("aria-selected", b.dataset.mode === mode);
    $("#login-form").hidden = mode !== "login"; $("#register-form").hidden = mode !== "register";
    showError($("#login-error"), ""); showError($("#register-error"), ""); $("#resend-btn").hidden = true;
  }
  function showAuth(mode, note) {
    signedIn = false; $("#app").hidden = true; $("#auth").hidden = false;
    setAuthMode(mode || "login"); setNote(note);
    (mode === "register" ? $("#reg-email") : $("#login-email")).focus();
  }
  function signOutLocal(msg) { csrf = ""; me = ""; ed = null; showAuth("login", msg); }
  for (const b of document.querySelectorAll("#auth-tabs button")) b.addEventListener("click", () => { setNote(""); setAuthMode(b.dataset.mode); });

  $("#login-form").addEventListener("submit", async e => {
    e.preventDefault();
    const email = $("#login-email").value.trim(), password = $("#login-password").value;
    const err = $("#login-error"); showError(err, ""); $("#resend-btn").hidden = true;
    const btn = e.submitter; btn.disabled = true;
    try {
      const res = await fetch("/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        showError(err, j.error || "Sign-in failed.");
        if (j.code === "unverified") { pendingEmail = email; $("#resend-btn").hidden = false; }
        return;
      }
      csrf = j.csrf; me = j.email; $("#login-password").value = "";
      enterApp();
    } catch { showError(err, "Can't reach the server. Check your connection and try again."); }
    finally { btn.disabled = false; }
  });
  $("#register-form").addEventListener("submit", async e => {
    e.preventDefault();
    const email = $("#reg-email").value.trim(), password = $("#reg-password").value;
    const err = $("#register-error"); showError(err, "");
    const btn = e.submitter; btn.disabled = true;
    try {
      const res = await fetch("/auth/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) return showError(err, j.error || "Couldn't create the account.");
      pendingEmail = email; $("#reg-password").value = "";
      $("#sent-email").textContent = email; $("#sent-dev").hidden = j.email_delivery !== "console";
      $("#auth-tabs").hidden = true; $("#login-form").hidden = true; $("#register-form").hidden = true; $("#sent").hidden = false; setNote("");
    } catch { showError(err, "Can't reach the server. Check your connection and try again."); }
    finally { btn.disabled = false; }
  });
  async function resend(btn) {
    if (!pendingEmail) return;
    btn.disabled = true;
    try {
      const res = await fetch("/auth/resend", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: pendingEmail }) });
      const j = await res.json().catch(() => ({}));
      toast(res.ok ? "A new verification link is on its way." : (j.error || "Couldn't send the link."), !res.ok);
    } finally { btn.disabled = false; }
  }
  $("#resend-btn").addEventListener("click", e => resend(e.currentTarget));
  $("#sent-resend").addEventListener("click", e => resend(e.currentTarget));
  $("#sent-back").addEventListener("click", () => { setAuthMode("login"); $("#login-email").value = pendingEmail; $("#login-password").focus(); });
  $("#signout").addEventListener("click", async () => {
    if (ed && ed.dirty && !confirm("You have unsaved changes. Sign out anyway?")) return;
    try { await fetch("/auth/logout", { method: "POST" }); } catch {}
    history.replaceState(null, "", "#/d/");
    signOutLocal("");
  });

  // ------------------------------------------------------------ routing
  let lastHash = "", suppress = false;
  function parseRoute() {
    const raw = (location.hash.replace(/^#/, "") || "/d/").split("?")[0];
    if (raw === "/api") return { name: "api" };
    if (raw.startsWith("/f/")) return { name: "file", path: decodePath(raw.slice(3)) };
    return { name: "dir", path: raw.startsWith("/d") ? decodePath(raw.slice(3)) : "" };
  }
  function showView(name) {
    for (const v of ["files", "editor", "api"]) $("#view-" + v).hidden = v !== name;
    $("#nav-files").setAttribute("aria-current", name === "api" ? "false" : "page");
    if (name === "api") $("#nav-api").setAttribute("aria-current", "page"); else $("#nav-api").removeAttribute("aria-current");
    if (name === "api") $("#nav-files").removeAttribute("aria-current");
  }
  function route() {
    lastHash = location.hash;
    const r = parseRoute();
    if (r.name === "file") openEditor(r.path);
    else if (r.name === "api") showApi();
    else showDir(r.path);
  }
  window.addEventListener("hashchange", () => {
    if (!signedIn) return;
    if (suppress) { suppress = false; return; }
    if (ed && ed.dirty && !confirm("You have unsaved changes. Leave without saving?")) { suppress = true; location.hash = lastHash; return; }
    ed = null; route();
  });
  window.addEventListener("beforeunload", e => { if (ed && ed.dirty) { e.preventDefault(); e.returnValue = ""; } });
  document.addEventListener("keydown", e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s" && ed && !$("#view-editor").hidden) { e.preventDefault(); save(false); }
    if (e.key === "Escape" && !$("#name-bar").hidden) closeNameBar();
  });
  function enterApp() {
    signedIn = true; $("#auth").hidden = true; $("#app").hidden = false;
    $("#me-email").textContent = me;
    if (/^#\/login/.test(location.hash)) history.replaceState(null, "", "#/d/");
    route();
  }
  async function loadUsage() {
    try {
      const j = await jsonOrThrow(await api("GET", "/api/me"));
      $("#usage").textContent = fmtSize(j.storage_used) + " of " + fmtSize(j.storage_limit) + " used";
    } catch {}
  }

  // ------------------------------------------------------------ files view
  let items = [];
  function renderCrumbs() {
    const box = $("#crumbs"); box.replaceChildren();
    const parts = cwd ? cwd.split("/") : [];
    box.append(parts.length ? el("a", { href: "#/d/", text: "All files" }) : el("span", { class: "cur", text: "All files" }));
    parts.forEach((p, i) => {
      box.append(el("i", { text: "/", "aria-hidden": "true" }));
      const path = parts.slice(0, i + 1).join("/");
      box.append(i === parts.length - 1 ? el("span", { class: "cur", text: p }) : el("a", { href: "#/d/" + enc(path), text: p }));
    });
  }
  async function showDir(path) {
    showView("files"); cwd = path; closeNameBar(); renderCrumbs();
    try {
      const j = await jsonOrThrow(await api("GET", "/api/list?path=" + encodeURIComponent(path)));
      items = j.items; renderList();
    } catch (e) {
      if (e.message === "401") return;
      items = []; renderList(e.status === 404 ? "This folder doesn't exist." : e.message);
    }
    loadUsage();
  }
  function renderList(problem) {
    const body = $("#list-body"); body.replaceChildren();
    const empty = $("#empty");
    $("#list-table").hidden = items.length === 0;
    empty.hidden = items.length > 0;
    if (!items.length) {
      empty.replaceChildren(
        el("strong", { text: problem || (cwd ? "This folder is empty" : "No files yet") }),
        el("span", { class: "muted", text: problem ? "Go back to All files." : "Create a file or folder, upload files, or drop them here." }));
    }
    for (const it of items) body.append(listRow(it));
  }
  function listRow(it) {
    const isFolder = it.type === "folder";
    const link = el("a", { href: (isFolder ? "#/d/" : "#/f/") + enc(it.path) }, el("span", { class: "ico " + (isFolder ? "folder" : "file"), "aria-hidden": "true" }), el("span", { class: "label", text: it.name }));
    const actions = el("td", { class: "row-actions" });
    if (!isFolder) actions.append(el("button", { class: "btn small", type: "button", text: "Download", onclick: () => downloadFile(it.path) }));
    actions.append(el("button", { class: "btn small", type: "button", text: "Rename", onclick: () => openNameBar("rename", it) }));
    const del = el("button", { class: "btn small danger", type: "button", text: "Delete" });
    armedDelete(del, "Delete", async () => {
      try {
        const res = isFolder ? await api("DELETE", "/api/folders/" + enc(it.path) + "?recursive=1") : await api("DELETE", "/api/files/" + enc(it.path));
        await jsonOrThrow(res); toast("Deleted " + it.name); showDir(cwd);
      } catch (e) { if (e.message !== "401") toast(e.message, true); }
    });
    actions.append(del);
    return el("tr", {}, el("td", { class: "name", title: it.name }, link),
      el("td", { class: "num", text: isFolder ? "" : fmtSize(it.size) }),
      el("td", { class: "when when-col", text: fmtDate(it.updated_at) }), actions);
  }

  // name bar: new file / new folder / rename
  let nameMode = null, nameTarget = null;
  function openNameBar(mode, target) {
    nameMode = mode; nameTarget = target || null; showError($("#name-error"), "");
    const cfg = {
      newfile: ["File name", "Create file", "", "Example: notes.txt, data.csv, report.xlsx. Use folder/name.txt to place it in a subfolder."],
      newfolder: ["Folder name", "Create folder", "", "Use a/b/c to create nested folders."],
      rename: ["New name", "Save name", target ? target.name : "", "To move it, type a path such as archive/old.txt. Start with / to begin at All files."],
    }[mode];
    $("#name-label").textContent = cfg[0]; $("#name-go").textContent = cfg[1]; $("#name-input").value = cfg[2]; $("#name-hint").textContent = cfg[3];
    $("#name-bar").hidden = false; $("#name-input").focus(); $("#name-input").select();
  }
  function closeNameBar() { $("#name-bar").hidden = true; nameMode = null; nameTarget = null; showError($("#name-error"), ""); }
  const fromCwd = rel => { rel = rel.trim(); return rel.startsWith("/") ? rel.replace(/^\/+/, "") : joinPath(cwd, rel); };
  $("#new-file").addEventListener("click", () => openNameBar("newfile"));
  $("#new-folder").addEventListener("click", () => openNameBar("newfolder"));
  $("#name-cancel").addEventListener("click", closeNameBar);
  $("#name-bar").addEventListener("submit", async e => {
    e.preventDefault();
    const rel = $("#name-input").value.trim(); if (!rel) return;
    const err = $("#name-error"); showError(err, "");
    try {
      if (nameMode === "newfile") {
        const path = fromCwd(rel);
        const headers = { "If-None-Match": "*" };
        const res = extOf(path) === "xlsx"
          ? await api("PUT", "/api/sheet/" + enc(path), { json: { sheets: [{ name: "Sheet1", rows: [] }] }, headers })
          : await api("PUT", "/api/files/" + enc(path), { body: "", headers: { ...headers, "Content-Type": "application/octet-stream" } });
        if (res.status === 412) throw new Error("A file with that name already exists.");
        await jsonOrThrow(res); closeNameBar(); location.hash = "#/f/" + enc(path);
      } else if (nameMode === "newfolder") {
        await jsonOrThrow(await api("POST", "/api/folders/" + enc(fromCwd(rel)))); closeNameBar(); toast("Folder created"); showDir(cwd);
      } else if (nameMode === "rename") {
        await jsonOrThrow(await api("POST", "/api/move", { json: { from: nameTarget.path, to: fromCwd(rel) } })); closeNameBar(); toast("Renamed"); showDir(cwd);
      }
    } catch (x) { if (x.message !== "401") showError(err, x.message); }
  });

  // uploads
  function send(method, url, file, headers, onProgress) {
    return new Promise((resolve, reject) => {
      const x = new XMLHttpRequest();
      x.open(method, url);
      x.setRequestHeader("X-CSRF-Token", csrf);
      x.setRequestHeader("Content-Type", "application/octet-stream");
      for (const [k, v] of Object.entries(headers || {})) x.setRequestHeader(k, v);
      x.upload.onprogress = e => e.lengthComputable && onProgress(e.loaded / e.total);
      x.onload = () => {
        let j = {}; try { j = JSON.parse(x.responseText); } catch {}
        if (x.status === 401) { signOutLocal("Your session ended. Sign in again."); return reject(new Error("401")); }
        if (x.status === 412) return reject(new Error("A file with this name already exists. Tick “Replace files with the same name” to overwrite it."));
        x.status < 300 ? resolve(j) : reject(new Error(j.error || "Upload failed (" + x.status + ")."));
      };
      x.onerror = () => reject(new Error("Network error. The file was not uploaded."));
      x.send(file);
    });
  }
  async function uploadAll(list) {
    const target = cwd, replace = $("#replace-existing").checked;
    const jobs = [...list].map(file => {
      const stat = el("span", { class: "qstat", text: "Waiting" }), bar = el("b");
      const li = el("li", {}, el("span", { class: "qname", title: file.name, text: file.name }), stat, el("div", { class: "bar" }, bar));
      $("#queue").prepend(li); return { file, stat, bar, li };
    });
    let ok = 0;
    for (const j of jobs) {
      try {
        j.stat.textContent = "Uploading";
        await send("PUT", "/api/files/" + enc(joinPath(target, j.file.name)), j.file, replace ? {} : { "If-None-Match": "*" }, p => {
          j.bar.style.width = (p * 100).toFixed(0) + "%"; j.stat.textContent = (p * 100).toFixed(0) + "% of " + fmtSize(j.file.size);
        });
        j.bar.style.width = "100%"; j.li.classList.add("done"); j.stat.textContent = "Uploaded, " + fmtSize(j.file.size); ok++;
      } catch (e) {
        if (e.message === "401") return;
        j.li.classList.add("failed"); j.stat.classList.add("fail"); j.stat.textContent = e.message;
      }
    }
    if (ok) { toast("Uploaded " + ok + (ok === 1 ? " file" : " files")); if (cwd === target && !$("#view-files").hidden) showDir(cwd); }
    setTimeout(() => $("#queue").querySelectorAll("li.done").forEach(n => n.remove()), 8000);
  }
  const picker = $("#file-input");
  $("#upload-btn").addEventListener("click", () => picker.click());
  picker.addEventListener("change", () => { if (picker.files.length) uploadAll(picker.files); picker.value = ""; });
  const dropZone = $("#list-wrap"); let depth = 0;
  window.addEventListener("dragover", e => e.preventDefault());
  window.addEventListener("drop", e => e.preventDefault());
  dropZone.addEventListener("dragenter", e => { e.preventDefault(); depth++; dropZone.classList.add("over"); });
  dropZone.addEventListener("dragleave", () => { if (--depth <= 0) { depth = 0; dropZone.classList.remove("over"); } });
  dropZone.addEventListener("drop", e => { e.preventDefault(); depth = 0; dropZone.classList.remove("over"); const l = [...(e.dataTransfer.files || [])]; if (l.length) uploadAll(l); });

  // ------------------------------------------------------------ editor
  const plainOk = (() => { const d = document.createElement("div"); d.contentEditable = "plaintext-only"; return d.contentEditable === "plaintext-only"; })();
  const setStatus = t => { $("#ed-status").textContent = t; };
  function setDirty(on) {
    if (!ed) return; ed.dirty = on; $("#ed-save").disabled = !on;
    if (on) setStatus("Unsaved changes");
  }
  $("#ed-back").addEventListener("click", () => { location.hash = "#/d/" + enc(ed ? parentOf(ed.path) : cwd); });
  $("#ed-download").addEventListener("click", () => ed && downloadFile(ed.path));
  $("#ed-save").addEventListener("click", () => save(false));
  $("#conflict-reload").addEventListener("click", () => { if (!ed) return; const p = ed.path; ed.dirty = false; openEditor(p); });
  $("#conflict-overwrite").addEventListener("click", () => save(true));
  for (const b of document.querySelectorAll("#ed-mode button")) b.addEventListener("click", () => {
    if (!ed || ed.mode === b.dataset.mode) return;
    if (ed.dirty && !confirm("Switching views discards your unsaved changes. Continue?")) return;
    ed.dirty = false; ed.mode = b.dataset.mode; loadContent();
  });

  async function openEditor(path) {
    showView("editor");
    const mine = ed = { path, version: null, dirty: false, kind: null, mode: null, saving: false };
    $("#ed-title").textContent = path; $("#conflict").hidden = true; $("#ed-mode").hidden = true;
    $("#ed-save").disabled = true; $("#ed-body").replaceChildren(); setStatus("Loading…");
    let st;
    try { st = await jsonOrThrow(await api("GET", "/api/stat?path=" + encodeURIComponent(path))); }
    catch (e) { if (e.message !== "401" && ed === mine) { setStatus(""); panel(e.status === 404 ? "This file doesn't exist." : e.message); } return; }
    if (ed !== mine) return;
    if (st.type === "folder") { ed = null; location.hash = "#/d/" + enc(path); return; }
    mine.size = st.size; mine.version = st.version;
    const ext = extOf(path);
    mine.isSheet = (ext === "xlsx" || ext === "csv") && st.size <= MAX_GRID_BYTES;
    mine.mode = mine.isSheet ? "grid" : "text";
    $("#ed-mode").hidden = !(mine.isSheet && ext === "csv");
    loadContent();
  }
  async function loadContent() {
    const mine = ed; if (!mine) return;
    for (const b of document.querySelectorAll("#ed-mode button")) b.setAttribute("aria-pressed", b.dataset.mode === mine.mode);
    $("#ed-body").replaceChildren(); $("#conflict").hidden = true; setStatus("Loading…"); $("#ed-save").disabled = true;
    try {
      if (mine.mode === "grid") await loadGrid(mine); else await loadText(mine);
    } catch (e) { if (e.message !== "401" && ed === mine) { setStatus(""); panel(e.message); } }
  }
  function panel(msg, withActions) {
    const p = el("div", { class: "panel" }, el("p", { text: msg }));
    if (withActions) {
      const input = el("input", { type: "file", hidden: "" });
      input.addEventListener("change", async () => {
        if (!input.files.length) return;
        try {
          const j = await jsonOrThrow(await api("PUT", "/api/files/" + enc(ed.path), { body: input.files[0], headers: { "Content-Type": "application/octet-stream" } }));
          toast("File replaced"); ed.version = j.version; ed.size = j.size; openEditor(ed.path);
        } catch (e) { if (e.message !== "401") toast(e.message, true); }
      });
      p.append(el("div", { class: "actions" },
        el("button", { class: "btn", type: "button", text: "Download", onclick: () => downloadFile(ed.path) }),
        el("button", { class: "btn", type: "button", text: "Replace with another file", onclick: () => input.click() }), input));
    }
    $("#ed-body").replaceChildren(p);
  }

  // ---- text
  async function loadText(mine) {
    if (mine.size > MAX_TEXT_BYTES) { setStatus(fmtSize(mine.size)); return panel("This file is too large to edit in the browser. You can still download it or replace it.", true); }
    const res = await api("GET", "/api/files/" + enc(mine.path));
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || "Couldn't open the file.");
    const buf = await res.arrayBuffer();
    if (ed !== mine) return;
    mine.version = etagOf(res) || mine.version;
    const bytes = new Uint8Array(buf); let text = null;
    if (!bytes.subarray(0, 8192).includes(0)) { try { text = new TextDecoder("utf-8", { fatal: true }).decode(buf); } catch {} }
    if (text === null) { setStatus(fmtSize(mine.size)); return panel("This looks like a binary file, so it can't be edited here. You can download it or replace it with another file.", true); }
    mine.kind = "text"; mine.bom = bytes[0] === 0xEF && bytes[1] === 0xBB && bytes[2] === 0xBF;
    mine.crlf = /\r\n/.test(text) && !/(^|[^\r])\n/.test(text);
    const ta = el("textarea", { class: "code", spellcheck: "false", "aria-label": "File contents" });
    ta.value = text; ta.addEventListener("input", () => setDirty(true));
    mine.ta = ta; $("#ed-body").replaceChildren(ta);
    setStatus(text === "" ? "Empty file" : "Saved"); if (!text) ta.focus();
  }

  // ---- grid (csv + xlsx)
  const colName = i => { let s = ""; for (i++; i > 0; i = Math.floor((i - 1) / 26)) s = String.fromCharCode(65 + (i - 1) % 26) + s; return s; };
  const display = v => v == null ? "" : typeof v === "boolean" ? (v ? "TRUE" : "FALSE") : String(v);
  function parseCell(text, isCsv) {
    if (isCsv) return text;
    if (text === "") return null;
    if (/^-?(0|[1-9]\d{0,14})(\.\d+)?$/.test(text)) return Number(text);
    if (text === "TRUE") return true;
    if (text === "FALSE") return false;
    return text;
  }
  function normalize(rows) {
    const ncols = Math.max(8, ...rows.map(r => r.length));
    const out = rows.map(r => Array.from({ length: ncols }, (_, i) => (i < r.length ? r[i] : null)));
    while (out.length < 20) out.push(Array(ncols).fill(null));
    return out;
  }
  function trimmed(rows) {
    const empty = v => v == null || v === "";
    let n = rows.length; while (n > 0 && rows[n - 1].every(empty)) n--;
    let w = 0; for (let i = 0; i < n; i++) for (let c = rows[i].length - 1; c >= w; c--) if (!empty(rows[i][c])) { w = c + 1; break; }
    return rows.slice(0, n).map(r => r.slice(0, w));
  }
  async function loadGrid(mine) {
    const res = await api("GET", "/api/sheet/" + enc(mine.path));
    const j = await jsonOrThrow(res);
    if (ed !== mine) return;
    mine.version = String(j.version);
    mine.kind = "grid"; mine.isCsv = j.type === "csv";
    mine.sheets = j.sheets.map(s => ({ name: s.name, rows: normalize(s.rows) }));
    const cells = mine.sheets.reduce((n, s) => n + s.rows.length * s.rows[0].length, 0);
    if (cells > MAX_GRID_CELLS) { mine.kind = null; setStatus(""); return panel("This spreadsheet is too big to edit in the browser (" + cells.toLocaleString() + " cells). Edit it with the API, or download it.", true); }
    mine.active = 0; mine.sel = { r: 0, c: 0 };
    const bar = el("div", { class: "gridbar" }, el("div", { class: "sheets", id: "sheet-tabs" }), el("div", { class: "tools", id: "grid-tools" }));
    const wrap = el("div", { class: "gridwrap", id: "gridwrap" });
    $("#ed-body").replaceChildren(bar, wrap, el("p", { class: "hint muted", text: mine.isCsv
      ? "Click a cell and type. Enter moves down, Tab moves right. You can paste a block of cells copied from Excel."
      : "Click a cell and type. Start a cell with = to enter a formula. You can paste a block of cells copied from Excel. Charts and images in an existing workbook are not kept when you save here." }));
    drawTools(); drawTabs(); drawGrid(); setStatus("Saved");
  }
  const sheet = () => ed.sheets[ed.active];
  function drawTools() {
    const t = $("#grid-tools"); t.replaceChildren();
    const mk = (text, fn) => el("button", { class: "btn small", type: "button", text, onclick: fn });
    if (!ed.isCsv) {
      const nameInput = el("input", { id: "sheet-name", "aria-label": "Sheet name", maxlength: "31", value: sheet().name });
      nameInput.addEventListener("change", () => {
        const v = nameInput.value.trim();
        const bad = !v || v.length > 31 || /[\[\]:*?\/\\]/.test(v) || ed.sheets.some((s, i) => i !== ed.active && s.name.toLowerCase() === v.toLowerCase());
        if (bad) { toast("Sheet names must be unique, 1 to 31 characters, without [ ] : * ? / \\", true); nameInput.value = sheet().name; return; }
        sheet().name = v; drawTabs(); setDirty(true);
      });
      t.append(nameInput);
    }
    t.append(mk("Add row", () => gridOp("addRow")), mk("Add column", () => gridOp("addCol")), mk("Delete row", () => gridOp("delRow")), mk("Delete column", () => gridOp("delCol")));
  }
  function drawTabs() {
    const box = $("#sheet-tabs"); box.replaceChildren();
    if (ed.isCsv) return;
    ed.sheets.forEach((s, i) => box.append(el("button", { type: "button", role: "tab", "aria-selected": String(i === ed.active), text: s.name, onclick: () => { ed.active = i; ed.sel = { r: 0, c: 0 }; drawTabs(); drawTools(); drawGrid(); } })));
    box.append(el("button", { type: "button", text: "+ Sheet", title: "Add a sheet", onclick: () => {
      let n = ed.sheets.length + 1, name; do { name = "Sheet" + n++; } while (ed.sheets.some(s => s.name.toLowerCase() === name.toLowerCase()));
      ed.sheets.push({ name, rows: normalize([]) }); ed.active = ed.sheets.length - 1; ed.sel = { r: 0, c: 0 }; drawTabs(); drawTools(); drawGrid(); setDirty(true);
    } }));
    if (ed.sheets.length > 1) box.append(el("button", { type: "button", text: "Delete sheet", onclick: () => {
      if (!confirm("Delete the sheet “" + sheet().name + "” and everything in it?")) return;
      ed.sheets.splice(ed.active, 1); ed.active = Math.min(ed.active, ed.sheets.length - 1); ed.sel = { r: 0, c: 0 }; drawTabs(); drawTools(); drawGrid(); setDirty(true);
    } }));
  }
  function drawGrid() {
    const wrap = $("#gridwrap"), keepTop = wrap.scrollTop, keepLeft = wrap.scrollLeft;
    const rows = sheet().rows, ncols = rows[0].length;
    const head = el("tr", {}, el("th", { scope: "col" }));
    for (let c = 0; c < ncols; c++) head.append(el("th", { scope: "col", text: colName(c) }));
    const tbody = el("tbody");
    const mode = plainOk ? "plaintext-only" : "true";
    rows.forEach((row, r) => {
      const tr = el("tr", {}, el("th", { scope: "row", text: String(r + 1) }));
      row.forEach((v, c) => { const td = el("td", { contenteditable: mode, "data-r": String(r), "data-c": String(c), spellcheck: "false" }); td.textContent = display(v); tr.append(td); });
      tbody.append(tr);
    });
    const table = el("table", { class: "grid", "aria-label": "Spreadsheet" }, el("thead", {}, head), tbody);
    table.addEventListener("input", e => { const td = e.target.closest("td[data-r]"); if (!td) return; sheet().rows[+td.dataset.r][+td.dataset.c] = parseCell(td.textContent, ed.isCsv); setDirty(true); });
    table.addEventListener("focusin", e => { const td = e.target.closest("td[data-r]"); if (td) ed.sel = { r: +td.dataset.r, c: +td.dataset.c }; });
    table.addEventListener("keydown", e => {
      const td = e.target.closest("td[data-r]"); if (!td) return;
      const r = +td.dataset.r, c = +td.dataset.c;
      if (e.key === "Enter") { e.preventDefault(); focusCell(r + (e.shiftKey ? -1 : 1), c); }
      else if (e.key === "ArrowDown") { e.preventDefault(); focusCell(r + 1, c); }
      else if (e.key === "ArrowUp") { e.preventDefault(); focusCell(r - 1, c); }
    });
    table.addEventListener("paste", e => {
      const td = e.target.closest("td[data-r]"); if (!td) return;
      e.preventDefault();
      const text = (e.clipboardData || window.clipboardData).getData("text");
      const body = text.replace(/\r\n/g, "\n").replace(/\n$/, "");
      if (!/[\t\n]/.test(body)) {
        const s = getSelection(); if (!s.rangeCount) return;
        const rg = s.getRangeAt(0); rg.deleteContents(); rg.insertNode(document.createTextNode(text)); rg.collapse(false);
        td.dispatchEvent(new Event("input", { bubbles: true })); return;
      }
      const block = body.split("\n").map(l => l.split("\t"));
      const r0 = +td.dataset.r, c0 = +td.dataset.c, rs = sheet().rows;
      const needCols = c0 + Math.max(...block.map(b => b.length));
      while (rs.length < r0 + block.length) rs.push(Array(rs[0].length).fill(null));
      if (needCols > rs[0].length) rs.forEach(row => { while (row.length < needCols) row.push(null); });
      block.forEach((line, i) => line.forEach((v, j) => { rs[r0 + i][c0 + j] = parseCell(v, ed.isCsv); }));
      setDirty(true); drawGrid(); focusCell(r0, c0);
    });
    wrap.replaceChildren(table); wrap.scrollTop = keepTop; wrap.scrollLeft = keepLeft;
  }
  function focusCell(r, c) {
    const td = $('#gridwrap td[data-r="' + r + '"][data-c="' + c + '"]'); if (!td) return;
    td.focus(); const s = getSelection(); s.selectAllChildren(td); td.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
  function gridOp(op) {
    const rows = sheet().rows, ncols = rows[0].length, { r, c } = ed.sel;
    if (op === "addRow") rows.splice(r + 1, 0, Array(ncols).fill(null));
    if (op === "addCol") rows.forEach(row => row.splice(c + 1, 0, null));
    if (op === "delRow") { if (rows.length <= 1) return; rows.splice(r, 1); }
    if (op === "delCol") { if (ncols <= 1) return; rows.forEach(row => row.splice(c, 1)); }
    const nr = Math.min(op === "addRow" ? r + 1 : r, sheet().rows.length - 1), nc = Math.min(op === "addCol" ? c + 1 : c, sheet().rows[0].length - 1);
    setDirty(true); drawGrid(); focusCell(nr, nc);
  }

  // ---- save
  async function save(force) {
    const mine = ed; if (!mine || mine.saving || !mine.kind) return;
    mine.saving = true; setStatus("Saving…");
    try {
      const headers = { "If-Match": String(force ? mine.conflictVersion : mine.version) };
      let res;
      if (mine.kind === "text") {
        let t = mine.ta.value; if (mine.crlf) t = t.replace(/\n/g, "\r\n"); if (mine.bom) t = "﻿" + t;
        res = await api("PUT", "/api/files/" + enc(mine.path), { body: t, headers: { ...headers, "Content-Type": "text/plain; charset=utf-8" } });
      } else {
        const sheets = mine.sheets.map(s => ({ name: s.name, rows: trimmed(s.rows) }));
        res = await api("PUT", "/api/sheet/" + enc(mine.path), { json: mine.isCsv ? { rows: sheets[0].rows } : { sheets }, headers });
      }
      if (res.status === 412) {
        const j = await res.json().catch(() => ({})); mine.conflictVersion = j.current_version;
        if (ed === mine) { $("#conflict").hidden = false; setStatus("Not saved"); }
        return;
      }
      const j = await jsonOrThrow(res);
      mine.version = String(j.version); mine.dirty = false;
      if (ed === mine) { $("#conflict").hidden = true; $("#ed-save").disabled = true; setStatus("Saved"); toast("Saved " + mine.path.split("/").pop()); }
    } catch (e) { if (e.message !== "401") { toast(e.message, true); setStatus("Not saved"); } }
    finally { mine.saving = false; }
  }

  // ------------------------------------------------------------ API keys view
  async function showApi() {
    showView("api"); $("#new-key").hidden = true; buildSnippets(); await loadKeys();
  }
  async function loadKeys() {
    try {
      const j = await jsonOrThrow(await api("GET", "/api/keys"));
      const body = $("#keys-body"); body.replaceChildren();
      $("#keys-empty").hidden = j.keys.length > 0; $("#keys-table").hidden = j.keys.length === 0;
      for (const k of j.keys) {
        const act = el("td", { class: "row-actions" });
        if (k.revoked) act.append(el("span", { class: "muted", text: "Revoked" }));
        else {
          const b = el("button", { class: "btn small danger", type: "button", text: "Revoke" });
          armedDelete(b, "Revoke", async () => { try { await jsonOrThrow(await api("DELETE", "/api/keys/" + k.id)); toast("Key revoked"); loadKeys(); } catch (e) { if (e.message !== "401") toast(e.message, true); } });
          act.append(b);
        }
        body.append(el("tr", {}, el("td", { class: k.revoked ? "name revoked" : "name", text: k.label }), el("td", {}, el("code", { text: k.prefix + "…" })),
          el("td", { class: "when when-col", text: fmtDate(k.created_at) }), el("td", { class: "when when-col", text: fmtDate(k.last_used_at) }), act));
      }
    } catch (e) { if (e.message !== "401") toast(e.message, true); }
  }
  $("#key-form").addEventListener("submit", async e => {
    e.preventDefault();
    const label = $("#key-label").value.trim(); if (!label) return;
    try {
      const j = await jsonOrThrow(await api("POST", "/api/keys", { json: { label } }));
      $("#new-key-value").textContent = j.key; $("#new-key").hidden = false; $("#key-label").value = ""; loadKeys();
    } catch (x) { if (x.message !== "401") toast(x.message, true); }
  });
  $("#new-key-copy").addEventListener("click", e => copyText($("#new-key-value").textContent, e.currentTarget));
  function buildSnippets() {
    const base = location.origin, H = 'X-API-Key: YOUR_API_KEY';
    const items = [
      ["Create or overwrite a file (missing folders are created)", `curl -X PUT -H "${H}" \\\n  --data-binary @report.csv \\\n  ${base}/api/files/reports/2026/report.csv`],
      ["Read a file", `curl -H "${H}" -o report.csv \\\n  ${base}/api/files/reports/2026/report.csv`],
      ["Add to the end of a file", `curl -X POST -H "${H}" \\\n  --data-binary $'user1,pass1\\n' \\\n  ${base}/api/files/accounts.csv`],
      ["List a folder", `curl -H "${H}" \\\n  "${base}/api/list?path=reports&recursive=1"`],
      ["Edit a spreadsheet from Python", `from client import Vault\n\nvault = Vault("${base}", "YOUR_API_KEY")\n\nbook = vault.read_sheet("sales.xlsx")\nbook["sheets"][0]["rows"].append(["2026-12-03", 42])\nvault.write_sheet("sales.xlsx", book["sheets"], version=book["version"])`],
      ["Make a folder, move, delete", `curl -X POST -H "${H}" ${base}/api/folders/archive/2026\ncurl -X POST -H "${H}" -H "Content-Type: application/json" \\\n  -d '{"from":"report.csv","to":"archive/2026/report.csv"}' ${base}/api/move\ncurl -X DELETE -H "${H}" ${base}/api/files/archive/2026/report.csv`],
    ];
    const box = $("#snippets"); box.replaceChildren();
    for (const [title, code] of items) {
      const copy = el("button", { class: "btn small", type: "button", text: "Copy" });
      copy.addEventListener("click", () => copyText(code, copy));
      box.append(el("div", { class: "snippet" }, el("header", {}, el("span", { text: title }), copy), el("pre", {}, el("code", { text: code }))));
    }
  }

  // ------------------------------------------------------------ start
  (async () => {
    const h = location.hash;
    let note = "";
    if (/^#\/login\?verified=1/.test(h)) note = "Email verified. You can sign in now.";
    else if (/^#\/login\?verify=invalid/.test(h)) note = "That verification link is invalid or has expired. Sign in to get a new one.";
    try {
      const res = await fetch("/auth/me", { credentials: "same-origin" });
      if (res.ok) { const j = await res.json(); csrf = j.csrf; me = j.email; return enterApp(); }
    } catch {}
    if (note) history.replaceState(null, "", "#/d/");
    showAuth("login", note);
  })();
})();
