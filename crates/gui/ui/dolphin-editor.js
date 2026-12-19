// Dolphin Anty-compatible profile editor (General + Advanced).
// Loaded after the main inline script so $, S, invoke, toast, presets, load,
// openDrawer and openMenu are already available.
const DE_DEFAULT_PORTS = "3389,5900,5800,7070,6568,5938,63333,5901,5902,5903";
const DE_DEFAULT_FONTS = "Arial, Calibri, Cambria, Candara, Comic Sans MS, Consolas, Constantia, Corbel, Courier New, Georgia, Impact, Lucida Console, Lucida Sans Unicode, Malgun Gothic, Microsoft Sans Serif, Palatino Linotype, Segoe UI, Tahoma, Times New Roman, Trebuchet MS, Verdana, Wingdings";
const DE = { id: null, isNew: true, tab: "general", d: {}, base: {}, vendor: "", renderer: "", urls: [], totp: "", cookiesText: "", proxyMode: "none", proxyId: "", proxyInput: "", cmdOn: false, origTzMode: "", origLangMode: "", origProxyId: "", origHasInline: false, gpus: [] };

let DE_AGENT_UA = "";
function deDefaults() {
  return { os: "win11", ua_mode: "auto", ua: "", webrtc: "altered", webrtc_ip: "", canvas: "noise", webgl: "noise", webgl_info: "manual", timezone_mode: "auto", language_mode: "auto", geolocation_mode: "auto", latitude: null, longitude: null, cpu_mode: "manual", memory_mode: "manual", mac_mode: "off", mac_address: "", device_mode: "off", device_name: "", fonts_mode: "auto", audio: "noise", client_rects: "real", screen_mode: "manual", media_mode: "manual", audio_inputs: 1, audio_outputs: 1, video_inputs: 1, ports_mode: "real", protected_ports: "", do_not_track: false, webgpu: true, cmd_switches: "", hide_profile_name: false, video_cookie_spoofing: "off", substitute_bp: "off", profile_type: "none", sync_cloud: false, cookies: "", note_color: "blue" };
}
function deSplitFonts(v) { return String(v || "").split(/[\n,;]+/).map(s => s.trim()).filter(Boolean); }
function deGpus() {
  const out = []; const seen = new Set();
  for (const d of presets().devices) {
    const w = String(d.webgl || ""); if (!w || seen.has(w)) continue; seen.add(w);
    const [vendor, renderer] = w.split("|");
    const label = String(d.label || "").split(" · ").pop() || renderer || w;
    out.push({ w, vendor: vendor || "", renderer: renderer || "", label });
  }
  return out;
}
function deVendorOf(p) { return (p && p.webgl && p.webgl.vendor) || "Google Inc. (Intel)"; }
function deRendererOf(p) { return (p && p.webgl && p.webgl.renderer) || ""; }
function deInitialNew() {
  const dev = randPick(presets().devices);
  const [vendor, renderer] = String(dev.webgl || "|").split("|");
  Object.assign(DE, { id: null, isNew: true, tab: "general", d: deDefaults(), vendor: vendor || "Google Inc. (Intel)", renderer: renderer || "", totp: "", cookiesText: "", proxyMode: "none", proxyId: "", proxyInput: "", cmdOn: false, origTzMode: "auto", origLangMode: "auto", origProxyId: "", origHasInline: false, gpus: deGpus() });
  DE.base = { name: "", group: "", tags: "", note: "", screen: String(dev.screen), hw: String(dev.hw || 8), mem: String(dev.mem || 8), fonts: [], timezone: "", language: "", start_url: "" };
  DE.d.cpu_mode = "manual"; DE.d.memory_mode = "manual"; DE.d.screen_mode = "manual"; DE.d.webgl_info = "manual"; DE.d.fonts_mode = "auto";
  DE.glTouched = false; DE_AGENT_UA = "";
  DE.urls = [];
}
function deInitialEdit(id) {
  const p = byId(id); if (!p) return false;
  const d = Object.assign(deDefaults(), p.dolphin || {});
  delete d.cookies_set;
  const [vendor, renderer] = [deVendorOf(p), deRendererOf(p)];
  Object.assign(DE, { id: p.id, isNew: false, tab: "general", d, vendor, renderer, totp: "", cookiesText: "", cmdOn: !!String(d.cmd_switches || "").trim(), origTzMode: d.timezone_mode, origLangMode: d.language_mode, origProxyId: p.proxy_id || "", origHasInline: !!(p.proxy && p.proxy.url), gpus: deGpus() });
  DE.base = { name: p.name || "", group: p.group || "", tags: (p.tags || []).join(", "), note: p.note || "", screen: `${p.screen.width}x${p.screen.height}` + (p.screen.pixel_ratio && p.screen.pixel_ratio !== 1 ? `@${p.screen.pixel_ratio}` : ""), hw: String(p.hardware_concurrency), mem: String(p.device_memory), fonts: (p.fonts || []).slice(), timezone: p.timezone || "", language: p.language || "", start_url: p.start_url || "" };
  DE.urls = []; if (p.start_url && p.start_url !== "about:blank") DE.urls.push(p.start_url); for (const u of p.extra_urls || []) DE.urls.push(u);
  if (p.proxy_id) { DE.proxyMode = "saved"; DE.proxyId = p.proxy_id; } else if (p.proxy && p.proxy.url) { DE.proxyMode = "new"; } else { DE.proxyMode = "none"; }
  DE_AGENT_UA = p.user_agent || "";
  return true;
}
function deBuildGpuOptions() {
  const vset = new Set(), rset = new Map();
  for (const g of DE.gpus) { vset.add(g.vendor); if (!rset.has(g.renderer)) rset.set(g.renderer, g.label); }
  if (DE.vendor) vset.add(DE.vendor);
  if (DE.renderer && !rset.has(DE.renderer)) rset.set(DE.renderer, DE.renderer);
  return { vendors: [...vset], renderers: [...rset.entries()] };
}
const deInp = (bind, val, attrs = "") => `<input class="inp" data-b="${bind}" value="${esc(val)}" ${attrs}>`;
function deEngineUa() {
  const v = String((S.engine && S.engine.version) || "");
  return v ? `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${v} Safari/537.36` : "";
}
function deSeg(field, opts) {
  return `<div class="seg de-seg" role="group">${opts.map(([val, label, dis]) => `<button type="button" data-seg="${field}" data-val="${esc(val)}" class="${String(DE.d[field]) === String(val) ? "on" : ""}" ${dis ? "disabled" : ""}>${esc(label)}</button>`).join("")}</div>`;
}
function deRow(label, ctrl, hint = "") {
  return `<div class="de-row"><span class="de-lab">${esc(label)}</span><div class="de-ctrl">${ctrl}${hint ? `<small style="color:var(--faint);font-size:11.5px">${esc(hint)}</small>` : ""}</div></div>`;
}
function deChips(kind, field, values, current) {
  const list = values.map(String); if (current !== undefined && current !== "" && !list.includes(String(current))) list.push(String(current));
  return `<div class="de-chips">${list.map(v => `<button type="button" class="de-chip ${String(current) === v ? "on" : ""}" data-${kind}="${field}" data-val="${esc(v)}">${esc(v)}</button>`).join("")}</div>`;
}

function deGeneralHtml() {
  const d = DE.d, b = DE.base;
  const tagsList = [...new Set(S.profiles.flatMap(p => p.tags || []))];
  const groupsList = [...new Set(S.profiles.map(p => p.group).filter(Boolean))];
  const types = [["none", "None"], ["fb", "FB"], ["google", "Google"], ["tiktok", "TikTok"], ["crypto", "Crypto"], ["onlyfans", "OnlyFans", true]];
  let proxyCtrl = "";
  const pmMode = (m) => DE.proxyMode === m ? "on" : "";
  proxyCtrl += `<div class="seg de-seg" role="group"><button type="button" class="${pmMode("none")}" data-proxy="none">No proxy</button><button type="button" class="${pmMode("new")}" data-proxy="new">New proxy</button><button type="button" class="${pmMode("saved")}" data-proxy="saved" ${S.proxies.length ? "" : "disabled"}>Saved proxy</button></div>`;
  if (DE.proxyMode === "saved") {
    const opts = S.proxies.map(x => `<option value="${esc(x.id)}" ${DE.proxyId === x.id ? "selected" : ""}>${esc(x.label || x.host + ":" + x.port)}</option>`).join("");
    proxyCtrl += `<select class="inp" id="de-proxy-select">${DE.proxyId ? "" : `<option value="">Select a saved proxy…</option>`}${opts}</select>`;
  } else if (DE.proxyMode === "new") {
    const existingInline = !DE.isNew && DE.origHasInline && !DE.proxyInput;
    proxyCtrl += `<input class="inp mono" id="de-proxy-input" value="${esc(DE.proxyInput)}" placeholder="${existingInline ? "Inline proxy is set — leave empty to keep it" : "http://user:pass@host:port or host:port:user:pass"}" autocomplete="off">`;
    if (existingInline) proxyCtrl += `<small style="color:var(--faint);font-size:11.5px">Credentials of an inline proxy are never shown back. Type a new URL to replace it.</small>`;
  } else {
    proxyCtrl += `<small style="color:var(--faint);font-size:11.5px">No proxy — the site sees your real IP address.</small>`;
  }
  if (DE.proxyMode === "saved") {
    const cur = S.proxies.find(x => x.id === DE.proxyId);
    if (cur) proxyCtrl += `<div class="de-proxycard"><span>Selected proxy</span><b>${esc(cur.scheme || "http")}://${esc(cur.host)}:${esc(cur.port)}</b><span>${esc(cur.label || "")}${cur.check && cur.check.status === "ok" ? ` · ${esc(cur.check.country || "")} ${esc(cur.check.ip || "")}` : ` · ${esc(cur.check && cur.check.status === "fail" ? "check failed" : "not checked")}`}</span></div>`;
  }
  const urlsHtml = DE.urls.length
    ? `<div class="de-urls">${DE.urls.map((u, i) => `<div class="de-url"><input class="inp" data-url="${i}" value="${esc(u)}" placeholder="https://…" autocomplete="off"><button type="button" class="icon" data-act="rmurl" data-val="${i}" title="Remove page" aria-label="Remove page">×</button></div>`).join("")}</div><button type="button" class="linkbtn de-add" data-act="addurl"><i class="ic ic-plus"></i>ADD</button>`
    : `<button type="button" class="linkbtn de-add" data-act="addurl"><i class="ic ic-plus"></i>ADD</button>`;
  const notesLabel = !DE.isNew && d.cookies_set ? `<small style="color:var(--muted);font-size:11.5px">Cookies are already set for this profile (hidden). Paste a replacement JSON jar if needed.</small>` : "";
  return `
    <details class="sec" open><summary>Profile</summary><div class="body">
      <div class="de-row"><label for="de-name">Profile name</label><div class="de-ctrl">${deInp("name", b.name, 'id="de-name" placeholder="e.g. playhub" autocomplete="off"')}</div></div>
      <div class="de-grid2">
        <div class="de-row"><label for="de-tags">Tags</label><div class="de-ctrl"><input id="de-tags" class="inp" data-b="tags" list="de-tags-list" value="${esc(b.tags)}" placeholder="facebook, cold" autocomplete="off"><datalist id="de-tags-list">${tagsList.map(t => `<option value="${esc(t)}">`).join("")}</datalist></div></div>
        <div class="de-row"><label for="de-group">Folder</label><div class="de-ctrl"><input id="de-group" class="inp" data-b="group" list="de-groups-list" value="${esc(b.group)}" placeholder="Marketing" autocomplete="off"><datalist id="de-groups-list">${groupsList.map(t => `<option value="${esc(t)}">`).join("")}</datalist></div></div>
      </div>
      <div class="de-row"><span class="de-lab">Profile type</span><div class="de-ctrl"><div class="seg de-seg">${types.map(([v, l, dis]) => `<button type="button" data-seg="profile_type" data-val="${v}" class="${d.profile_type === v ? "on" : ""}" ${dis ? "disabled" : ""}>${esc(l)}${dis ? " · Soon" : ""}</button>`).join("")}</div></div></div>
      <div class="de-row"><span class="de-lab">Status</span><div class="de-ctrl"><span class="pill ready" style="justify-self:start"><span class="dot"></span>READY</span></div></div>
      ${DE.isNew ? `<div class="de-row"><span class="de-lab">Batch &amp; templates</span><div class="de-ctrl"><button type="button" class="linkbtn" data-act="classic">Create several profiles or use presets…</button></div></div>` : ""}
    </div></details>
    <details class="sec" open><summary>Start pages</summary><div class="body">${urlsHtml}</div></details>
    <details class="sec" open><summary>Proxy</summary><div class="body">${proxyCtrl}<div class="de-proxybar"><button type="button" class="btn ghost sm" data-act="manageproxy">Open proxy manager</button>${DE.proxyMode === "saved" && DE.proxyId ? `<button type="button" class="btn ghost sm" data-act="copyproxy">Copy proxy</button>` : ""}</div></div></details>
    <details class="sec" open><summary>Cookies</summary><div class="body">
      ${notesLabel}
      <textarea id="de-cookies" class="inp mono" data-cookies="1" rows="5" placeholder="Paste cookies JSON here or drop a file (array or {&quot;cookies&quot;: [...]})" spellcheck="false">${esc(DE.cookiesText)}</textarea>
      <small style="color:var(--faint);font-size:11.5px">Seeded into the profile on first launch. Stored encrypted on disk and never shown back.</small>
    </div></details>`;
}

function deAdvancedHtml() {
  const d = DE.d, b = DE.base;
  const osSeg = deSeg("os", [["win11", "Windows 11"], ["win10", "Windows 10"], ["macos", "MacOS", true], ["linux", "Linux", true], ["android", "Android · Soon", true], ["ios", "iOS · Soon", true]]);
  const uaSeg = deSeg("ua_mode", [["auto", "Always up to date"], ["manual", "Manual"]]);
  const uaCtrl = d.ua_mode === "manual"
    ? `<input class="inp mono" data-d="ua" value="${esc(d.ua)}" placeholder="Mozilla/5.0 (Windows NT 10.0; Win64; x64) ..." style="height:34px;font-size:11.5px"><p class="de-warn">In Manual mode the User-Agent does not follow the browser version. An outdated or non-standard string may affect the profile.</p>`
    : `<small style="color:var(--faint);font-size:11.5px">Always up to date — follows the installed Chrome engine (${esc((S.engine && S.engine.version) || "engine")}).</small>`;
  const g = deBuildGpuOptions();
  const glInfoExtra = d.webgl_info === "manual"
    ? `<div class="de-grid2"><div class="field"><label for="de-gl-vendor">Vendor</label><select id="de-gl-vendor" class="inp">${g.vendors.map(v => `<option value="${esc(v)}" ${v === DE.vendor ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></div><div class="field"><label for="de-gl-renderer">Renderer</label><select id="de-gl-renderer" class="inp">${g.renderers.map(([r, l]) => `<option value="${esc(r)}" ${r === DE.renderer ? "selected" : ""}>${esc(l)}</option>`).join("")}</select></div></div>` : "";
  const tzList = presets().tz;
  const tzExtra = d.timezone_mode === "manual" ? `<input class="inp" data-b="timezone" list="de-tz-list" value="${esc(b.timezone)}" placeholder="e.g. Europe/Berlin" autocomplete="off"><datalist id="de-tz-list">${tzList.map(x => `<option value="${esc(x.tz)}">`).join("")}</datalist>` : `<small style="color:var(--faint);font-size:11.5px">Auto — follows the profile's seed or the proxy exit when synced.</small>`;
  const langExtra = d.language_mode === "manual" ? `<input class="inp" data-b="language" value="${esc(b.language)}" placeholder="e.g. en-US" autocomplete="off">` : `<small style="color:var(--faint);font-size:11.5px">Auto — matches the timezone / seed.</small>`;
  const geoExtra = d.geolocation_mode === "manual" ? `<div class="de-grid2"><div class="field"><label for="de-lat">Latitude</label><input id="de-lat" class="inp" type="number" step="any" min="-90" max="90" data-num="latitude" value="${d.latitude ?? ""}"></div><div class="field"><label for="de-lon">Longitude</label><input id="de-lon" class="inp" type="number" step="any" min="-180" max="180" data-num="longitude" value="${d.longitude ?? ""}"></div></div>` : `<small style="color:var(--faint);font-size:11.5px">Auto — native or the measured proxy exit.</small>`;
  const cpuExtra = d.cpu_mode === "manual" ? deChips("chip", "hw", [2, 4, 6, 8, 12, 16, 32], b.hw) + `<small style="color:var(--faint);font-size:11.5px">navigator.hardwareConcurrency cores</small>` : `<small style="color:var(--faint);font-size:11.5px">${d.cpu_mode === "real" ? "Real — follows the host CPU at runtime." : "Auto — derived from the profile seed."}</small>`;
  const memExtra = d.memory_mode === "manual" ? deChips("chip", "mem", [4, 8, 16, 32, 64], b.mem) + `<small style="color:var(--faint);font-size:11.5px">GB (Chrome reports at most 8 GB to pages)</small>` : `<small style="color:var(--faint);font-size:11.5px">${d.memory_mode === "real" ? "Real — keeps the current value (stock Chrome cannot raise deviceMemory above 8 GB)." : "Auto — derived from the profile seed."}</small>`;
  const fontsExtra = d.fonts_mode === "manual" ? `<textarea class="inp" data-b="fonts" rows="4" placeholder="One font per line or comma separated">${esc(b.fonts.join("\n"))}</textarea>` : `<small style="color:var(--faint);font-size:11.5px">Auto — generated Windows font set from the seed. Switch to Manual to pin a list.</small>`;
  const screens = [...new Set(presets().devices.map(x => x.screen))];
  const screenExtra = d.screen_mode === "manual" ? `<input class="inp" data-b="screen" list="de-screen-list" value="${esc(b.screen)}" placeholder="1920x1080 or 1920x1080@1.25"><datalist id="de-screen-list">${screens.map(x => `<option value="${esc(x)}">`).join("")}</datalist>` : `<small style="color:var(--faint);font-size:11.5px">${d.screen_mode === "real" ? "Real — uses the host display." : "Auto — derived from the profile seed."}</small>`;
  const mediaExtra = d.media_mode === "manual" ? `<div class="de-row"><span class="de-lab">Audio inputs</span><div class="de-ctrl">${deChips("numd", "audio_inputs", [0, 1, 2, 3], d.audio_inputs)}</div></div><div class="de-row"><span class="de-lab">Audio outputs</span><div class="de-ctrl">${deChips("numd", "audio_outputs", [0, 1, 2, 3], d.audio_outputs)}</div></div><div class="de-row"><span class="de-lab">Video inputs</span><div class="de-ctrl">${deChips("numd", "video_inputs", [0, 1, 2, 3], d.video_inputs)}</div></div>` : `<small style="color:var(--faint);font-size:11.5px">Real — leave the host's native device list untouched.</small>`;
  const portsExtra = d.ports_mode === "protect" ? `<input class="inp mono" data-d="protected_ports" value="${esc(d.protected_ports)}" placeholder="${DE_DEFAULT_PORTS}" style="font-size:11.5px"><small style="color:var(--faint);font-size:11.5px">Stored and shown for parity. Stock Chrome does not expose a supported switch to block WebRTC ports; enforce this at the proxy/firewall level if required.</small>` : `<small style="color:var(--faint);font-size:11.5px">Real — no port list pinned.</small>`;
  const cmdExtra = `<label class="sw"><input type="checkbox" id="de-cmd-toggle" ${DE.cmdOn ? "checked" : ""}><i></i></label>`;
  const dots = ["red", "orange", "yellow", "green", "blue", "purple"];
  const totpHint = !DE.isNew && byId(DE.id)?.totp ? "A TOTP secret is already set. Leave empty to keep it, or paste a new secret / otpauth:// URI." : "Optional base32 secret or otpauth:// URI.";
  return `
    <details class="sec" open><summary>Operating system &amp; User-Agent</summary><div class="body">
      <div class="de-row"><span class="de-lab">OS</span><div class="de-ctrl">${osSeg}<small style="color:var(--faint);font-size:11.5px">Windows 11 / 10 profiles use the bundled Chrome engine. MacOS, Linux, Android and iOS are not available with this engine.</small></div></div>
      <div class="de-row"><span class="de-lab">User-agent</span><div class="de-ctrl">${uaSeg}${uaCtrl}</div></div>
    </div></details>
    <details class="sec" open><summary>Main hardware parameters</summary><div class="body">
      ${deRow("WebRTC", deSeg("webrtc", [["off", "Off"], ["real", "Real"], ["disable_udp", "Disable UDP"], ["altered", "Altered"], ["manual", "Manual"]]) + (d.webrtc === "manual" ? `<input class="inp mono" data-d="webrtc_ip" value="${esc(d.webrtc_ip)}" placeholder="Public IP to report, e.g. 203.0.113.9">` : ""))}
      ${deRow("Canvas", deSeg("canvas", [["off", "Off"], ["real", "Real"], ["noise", "Noise"]]))}
      ${deRow("WebGL", deSeg("webgl", [["off", "Off"], ["real", "Real"], ["noise", "Noise"]]))}
      ${deRow("WebGL Info", deSeg("webgl_info", [["auto", "Auto"], ["real", "Real"], ["manual", "Manual"]]) + glInfoExtra)}
      ${deRow("WebGPU", deSeg("webgpu", [["true", "On"], ["false", "Off"]]))}
      ${deRow("Client Rects", deSeg("client_rects", [["real", "Real"], ["noise", "Noise"]]))}
    </div></details>
    <details class="sec" open><summary>General parameters</summary><div class="body">
      ${deRow("Timezone", deSeg("timezone_mode", [["auto", "Auto"], ["manual", "Manual"]]) + tzExtra)}
      ${deRow("Language", deSeg("language_mode", [["auto", "Auto"], ["manual", "Manual"]]) + langExtra)}
      ${deRow("Geolocation", deSeg("geolocation_mode", [["auto", "Auto"], ["manual", "Manual"]]) + geoExtra)}
    </div></details>
    <details class="sec" open><summary>Additional hardware parameters</summary><div class="body">
      ${deRow("CPU", deSeg("cpu_mode", [["auto", "Auto"], ["real", "Real"], ["manual", "Manual"]]) + cpuExtra)}
      ${deRow("Memory", deSeg("memory_mode", [["auto", "Auto"], ["real", "Real"], ["manual", "Manual"]]) + memExtra)}
      ${deRow("MAC address", deSeg("mac_mode", [["off", "Off"], ["manual", "Manual"]]) + (d.mac_mode === "manual" ? `<input class="inp mono" data-d="mac_address" value="${esc(d.mac_address)}" placeholder="5C:8D:1E:6A:77:76" maxlength="17"><small style="color:var(--faint);font-size:11.5px">Stored in the profile. A network MAC is a host hardware address and cannot be changed from stock Chrome.</small>` : ""))}
      ${deRow("Device name", deSeg("device_mode", [["off", "Off"], ["manual", "Manual"]]) + (d.device_mode === "manual" ? `<input class="inp mono" data-d="device_name" value="${esc(d.device_name)}" placeholder="DESKTOP-C6852BE9" maxlength="63"><small style="color:var(--faint);font-size:11.5px">Stored in the profile. NetBIOS/host naming is controlled by the OS, not by Chrome.</small>` : ""))}
      ${deRow("Fonts", deSeg("fonts_mode", [["auto", "Auto"], ["manual", "Manual"]]) + fontsExtra)}
      ${deRow("Audio", deSeg("audio", [["real", "Real"], ["noise", "Noise"]]))}
    </div></details>
    <details class="sec" open><summary>Screen and media settings</summary><div class="body">
      ${deRow("Screen", deSeg("screen_mode", [["auto", "Auto"], ["real", "Real"], ["manual", "Manual"]]) + screenExtra)}
      ${deRow("Media devices", deSeg("media_mode", [["real", "Real"], ["manual", "Manual"]]) + mediaExtra)}
    </div></details>
    <details class="sec" open><summary>Extra parameters</summary><div class="body">
      ${deRow("Ports", deSeg("ports_mode", [["real", "Real"], ["protect", "Protect"]]) + portsExtra)}
      <div class="de-switch-row"><span>Do not track</span><label class="sw"><input type="checkbox" data-dbool="do_not_track" ${d.do_not_track ? "checked" : ""}><i></i></label></div>
      <div class="de-switch-row"><span>Command line switches</span>${cmdExtra}</div>
      ${DE.cmdOn ? `<textarea class="inp mono" data-d="cmd_switches" rows="2" placeholder="--flag-a --flag-b &quot;value with spaces&quot;" spellcheck="false" style="font-size:11.5px">${esc(d.cmd_switches)}</textarea>` : ""}
      <div class="de-switch-row"><span>Hide profile name in browser</span><label class="sw"><input type="checkbox" data-dbool="hide_profile_name" ${d.hide_profile_name ? "checked" : ""}><i></i></label></div>
      ${deRow("Video stream & cookie spoofing", deSeg("video_cookie_spoofing", [["off", "Off"], ["on", "On"], ["default", "Default"]]) + `<small style="color:var(--faint);font-size:11.5px">Stored setting. Rustyfox Anty does not ship a virtual-camera stream or a separate cookie-spoofing codec.</small>`)}
      ${deRow("Substitute BP name and icon", deSeg("substitute_bp", [["off", "Off"], ["on", "On"], ["default", "Default"]]) + `<small style="color:var(--faint);font-size:11.5px">Stored setting. The browser is always launched as genuine Chrome, so there is no branded build to substitute.</small>`)}
    </div></details>
    <details class="sec" open><summary>2FA authenticator (TOTP)</summary><div class="body">
      <div class="field"><label for="de-totp">Secret or otpauth:// URI</label><input id="de-totp" class="inp" data-totp="1" value="${esc(DE.totp)}" placeholder="leave empty for none" autocomplete="off"></div>
      <small style="color:var(--faint);font-size:11.5px">${esc(totpHint)}</small>
    </div></details>
    <details class="sec" open><summary>Notes</summary><div class="body">
      <textarea class="inp" data-b="note" rows="4" placeholder="login, 2FA backup codes…">${esc(b.note)}</textarea>
      <div class="de-note-dots"><span>Note color:</span>${dots.map(c => `<button type="button" class="de-dot ${c} ${d.note_color === c ? "on" : ""}" data-act="notecolor" data-val="${c}" title="${c}" aria-label="Note color ${c}"></button>`).join("")}</div>
    </div></details>`;
}

function deRender(keepScroll) {
  const main = $("de-main"); const sc = main.scrollTop;
  $("de-title").textContent = DE.isNew ? "New profile" : `Edit profile ${DE.base.name || DE.id}`;
  $("de-tab-general").classList.toggle("on", DE.tab === "general"); $("de-tab-general").setAttribute("aria-selected", String(DE.tab === "general"));
  $("de-tab-advanced").classList.toggle("on", DE.tab === "advanced"); $("de-tab-advanced").setAttribute("aria-selected", String(DE.tab === "advanced"));
  main.innerHTML = DE.tab === "general" ? deGeneralHtml() : deAdvancedHtml();
  main.scrollTop = keepScroll ? sc : 0;
  deUpdateSummary();
}
function deUpdateSummary() {
  const d = DE.d, b = DE.base;
  const glMode = d.webgl_info;
  const cap = (s) => String(s || "").charAt(0).toUpperCase() + String(s || "").slice(1);
  const proxyText = () => {
    if (DE.proxyMode === "none") return "No proxy";
    if (DE.proxyMode === "saved") { const x = S.proxies.find(y => y.id === DE.proxyId); return x ? `${x.scheme || "http"}://${x.host}:${x.port}` : "Select a saved proxy"; }
    if (DE.proxyInput) return DE.proxyInput.replace(/^([a-z0-9+.-]+:\/\/)?([^@/]+)@/i, "$1***@");
    return DE.origHasInline ? "Inline proxy (set)" : "New proxy — not set";
  };
  const glHtml = glMode === "manual" ? `${esc(DE.vendor)}<br>${esc(DE.renderer)}` : esc(glMode === "real" ? "Real" : "Auto");
  const tz = d.timezone_mode === "manual" || !DE.isNew ? (b.timezone || "—") : "Auto";
  const lang = d.language_mode === "manual" ? (b.language || "—") : (DE.isNew ? "Auto" : (b.language || "Auto"));
  const uaText = d.ua_mode === "manual" ? (d.ua || "—") : ((DE_AGENT_UA || "Auto") + " (engine)");
  const cpu = d.cpu_mode === "manual" ? `${b.hw} cores` : (d.cpu_mode === "real" ? "Real" : (DE.isNew ? "Auto" : `${b.hw} cores`));
  const mem = d.memory_mode === "manual" ? `${b.mem} GB` : (d.memory_mode === "real" ? "Real" : (DE.isNew ? "Auto" : `${b.mem} GB`));
  const scr = d.screen_mode === "manual" ? b.screen : (d.screen_mode === "real" ? "Real" : (DE.isNew ? "Auto" : b.screen));
  const audio = d.audio === "noise" ? "Noise" : "Real";
  const rows = [
    ["ID", DE.isNew ? "NEW" : DE.id],
    ["Name", b.name || "—"], ["Status", "READY"], ["Tags", b.tags || "—"],
    ["Platform", d.os === "win10" ? "Windows 10" : "Windows 11"],
    ["UserAgent", uaText],
    ["OS", d.os === "win10" ? "Windows 10" : "Windows 11"],
    ["Proxy", proxyText(), true],
    ["WebRTC", d.webrtc === "disable_udp" ? "Disable UDP" : cap(d.webrtc)], ["Canvas", cap(d.canvas)], ["WebGL", cap(d.webgl)], ["WebGL Info", glMode === "manual" ? "" : cap(glMode)],
    ["WebGPU", d.webgpu ? "Real" : "Off"], ["Client Rects", cap(d.client_rects)],
    ["Timezone", tz], ["Language", lang], ["Geolocation", d.geolocation_mode === "manual" ? `${d.latitude ?? "?"}, ${d.longitude ?? "?"}` : "Auto"],
    ["CPU", cpu], ["CPU Architecture", "x86-64"], ["Memory", mem],
    ["MAC address", d.mac_mode === "manual" ? (d.mac_address || "—") : "Off"],
    ["Device name", d.device_mode === "manual" ? (d.device_name || "—") : "Off"],
    ["Fonts", d.fonts_mode === "manual" ? `${b.fonts.length} fonts` : "Auto"], ["Audio", audio], ["Screen", scr],
    ["Media devices", d.media_mode === "manual" ? `${d.audio_inputs}/${d.audio_outputs}/${d.video_inputs}` : "Real"],
    ["Do not track", d.do_not_track ? "On" : "Off"],
    ["Ports", d.ports_mode === "protect" ? (d.protected_ports || "Protect") : "Real", true],
  ];
  $("de-summary").innerHTML = rows.map(([k, v]) => {
    let html = esc(v);
    if (k === "WebGL Info") html = glHtml;
    return `<dt>${esc(k)}</dt><dd${k === "UserAgent" ? ' class="de-ua"' : ""}>${html}</dd>`;
  }).join("");
}
function deOpen(id) {
  if (id && !deInitialEdit(id)) return;
  if (!id) deInitialNew();
  DE.cmdOn = !!String(DE.d.cmd_switches || "").trim();
  rememberFocus(); $("dmodal").classList.add("on"); $("scrim").classList.add("on");
  deRender(false);
  setTimeout(() => { try { const el = $("de-name") || $("de-main").querySelector("input,select,textarea,button"); if (el) el.focus({ preventScroll: true }); } catch {} }, 60);
}
function deClose() {
  const had = $("dmodal").classList.contains("on");
  $("dmodal").classList.remove("on"); if (!anyModalOpen()) $("scrim").classList.remove("on");
  if (had && !anyModalOpen()) restoreFocus();
}
function deRandomFingerprint() {
  const { tz, devices } = presets(); const dev = randPick(devices); const [vendor, renderer] = String(dev.webgl || "|").split("|");
  DE.base.screen = String(dev.screen); DE.base.hw = String(dev.hw); DE.base.mem = String(dev.mem); DE.vendor = vendor || DE.vendor; DE.renderer = renderer || DE.renderer;
  DE.d.screen_mode = "manual"; DE.d.cpu_mode = "manual"; DE.d.memory_mode = "manual"; DE.d.webgl_info = "manual";
  const t = randPick(tz); DE.base.timezone = t.tz; DE.base.language = t.language; DE.d.timezone_mode = "manual"; DE.d.language_mode = "auto";
  DE.d.webrtc = "altered"; DE.d.ua_mode = "auto"; DE.d.geolocation_mode = "auto";
  DE.d.canvas = Math.random() < 0.5 ? "noise" : "real"; DE.d.webgl = Math.random() < 0.5 ? "noise" : "real"; DE.d.audio = Math.random() < 0.5 ? "noise" : "real"; DE.d.client_rects = Math.random() < 0.25 ? "noise" : "real";
  DE.d.webgpu = Math.random() < 0.9;
  if (DE.tab !== "advanced") DE.tab = "advanced";
  deRender(false); toast("Fingerprint randomised");
}
async function deSave() {
  const d = JSON.parse(JSON.stringify(DE.d)); delete d.cookies_set;
  d.latitude = d.latitude === null || d.latitude === undefined || d.latitude === "" ? null : Number(d.latitude);
  d.longitude = d.longitude === null || d.longitude === undefined || d.longitude === "" ? null : Number(d.longitude);
  for (const k of ["audio_inputs", "audio_outputs", "video_inputs"]) d[k] = Math.max(0, Math.min(16, parseInt(d[k], 10) || 0));
  d.webgpu = d.webgpu === true || d.webgpu === "true";
  if (!DE.cmdOn) d.cmd_switches = "";
  const b = DE.base; const name = String(b.name || "").trim();
  if (!name) { toast("Name is required", true); if (DE.tab !== "general") { DE.tab = "general"; deRender(false); } $("de-name")?.focus(); return; }
  const needUrl = DE.proxyMode === "new" && !DE.proxyInput.trim() && (DE.isNew || !DE.origHasInline);
  if (needUrl || (DE.proxyMode === "saved" && !DE.proxyId)) { toast(DE.proxyMode === "saved" ? "Select a saved proxy or choose No proxy" : "Enter a proxy URL or choose No proxy", true); if (DE.tab !== "general") { DE.tab = "general"; deRender(false); } return; }
  if (d.geolocation_mode === "manual" && (d.latitude === null || d.longitude === null || Number.isNaN(d.latitude) || Number.isNaN(d.longitude))) { toast("Manual geolocation needs latitude and longitude", true); if (DE.tab !== "advanced") { DE.tab = "advanced"; deRender(false); } return; }
  if (d.ua_mode === "manual" && !String(d.ua || "").trim()) { toast("Manual User-Agent cannot be empty", true); if (DE.tab !== "advanced") { DE.tab = "advanced"; deRender(false); } return; }
  const urls = DE.urls.map(u => String(u).trim()).filter(Boolean);
  const cookieText = DE.cookiesText.trim();
  const btn = $("de-save"); btn.disabled = true;
  try {
    if (DE.isNew) {
      const overrides = {};
      if (d.screen_mode === "manual") overrides.screen = b.screen.trim();
      if (d.cpu_mode === "manual") overrides.hw = String(b.hw).trim();
      if (d.memory_mode === "manual") overrides.mem = String(b.mem).trim();
      if (d.webgl_info === "manual") overrides.webgl = `${DE.vendor}|${DE.renderer}`;
      if (d.timezone_mode === "manual") overrides.timezone = b.timezone.trim();
      if (d.language_mode === "manual") overrides.language = b.language.trim();
      if (d.fonts_mode === "manual") overrides.fonts = (b.fonts || []).join(",");
      if (DE.totp.trim()) overrides.totp = DE.totp.trim();
      if (urls.length > 1) overrides.extra_urls = urls.slice(1).join("\n");
      let proxyId = null;
      if (DE.proxyMode === "saved" && DE.proxyId) proxyId = DE.proxyId;
      else if (DE.proxyMode === "new" && DE.proxyInput.trim()) overrides.proxy = DE.proxyInput.trim();
      d.cookies = cookieText;
      const p = await invoke("create_profile", { name, group: b.group || "", tags: b.tags || "", note: b.note || "", proxyId, startUrl: urls[0] || "about:blank", templateId: null, overrides, dolphin: d });
      deClose(); await load(); openDrawer(p.id); toast("Profile created");
      return;
    }
    const pairs = [["name", name], ["group", b.group || ""], ["tags", b.tags || ""], ["note", b.note || ""], ["start_url", urls[0] || "about:blank"], ["extra_urls", urls.slice(1).join("\n")]];
    if (d.timezone_mode === "manual") pairs.push(["timezone", b.timezone.trim()]); else if (DE.origTzMode === "manual") pairs.push(["timezone", "auto"]);
    if (d.language_mode === "manual") pairs.push(["language", b.language.trim()]); else if (DE.origLangMode === "manual") pairs.push(["language", "auto"]);
    if (d.screen_mode === "manual") pairs.push(["screen", b.screen.trim()]);
    if (d.cpu_mode === "manual") pairs.push(["hw", String(b.hw).trim()]);
    if (d.memory_mode === "manual") pairs.push(["mem", String(b.mem).trim()]);
    if (d.webgl_info === "manual") pairs.push(["webgl", `${DE.vendor}|${DE.renderer}`]);
    if (d.fonts_mode === "manual") pairs.push(["fonts", (b.fonts || []).join(",")]);
    if (DE.totp.trim()) pairs.push(["totp", DE.totp.trim()]);
    if (DE.proxyMode === "none") pairs.push(["proxy_id", "none"]);
    else if (DE.proxyMode === "saved" && DE.proxyId) pairs.push(["proxy_id", DE.proxyId]);
    else if (DE.proxyMode === "new" && DE.proxyInput.trim()) pairs.push(["proxy", DE.proxyInput.trim()]);
    // Only an explicit non-empty jar replaces the stored one; empty keeps it.
    if (cookieText) d.cookies = cookieText; else delete d.cookies;
    await invoke("save_dolphin", { id: DE.id, d, pairs });
    deClose(); await load(); renderDrawer(); setTab(S.tab || "overview"); toast("Saved");
  } catch (e) { toast(String(e), true); }
  finally { btn.disabled = false; }
}
async function deCopyProxy() {
  const x = S.proxies.find(y => y.id === DE.proxyId); if (!x) return;
  const text = `${x.scheme || "http"}://${x.host}:${x.port}`;
  try { await navigator.clipboard.writeText(text); toast("Proxy copied"); } catch { toast(text); }
}
/* ---------- editor events ---------- */
$("de-tab-general").onclick = () => { DE.tab = "general"; deRender(false); };
$("de-tab-advanced").onclick = () => { DE.tab = "advanced"; deRender(false); };
$("de-close").onclick = deClose; $("de-cancel").onclick = deClose; $("de-save").onclick = deSave; $("de-randomfp").onclick = deRandomFingerprint;
$("de-main").addEventListener("input", (e) => {
  const t = e.target;
  if (t.dataset.b !== undefined) { const k = t.dataset.b; if (k === "fonts") DE.base.fonts = deSplitFonts(t.value); else DE.base[k] = t.value; if (k === "name") $("de-title").textContent = DE.isNew ? "New profile" : `Edit profile ${t.value || DE.id}`; }
  else if (t.dataset.d !== undefined) { DE.d[t.dataset.d] = t.value; }
  else if (t.dataset.num !== undefined) { const v = t.value.trim(); DE.d[t.dataset.num] = v === "" ? null : Number(v); }
  else if (t.dataset.url !== undefined) { DE.urls[+t.dataset.url] = t.value; }
  else if (t.dataset.cookies !== undefined) { DE.cookiesText = t.value; }
  else if (t.dataset.totp !== undefined) { DE.totp = t.value; }
  deUpdateSummary();
});
$("de-main").addEventListener("change", (e) => {
  const t = e.target;
  if (t.id === "de-proxy-select") { DE.proxyId = t.value; deRender(true); return; }
  if (t.id === "de-gl-vendor") { DE.vendor = t.value; deUpdateSummary(); return; }
  if (t.id === "de-gl-renderer") { DE.renderer = t.value; deUpdateSummary(); return; }
  if (t.id === "de-cmd-toggle") { DE.cmdOn = t.checked; if (!DE.cmdOn) DE.d.cmd_switches = ""; deRender(true); return; }
  if (t.dataset.dbool !== undefined) { DE.d[t.dataset.dbool] = t.checked; deUpdateSummary(); }
});
$("de-main").addEventListener("input", (e) => { if (e.target.id === "de-proxy-input") { DE.proxyInput = e.target.value; deUpdateSummary(); } });
$("de-main").addEventListener("click", (e) => {
  const b = e.target.closest("button"); if (!b) return;
  if (b.dataset.proxy !== undefined) { DE.proxyMode = b.dataset.proxy; if (DE.proxyMode === "saved" && !DE.proxyId) DE.proxyId = (S.proxies[0] && S.proxies[0].id) || ""; deRender(true); return; }
  if (b.dataset.seg !== undefined) {
    const f = b.dataset.seg, v = b.dataset.val; DE.d[f] = (f === "webgpu") ? (v === "true") : v;
    if (f === "ua_mode" && v === "manual" && !DE.d.ua) DE.d.ua = DE_AGENT_UA || deEngineUa();
    if (f === "ports_mode" && v === "protect" && !DE.d.protected_ports) DE.d.protected_ports = DE_DEFAULT_PORTS;
    if (f === "fonts_mode" && v === "manual" && !(DE.base.fonts || []).length) DE.base.fonts = deSplitFonts(DE_DEFAULT_FONTS);
    if (f === "webgl_info") DE.glTouched = true;
    deRender(true); return;
  }
  if (b.dataset.numd !== undefined) { DE.d[b.dataset.numd] = Number(b.dataset.val); deRender(true); return; }
  if (b.dataset.chip !== undefined) { const k = b.dataset.chip; DE.base[k] = b.dataset.val; document.querySelectorAll(`[data-chip="${k}"]`).forEach(x => x.classList.toggle("on", x.dataset.val === b.dataset.val)); deUpdateSummary(); return; }
  const act = b.dataset.act; if (!act) return;
  if (act === "addurl") { DE.urls.push(""); deRender(true); const ins = $("de-main").querySelectorAll("[data-url]"); if (ins.length) ins[ins.length - 1].focus(); }
  else if (act === "rmurl") { DE.urls.splice(+b.dataset.val, 1); deRender(true); }
  else if (act === "manageproxy") { deClose(); closeDrawer(); go("proxies"); }
  else if (act === "copyproxy") deCopyProxy();
  else if (act === "notecolor") { DE.d.note_color = b.dataset.val; document.querySelectorAll(".de-dot").forEach(x => x.classList.toggle("on", x.dataset.val === b.dataset.val)); }
  else if (act === "classic") { deClose(); openModal(); }
});
// Paste / drop a cookie file straight into the editor textarea.
for (const ev of ["dragover", "drop"]) $("de-main").addEventListener(ev, (e) => { if (e.target.id === "de-cookies") { e.preventDefault(); if (ev === "drop" && e.dataTransfer.files && e.dataTransfer.files[0]) { const f = e.dataTransfer.files[0]; f.text().then(txt => { DE.cookiesText = txt; const ta = $("de-cookies"); if (ta) ta.value = txt; }).catch(err => toast(String(err), true)); } } });
