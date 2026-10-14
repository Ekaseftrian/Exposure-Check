const ui = Object.fromEntries([
  "profileList","packList","newProfile","newPack","profileEditor","packEditor","profileTitle","profileForm","profileId","profileName","profileRoots","profileIncludes","profileExcludes","profileOrigins","profileSubdomains","profileMaxSubdomains","profileBudget","profileUaMode","profileCustomUa","profileEnabled","deleteProfile","packTitle","packJson","savePack","deletePack","storagePercent","storageBar","storageUsage","storageDetails","cleanupStorage","status"
].map((id) => [id, document.getElementById(id)]));

let profiles = [];
let packs = [];
let selectedProfileId = "";
let selectedPackId = "";
let statusTimer;

const EXAMPLE_PACK = {
  name: "Recon checkpoints",
  enabled: true,
  checks: [
    { id: "health-json", path: "/health", title: "Public health endpoint", severity: "info", matchType: "jsonKeys", pattern: ["status"] },
    { id: "debug-header", path: "/debug", title: "Debug response marker", severity: "medium", matchType: "contains", pattern: "stack trace" },
    { id: "admin-status", path: "/admin", title: "Admin route responds", severity: "low", matchType: "status", pattern: [200, 401, 403] }
  ]
};

init();

async function init() {
  const response = await chrome.runtime.sendMessage({ type: "get-settings" });
  if (!response?.ok) return showStatus(response?.error || "Failed to load settings.", true);
  profiles = response.profiles || [];
  packs = response.packs || [];
  renderLists();
  profiles.length ? selectProfile(profiles[0].id) : newProfile();
  await refreshStorageStats();
}

async function refreshStorageStats() {
  const response = await chrome.runtime.sendMessage({ type: "get-storage-stats" });
  if (!response?.ok) return;
  const quota = Math.max(1, response.quota || response.softLimit);
  const percent = Math.min(100, Math.round((response.bytes / quota) * 100));
  ui.storagePercent.textContent = `${percent}%`;
  ui.storageBar.style.width = `${percent}%`;
  ui.storageBar.className = percent >= 90 ? "danger-meter" : percent >= 70 ? "warning" : "";
  ui.storageUsage.textContent = `${formatBytes(response.bytes)} used · ${formatBytes(quota)} cleanup target`;
  ui.storageDetails.textContent = `${response.endpointCount} endpoints across ${response.endpointScopes} scopes · ${response.cacheOrigins} cached origins`;
}

function formatBytes(bytes) {
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  return `${Math.ceil(bytes / 1024)} KB`;
}

ui.cleanupStorage.addEventListener("click", async () => {
  ui.cleanupStorage.disabled = true;
  const response = await chrome.runtime.sendMessage({ type: "cleanup-storage" });
  ui.cleanupStorage.disabled = false;
  if (!response?.ok) return showStatus(response?.error || "Storage cleanup failed.", true);
  await refreshStorageStats();
  showStatus(`Cleanup complete. Removed ${response.removedKeys || 0} old storage entries.`);
});

function renderLists() {
  ui.profileList.replaceChildren(...profiles.map((profile) => listButton(profile.id, profile.name, `${profile.roots.join(", ")} · ${profile.enabled ? "enabled" : "disabled"}`, selectedProfileId, () => selectProfile(profile.id))));
  if (!profiles.length) ui.profileList.append(emptyItem("No scope profiles yet."));
  ui.packList.replaceChildren(...packs.map((pack) => listButton(pack.id, pack.name, `${pack.checks.length} checks · ${pack.enabled ? "enabled" : "disabled"}`, selectedPackId, () => selectPack(pack.id))));
  if (!packs.length) ui.packList.append(emptyItem("No custom packs yet."));
}

function listButton(id, title, subtitle, selected, onClick) {
  const button = document.createElement("button");
  button.type = "button"; button.className = `item-button${id === selected ? " active" : ""}`;
  const strong = document.createElement("strong"); strong.textContent = title;
  const span = document.createElement("span"); span.textContent = subtitle;
  button.append(strong, span); button.addEventListener("click", onClick); return button;
}

function emptyItem(text) { const item = document.createElement("p"); item.className = "notice"; item.textContent = text; return item; }
function lines(value) { return String(value || "").split(/[\r\n,]+/).map((item) => item.trim()).filter(Boolean); }

function newProfile() {
  selectedProfileId = ""; selectedPackId = ""; ui.profileEditor.hidden = false; ui.packEditor.hidden = true;
  ui.profileForm.reset(); ui.profileId.value = ""; ui.profileEnabled.checked = true; ui.profileSubdomains.checked = true;
  ui.profileMaxSubdomains.value = 5; ui.profileBudget.value = 200; ui.profileUaMode.value = "default"; ui.profileCustomUa.disabled = true;
  ui.profileTitle.textContent = "New scope profile"; ui.deleteProfile.disabled = true; renderLists();
}

function selectProfile(id) {
  const profile = profiles.find((entry) => entry.id === id); if (!profile) return;
  selectedProfileId = id; selectedPackId = ""; ui.profileEditor.hidden = false; ui.packEditor.hidden = true;
  ui.profileId.value = profile.id; ui.profileName.value = profile.name; ui.profileRoots.value = profile.roots.join("\n");
  ui.profileIncludes.value = profile.includeHosts.join("\n"); ui.profileExcludes.value = profile.excludeHosts.join("\n"); ui.profileOrigins.value = profile.manualOrigins.join("\n");
  ui.profileSubdomains.checked = profile.scanSubdomains; ui.profileMaxSubdomains.value = profile.maxSubdomains; ui.profileBudget.value = profile.requestBudget;
  ui.profileUaMode.value = profile.userAgentMode; ui.profileCustomUa.value = profile.customUserAgent || ""; ui.profileCustomUa.disabled = profile.userAgentMode !== "custom";
  ui.profileEnabled.checked = profile.enabled; ui.profileTitle.textContent = profile.name; ui.deleteProfile.disabled = false; renderLists();
}

ui.profileForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const profile = {
    id: ui.profileId.value, name: ui.profileName.value, enabled: ui.profileEnabled.checked,
    roots: lines(ui.profileRoots.value), includeHosts: lines(ui.profileIncludes.value), excludeHosts: lines(ui.profileExcludes.value), manualOrigins: lines(ui.profileOrigins.value),
    scanSubdomains: ui.profileSubdomains.checked, maxSubdomains: Number(ui.profileMaxSubdomains.value), requestBudget: Number(ui.profileBudget.value),
    userAgentMode: ui.profileUaMode.value, customUserAgent: ui.profileCustomUa.value
  };
  const response = await chrome.runtime.sendMessage({ type: "save-profile", profile });
  if (!response?.ok) return showStatus(response?.error || "Failed to save profile.", true);
  profiles = response.profiles; selectedProfileId = profiles.find((entry) => entry.id === profile.id)?.id || profiles.at(-1)?.id || "";
  renderLists(); selectProfile(selectedProfileId); showStatus("Scope profile saved and User-Agent rules synchronized.");
});

ui.profileUaMode.addEventListener("change", () => { ui.profileCustomUa.disabled = ui.profileUaMode.value !== "custom"; });
ui.newProfile.addEventListener("click", newProfile);
ui.deleteProfile.addEventListener("click", async () => {
  if (!selectedProfileId || !confirm("Delete this scope profile and its User-Agent rule?")) return;
  const response = await chrome.runtime.sendMessage({ type: "delete-profile", profileId: selectedProfileId });
  if (!response?.ok) return showStatus(response?.error || "Failed to delete profile.", true);
  profiles = response.profiles; selectedProfileId = ""; renderLists(); profiles.length ? selectProfile(profiles[0].id) : newProfile(); showStatus("Scope profile deleted.");
});

function newPack() {
  selectedPackId = ""; selectedProfileId = ""; ui.profileEditor.hidden = true; ui.packEditor.hidden = false;
  ui.packTitle.textContent = "New custom pack"; ui.packJson.value = JSON.stringify(EXAMPLE_PACK, null, 2); ui.deletePack.disabled = true; renderLists();
}

function selectPack(id) {
  const pack = packs.find((entry) => entry.id === id); if (!pack) return;
  selectedPackId = id; selectedProfileId = ""; ui.profileEditor.hidden = true; ui.packEditor.hidden = false;
  ui.packTitle.textContent = pack.name; ui.packJson.value = JSON.stringify(pack, null, 2); ui.deletePack.disabled = false; renderLists();
}

ui.newPack.addEventListener("click", newPack);
ui.savePack.addEventListener("click", async () => {
  let pack; try { pack = JSON.parse(ui.packJson.value); } catch { return showStatus("Pack JSON is invalid.", true); }
  if (selectedPackId) pack.id = selectedPackId;
  const response = await chrome.runtime.sendMessage({ type: "save-custom-pack", pack });
  if (!response?.ok) return showStatus(response?.error || "Failed to save pack.", true);
  packs = response.packs; selectedPackId = packs.find((entry) => entry.id === pack.id)?.id || packs.at(-1)?.id || "";
  renderLists(); selectPack(selectedPackId); showStatus("Custom pack validated and saved.");
});
ui.deletePack.addEventListener("click", async () => {
  if (!selectedPackId || !confirm("Delete this custom check pack?")) return;
  const response = await chrome.runtime.sendMessage({ type: "delete-custom-pack", packId: selectedPackId });
  if (!response?.ok) return showStatus(response?.error || "Failed to delete pack.", true);
  packs = response.packs; selectedPackId = ""; renderLists(); packs.length ? selectPack(packs[0].id) : newPack(); showStatus("Custom pack deleted.");
});

function showStatus(message, error = false) {
  clearTimeout(statusTimer); ui.status.textContent = message; ui.status.className = `status${error ? " error" : ""}`; ui.status.hidden = false;
  statusTimer = setTimeout(() => { ui.status.hidden = true; }, 5000);
}
