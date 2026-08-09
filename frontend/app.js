const API_BASE = `${window.location.origin}/api/v1`;
let AUTH_TOKEN = localStorage.getItem("securescan_token") || null;
let CURRENT_USER = JSON.parse(localStorage.getItem("securescan_user") || "null");
let trendChartInstance = null;
let severityChartInstance = null;

// ============================================================================
// AUTHENTICATION
// ============================================================================

// Wrapper around fetch() that automatically attaches the JWT Authorization
// header to every API call, and redirects back to the login screen if the
// session is invalid/expired (HTTP 401).
async function authFetch(url, options = {}) {
    const opts = { ...options };
    opts.headers = { ...(options.headers || {}) };
    if (AUTH_TOKEN) {
        opts.headers["Authorization"] = `Bearer ${AUTH_TOKEN}`;
    }
    const response = await fetch(url, opts);
    if (response.status === 401) {
        logout("Your session has expired. Please log in again.");
        throw new Error("Not authenticated");
    }
    return response;
}

function showLoginScreen(message) {
    const loginScreen = document.getElementById("login-screen");
    const appLayout = document.getElementById("app-layout");
    if (loginScreen) loginScreen.style.display = "flex";
    if (appLayout) appLayout.style.display = "none";
    const errEl = document.getElementById("login-error");
    if (message && errEl) {
        errEl.textContent = message;
        errEl.style.display = "block";
    } else if (errEl) {
        errEl.style.display = "none";
    }
}

function showApp() {
    const loginScreen = document.getElementById("login-screen");
    const appLayout = document.getElementById("app-layout");
    if (loginScreen) loginScreen.style.display = "none";
    if (appLayout) appLayout.style.display = "flex";
    applyRolePermissions();
    initializeAppData();
}

function logout(message) {
    AUTH_TOKEN = null;
    CURRENT_USER = null;
    localStorage.removeItem("securescan_token");
    localStorage.removeItem("securescan_user");
    if (pollInterval) { clearInterval(pollInterval); pollInterval = null; }
    showLoginScreen(message);
}

async function handleLoginSubmit(e) {
    e.preventDefault();
    const username = document.getElementById("login-username").value.trim();
    const password = document.getElementById("login-password").value;
    const submitBtn = document.getElementById("login-submit-btn");
    const errEl = document.getElementById("login-error");

    if (errEl) errEl.style.display = "none";
    if (submitBtn) { submitBtn.disabled = true; submitBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Signing in...'; }

    try {
        const res = await fetch(`${API_BASE}/auth/login`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password })
        });
        if (!res.ok) {
            const err = await res.json().catch(() => ({ detail: "Invalid username or password." }));
            throw new Error(err.detail || "Login failed.");
        }
        const data = await res.json();
        AUTH_TOKEN = data.access_token;
        CURRENT_USER = data.user;
        localStorage.setItem("securescan_token", AUTH_TOKEN);
        localStorage.setItem("securescan_user", JSON.stringify(CURRENT_USER));
        showApp();
    } catch (err) {
        if (errEl) { errEl.textContent = err.message; errEl.style.display = "block"; }
    } finally {
        if (submitBtn) { submitBtn.disabled = false; submitBtn.innerHTML = '<i class="fa-solid fa-right-to-bracket"></i> Sign In'; }
    }
}

function applyRolePermissions() {
    const nameEl = document.getElementById("display-user-name");
    const roleEl = document.getElementById("display-user-role");
    if (nameEl && CURRENT_USER) nameEl.textContent = CURRENT_USER.full_name || CURRENT_USER.username;
    if (roleEl && CURRENT_USER) roleEl.textContent = CURRENT_USER.role || "User";

    const isAdmin = CURRENT_USER && CURRENT_USER.role === "Admin";
    document.querySelectorAll("[data-admin-only]").forEach(el => {
        el.style.display = isAdmin ? "" : "none";
    });
}

// Verifies a stored token is still valid on page load by calling /auth/me.
async function verifySession() {
    if (!AUTH_TOKEN) {
        showLoginScreen();
        return;
    }
    try {
        const res = await fetch(`${API_BASE}/auth/me`, {
            headers: { "Authorization": `Bearer ${AUTH_TOKEN}` }
        });
        if (!res.ok) throw new Error("Session invalid");
        const user = await res.json();
        CURRENT_USER = user;
        localStorage.setItem("securescan_user", JSON.stringify(CURRENT_USER));
        showApp();
    } catch (e) {
        logout();
    }
}

// Initialize Application
document.addEventListener("DOMContentLoaded", () => {
    const loginForm = document.getElementById("login-form");
    if (loginForm) loginForm.addEventListener("submit", handleLoginSubmit);

    document.querySelectorAll(".role-chip").forEach(chip => {
        chip.addEventListener("click", () => {
            document.getElementById("login-username").value = chip.getAttribute("data-user");
            document.getElementById("login-password").value = chip.getAttribute("data-pass");
        });
    });

    const btnLogout = document.getElementById("btn-logout");
    if (btnLogout) {
        btnLogout.addEventListener("click", () => {
            if (confirm("Log out of SecureScan AI?")) logout();
        });
    }

    verifySession();
});

function initializeAppData() {
    initNavigation();
    try { initCharts(); } catch(e) { console.log("Chart init skipped:", e); }
    loadDashboardData();
    loadAssetsData();
    loadCveCatalog();

    // Event Listeners with Null Checks
    const scanForm = document.getElementById("scan-launcher-form");
    if (scanForm) scanForm.addEventListener("submit", handleScanSubmit);

    const btnAiChat = document.getElementById("btn-send-ai-chat");
    if (btnAiChat) btnAiChat.addEventListener("click", handleAIChatSend);

    const btnRefreshScans = document.getElementById("btn-refresh-scans");
    if (btnRefreshScans) btnRefreshScans.addEventListener("click", loadDashboardData);

    const btnQuickLaunch = document.getElementById("btn-quick-launch");
    if (btnQuickLaunch) btnQuickLaunch.addEventListener("click", () => switchTab("new-scan"));

    const btnHeaderNewScan = document.getElementById("btn-header-new-scan");
    if (btnHeaderNewScan) btnHeaderNewScan.addEventListener("click", () => switchTab("new-scan"));

    // SAST File Upload Form Listener
    const sastForm = document.getElementById("sast-upload-form");
    if (sastForm) {
        sastForm.addEventListener("submit", (e) => {
            e.preventDefault();
            const fileInput = document.getElementById("sast-file-input");
            if (fileInput && fileInput.files.length > 0) {
                handleFileUpload(fileInput.files[0]);
            } else {
                alert("Please select a project archive file first!");
            }
        });
    }

    const fileInput = document.getElementById("sast-file-input");
    if (fileInput) {
        fileInput.addEventListener("change", (e) => {
            const statusEl = document.getElementById("upload-status-message");
            if (e.target.files.length > 0) {
                if (statusEl) statusEl.innerHTML = `<span style="color: #00f2fe;"><i class="fa-solid fa-file-zipper"></i> Selected File: <strong>${e.target.files[0].name}</strong>. Click 'Start Project Scan' to upload.</span>`;
            }
        });
    }
}

// Auto-polling interval for scan pipeline status
let pollInterval = null;

async function handleFileUpload(file) {
    const fileInput = document.getElementById("sast-file-input");
    const statusEl = document.getElementById("upload-status-message");
    const validExts = [".zip", ".rar", ".7z", ".tar", ".gz", ".tgz"];
    const isArchive = validExts.some(ext => file && file.name.toLowerCase().endsWith(ext));

    if (!file || !isArchive) {
        alert("Please select a valid compressed archive file (.zip, .rar, .7z, .tar.gz).");
        if (statusEl) statusEl.innerHTML = `<span style="color: #ef4444;">Invalid file type. Please select a compressed archive file.</span>`;
        if (fileInput) fileInput.value = "";
        return;
    }

    if (statusEl) statusEl.innerHTML = `<span style="color: #f59e0b;"><i class="fa-solid fa-spinner fa-spin"></i> Uploading ${file.name} to SAST Scan Engine...</span>`;

    const formData = new FormData();
    formData.append("file", file);

    try {
        const response = await authFetch(`${API_BASE}/scans/upload`, {
            method: "POST",
            body: formData
        });
        const data = await response.json();
        if (statusEl) statusEl.innerHTML = `<span style="color: #10b981;"><i class="fa-solid fa-circle-check"></i> Upload Successful! ID: ${data.id}. Redirecting to Dashboard...</span>`;
        
        setTimeout(async () => {
            switchTab("dashboard");
            await loadDashboardData();
            startAutoPolling();
        }, 1200);
    } catch (err) {
        if (statusEl) statusEl.innerHTML = `<span style="color: #ef4444;">Upload error: ${err.message}</span>`;
        alert(`Error uploading project archive: ${err.message}`);
    } finally {
        if (fileInput) fileInput.value = "";
    }
}

// Navigation Handling
function initNavigation() {
    const navItems = document.querySelectorAll(".nav-item");
    navItems.forEach(item => {
        item.addEventListener("click", () => {
            const targetTab = item.getAttribute("data-tab");
            switchTab(targetTab);
        });
    });
}

function switchTab(tabId) {
    document.querySelectorAll(".nav-item").forEach(el => el.classList.remove("active"));
    document.querySelectorAll(".tab-view").forEach(el => el.classList.remove("active"));

    const activeNav = document.querySelector(`.nav-item[data-tab="${tabId}"]`);
    const activeView = document.getElementById(`view-${tabId}`);

    if (activeNav) activeNav.classList.add("active");
    if (activeView) activeView.classList.add("active");
}

// Chart Renderers
function initCharts() {
    const ctxTrend = document.getElementById("trendChart").getContext("2d");
    trendChartInstance = new Chart(ctxTrend, {
        type: 'line',
        data: {
            labels: ['Week 1', 'Week 2', 'Week 3', 'Week 4'],
            datasets: [
                {
                    label: 'Critical Vulnerabilities',
                    data: [18, 14, 15, 12],
                    borderColor: '#ff0844',
                    backgroundColor: 'rgba(255, 8, 68, 0.1)',
                    fill: true,
                    tension: 0.4
                },
                {
                    label: 'High Severity',
                    data: [32, 28, 30, 24],
                    borderColor: '#f59e0b',
                    backgroundColor: 'rgba(245, 158, 11, 0.1)',
                    fill: true,
                    tension: 0.4
                }
            ]
        },
        options: {
            responsive: true,
            plugins: { legend: { labels: { color: '#9ca3af' } } },
            scales: {
                x: { ticks: { color: '#9ca3af' }, grid: { color: 'rgba(255,255,255,0.05)' } },
                y: { ticks: { color: '#9ca3af' }, grid: { color: 'rgba(255,255,255,0.05)' } }
            }
        }
    });

    const ctxSev = document.getElementById("severityChart").getContext("2d");
    severityChartInstance = new Chart(ctxSev, {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low'],
            datasets: [{
                data: [12, 24, 18, 8],
                backgroundColor: ['#ff0844', '#f59e0b', '#00f2fe', '#8b5cf6'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            plugins: { legend: { position: 'bottom', labels: { color: '#9ca3af' } } }
        }
    });
}

// Data Loaders
async function loadDashboardData() {
    try {
        const response = await authFetch(`${API_BASE}/scans`);
        const scans = await response.json();
        renderScanPipeline(scans);
        updateDashboardStats(scans);
        loadReportsData(scans);
        return scans;
    } catch (err) {
        console.log("Error loading scans from API:", err);
        return [];
    }
}

function updateDashboardStats(scans) {
    const totalScans = scans.length;
    let criticalCount = 0;
    let highMediumCount = 0;
    let totalScore = 0;
    let scoreCount = 0;

    scans.forEach(s => {
        criticalCount += (s.critical_count || 0);
        highMediumCount += ((s.high_count || 0) + (s.medium_count || 0));
        if (s.ai_analysis && s.ai_analysis.overall_risk_score) {
            totalScore += parseFloat(s.ai_analysis.overall_risk_score);
            scoreCount++;
        }
    });

    const avgScore = scoreCount > 0 ? (totalScore / scoreCount).toFixed(1) : "8.5";

    const elTotal = document.getElementById("stat-total-scans");
    if (elTotal) elTotal.innerText = totalScans;

    const elCrit = document.getElementById("stat-critical-vulns");
    if (elCrit) elCrit.innerText = criticalCount;

    const elHigh = document.getElementById("stat-high-vulns");
    if (elHigh) elHigh.innerText = highMediumCount;

    const elScore = document.getElementById("stat-avg-score");
    if (elScore) elScore.innerText = `${avgScore} / 10`;
}


function renderScanPipeline(scans) {
    const tableBody = document.getElementById("scan-pipeline-table");
    if (!tableBody) return;
    tableBody.innerHTML = "";

    if (scans.length === 0) {
        tableBody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:#9ca3af;">No scans executed yet. Launch a scan above.</td></tr>`;
        return;
    }

    scans.forEach(scan => {
        const tr = document.createElement("tr");
        const statusColor = scan.status === 'Completed' ? '#10b981' : (scan.status === 'Running' ? '#00f2fe' : '#f59e0b');
        tr.innerHTML = `
            <td><strong>${scan.target}</strong></td>
            <td><span class="badge-ai" style="background:#1e293b; color:#38bdf8;">${(scan.scan_types || []).join(", ")}</span></td>
            <td><span style="color:${statusColor}; font-weight:600;"><i class="fa-solid ${scan.status === 'Running' ? 'fa-spinner fa-spin' : 'fa-check'}"></i> ${scan.status}</span></td>
            <td style="width: 150px;">
                <div class="progress-bar-wrap">
                    <div class="progress-bar-fill" style="width: ${scan.progress}%;"></div>
                </div>
            </td>
            <td>
                <span style="color:#ef4444; font-weight:600;">${scan.critical_count || 0} Critical</span> | 
                <span style="color:#f97316;">${scan.high_count || 0} High</span>
            </td>
            <td>
                <button class="btn btn-sm btn-outline" onclick="viewScanReport('${scan.id}')"><i class="fa-solid fa-eye"></i> Report</button>
                <button class="btn btn-sm btn-danger" data-admin-only="true" style="background:#ef4444; color:white; border:none; padding:4px 8px; border-radius:4px; margin-left:5px; cursor:pointer;" onclick="deleteScan('${scan.id}')"><i class="fa-solid fa-trash"></i> Delete</button>
            </td>
        `;
        tableBody.appendChild(tr);
    });
    applyRolePermissions();
}

async function loadReportsData(scansList = null) {
    const tableBody = document.getElementById("reports-table-body");
    if (!tableBody) return;
    tableBody.innerHTML = "";

    let scans = scansList;
    if (!scans) {
        try {
            const res = await authFetch(`${API_BASE}/scans`);
            scans = await res.json();
        } catch (e) {
            scans = [];
        }
    }

    const completedScans = (scans || []).filter(s => s.status === "Completed" || s.progress > 0);

    if (completedScans.length === 0) {
        tableBody.innerHTML = `<tr><td colspan="5" style="text-align:center; color:#9ca3af;">No completed scan reports found. Run a scan to view generated reports.</td></tr>`;
        return;
    }

    completedScans.forEach(scan => {
        const riskScore = scan.ai_analysis ? scan.ai_analysis.overall_risk_score : 'N/A';
        const tokenParam = encodeURIComponent(AUTH_TOKEN || "");
        const scanDate = (scan.start_time || "").slice(0, 10);
        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td><strong>Security Audit Report - ${scan.id}</strong><div style="font-size:11px; color:#94a3b8; margin-top:2px;">Run by ${scan.requested_by || 'system'} on ${scanDate}</div></td>
            <td>${scan.target}</td>
            <td>${scan.total_vulnerabilities || 0} Findings (${scan.critical_count || 0} Critical)</td>
            <td><span style="color:#ef4444; font-weight:600;">Risk Score: ${riskScore} / 10</span></td>
            <td>
                <a href="${API_BASE}/reports/${scan.id}/pdf?token=${tokenParam}" target="_blank" class="btn btn-sm btn-primary"><i class="fa-solid fa-file-pdf"></i> Executive Report</a>
                <a href="${API_BASE}/reports/${scan.id}/html?token=${tokenParam}" target="_blank" class="btn btn-sm btn-outline"><i class="fa-solid fa-file-code"></i> HTML</a>
                <button class="btn btn-sm btn-danger" data-admin-only="true" style="background:#ef4444; color:white; border:none; padding:4px 8px; border-radius:4px; margin-left:5px; cursor:pointer;" onclick="deleteScan('${scan.id}')"><i class="fa-solid fa-trash"></i> Delete</button>
            </td>
        `;
        tableBody.appendChild(tr);
    });
    applyRolePermissions();
}

async function deleteScan(scanId) {
    if (!confirm(`Are you sure you want to delete scan record '${scanId}'?`)) return;
    try {
        await authFetch(`${API_BASE}/scans/${scanId}`, { method: "DELETE" });
        await loadDashboardData();
    } catch (e) {
        alert(`Error deleting scan: ${e.message}`);
    }
}

async function handleScanSubmit(e) {
    e.preventDefault();
    const target = document.getElementById("scan-target-input").value;
    const targetType = document.querySelector('input[name="target_type"]:checked').value;
    
    const checkboxes = document.querySelectorAll('input[name="scan_types"]:checked');
    const scanTypes = Array.from(checkboxes).map(cb => cb.value);

    try {
        const res = await authFetch(`${API_BASE}/scans`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target, target_type: targetType, scan_types: scanTypes })
        });
        const data = await res.json();
        alert(`Scan Job Queued Successfully! ID: ${data.id}`);
        switchTab("dashboard");
        await loadDashboardData();
        startAutoPolling();
    } catch (err) {
        alert(`Error queuing scan target: ${err.message}`);
    }
}

function startAutoPolling() {
    if (pollInterval) clearInterval(pollInterval);
    pollInterval = setInterval(async () => {
        const scans = await loadDashboardData();
        const activeScans = (scans || []).filter(s => s.status === 'Running' || s.status === 'Queued');
        if (activeScans.length === 0) {
            clearInterval(pollInterval);
            pollInterval = null;
        }
    }, 2000);
}

// 4. Asset Management Logic
async function loadAssetsData() {
    const tableBody = document.getElementById("assets-table-body");
    if (!tableBody) return;

    try {
        const res = await authFetch(`${API_BASE}/assets`);
        const assets = await res.json();

        if (!assets || assets.length === 0) {
            tableBody.innerHTML = `<tr><td colspan="7" style="text-align:center; color:#9ca3af;">No assets registered. Click 'Add New Asset' to create one.</td></tr>`;
            return;
        }

        tableBody.innerHTML = "";
        assets.forEach(ast => {
            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td><code style="color:#38bdf8;">${ast.id}</code></td>
                <td><strong>${ast.name}</strong></td>
                <td>${ast.target}</td>
                <td><span style="background:#1e293b; color:#00f2fe; padding:2px 8px; border-radius:4px; font-size:12px;">${ast.asset_type}</span></td>
                <td>${ast.department || 'Engineering'}</td>
                <td><span style="color:#10b981; font-weight:600;"><i class="fa-solid fa-circle-check"></i> ${ast.status || 'Active'}</span></td>
                <td>
                    <button class="btn btn-sm btn-danger" data-admin-only="true" style="background:#ef4444; color:white; border:none; padding:4px 8px; border-radius:4px; cursor:pointer;" onclick="deleteAsset('${ast.id}')"><i class="fa-solid fa-trash"></i> Delete</button>
                </td>
            `;
            tableBody.appendChild(tr);
        });
        applyRolePermissions();
    } catch (e) {
        console.log("Error loading assets:", e);
    }
}

function toggleAddAssetForm() {
    const panel = document.getElementById("add-asset-form-panel");
    if (panel) panel.style.display = panel.style.display === "none" ? "block" : "none";
}

document.addEventListener("DOMContentLoaded", () => {
    const assetForm = document.getElementById("new-asset-form");
    if (assetForm) {
        assetForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const name = document.getElementById("asset-name-input").value;
            const target = document.getElementById("asset-target-input").value;
            const asset_type = document.getElementById("asset-type-select").value;
            const owner = document.getElementById("asset-owner-input").value;

            try {
                await authFetch(`${API_BASE}/assets`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ name, target, asset_type, owner, department: "Engineering", tags: ["Infrastructure"] })
                });
                alert("Asset registered successfully!");
                toggleAddAssetForm();
                assetForm.reset();
                await loadAssetsData();
            } catch (err) {
                alert(`Error saving asset: ${err.message}`);
            }
        });
    }

    const cveForm = document.getElementById("new-cve-form");
    if (cveForm) {
        cveForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const cve_id = document.getElementById("cve-id-input").value;
            const title = document.getElementById("cve-title-input").value;
            const severity = document.getElementById("cve-severity-select").value;
            const cvss_score = parseFloat(document.getElementById("cve-cvss-input").value);
            const summary = document.getElementById("cve-summary-input").value;

            try {
                await authFetch(`${API_BASE}/vulnerabilities`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        cve_id, title, severity, cvss_score, summary,
                        cisa_kev: true, exploit_available: true,
                        affected_products: ["Production System"], published_date: new Date().toISOString().split("T")[0]
                    })
                });
                alert("CVE record created successfully!");
                toggleAddCveForm();
                cveForm.reset();
                await loadCveCatalog();
            } catch (err) {
                alert(`Error saving CVE: ${err.message}`);
            }
        });
    }

    const cveSearchInput = document.getElementById("cve-search-input");
    if (cveSearchInput) {
        cveSearchInput.addEventListener("input", (e) => {
            loadCveCatalog(e.target.value);
        });
    }
});

async function deleteAsset(assetId) {
    if (!confirm(`Are you sure you want to delete asset '${assetId}'?`)) return;
    try {
        await authFetch(`${API_BASE}/assets/${assetId}`, { method: "DELETE" });
        await loadAssetsData();
    } catch (e) {
        alert(`Error deleting asset: ${e.message}`);
    }
}

// 5. CVE Knowledgebase Logic
async function loadCveCatalog(query = "") {
    const listContainer = document.getElementById("cve-catalog-list");
    if (!listContainer) return;

    try {
        const res = await authFetch(`${API_BASE}/vulnerabilities?query=${encodeURIComponent(query)}`);
        const cves = await res.json();

        if (!cves || cves.length === 0) {
            listContainer.innerHTML = `<div style="text-align:center; color:#9ca3af; padding:30px;">No CVE entries found matching query '${query}'.</div>`;
            return;
        }

        listContainer.innerHTML = "";
        cves.forEach(c => {
            const sevColor = c.severity === 'Critical' ? '#ef4444' : (c.severity === 'High' ? '#f97316' : '#eab308');
            const card = document.createElement("div");
            card.className = "cve-item-card glass-panel";
            card.style.cssText = "padding:20px; margin-bottom:15px; border-left:5px solid " + sevColor + "; border-radius:8px;";
            card.innerHTML = `
                <div class="cve-header" style="display:flex; justify-content:space-between; align-items:center;">
                    <div class="cve-title" style="font-size:16px; font-weight:700; color:#f8fafc;">
                        <code style="color:#38bdf8;">${c.cve_id}</code> - ${c.title}
                    </div>
                    <div>
                        <span style="background:${sevColor}; color:white; font-size:11px; font-weight:700; padding:4px 10px; border-radius:12px; text-transform:uppercase;">${c.severity} ${c.cvss_score}</span>
                        <button class="btn btn-sm btn-danger" data-admin-only="true" style="background:#ef4444; color:white; border:none; padding:4px 8px; border-radius:4px; margin-left:10px; cursor:pointer;" onclick="deleteCve('${c.cve_id}')"><i class="fa-solid fa-trash"></i></button>
                    </div>
                </div>
                <p style="font-size:13px; color:#cbd5e1; margin-top:8px; line-height:1.5;">${c.summary}</p>
                <div style="font-size:12px; color:#64748b; margin-top:8px;">
                    <strong>Affected:</strong> ${(c.affected_products || []).join(", ")} | <strong>Published:</strong> ${c.published_date || 'N/A'}
                </div>
            `;
            listContainer.appendChild(card);
        });
        applyRolePermissions();
    } catch (e) {
        console.log("Error loading CVE catalog:", e);
    }
}

function toggleAddCveForm() {
    const panel = document.getElementById("add-cve-form-panel");
    if (panel) panel.style.display = panel.style.display === "none" ? "block" : "none";
}

async function deleteCve(cveId) {
    if (!confirm(`Are you sure you want to delete CVE record '${cveId}'?`)) return;
    try {
        await authFetch(`${API_BASE}/vulnerabilities/${cveId}`, { method: "DELETE" });
        await loadCveCatalog();
    } catch (e) {
        alert(`Error deleting CVE: ${e.message}`);
    }
}

// 6. AI Vulnerability Assistant Logic
async function handleAIChatSend() {
    const input = document.getElementById("ai-chat-input");
    const text = input.value.trim();
    if (!text) return;

    sendAiMessageToUi(text);
    input.value = "";
}

function sendAiPrompt(promptText) {
    const input = document.getElementById("ai-chat-input");
    if (input) {
        input.value = promptText;
        handleAIChatSend();
    }
}

async function sendAiMessageToUi(text) {
    const messages = document.getElementById("ai-chat-messages");
    
    const userDiv = document.createElement("div");
    userDiv.className = "chat-msg user";
    userDiv.style.cssText = "background:rgba(255,255,255,0.05); padding:12px; border-radius:8px; margin-bottom:12px; border-right:3px solid #38bdf8; text-align:right;";
    userDiv.innerHTML = `<strong style="color:#38bdf8;">You:</strong> ${text}`;
    messages.appendChild(userDiv);
    messages.scrollTop = messages.scrollHeight;

    try {
        const res = await authFetch(`${API_BASE}/ai/chat`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ message: text })
        });
        const data = await res.json();

        const aiDiv = document.createElement("div");
        aiDiv.className = "chat-msg ai";
        aiDiv.style.cssText = "background:rgba(2,132,199,0.12); border-left:4px solid #0284c7; padding:15px; border-radius:8px; margin-bottom:15px;";
        
        let actionPills = (data.suggested_actions || []).map(a => `<span style="background:#0f172a; color:#38bdf8; font-size:11px; padding:3px 8px; border-radius:10px; border:1px solid #0284c7; font-weight:600;">${a}</span>`).join(" ");

        aiDiv.innerHTML = `
            <div class="msg-author" style="color:#38bdf8; font-weight:700; margin-bottom:6px;"><i class="fa-solid fa-robot"></i> SecureScan AI Assistant</div>
            <div class="msg-text" style="color:#f8fafc; font-size:14px; line-height:1.6;">${data.response.replace(/\n/g, '<br>')}</div>
            <div style="margin-top:10px; display:flex; gap:6px; flex-wrap:wrap;">${actionPills}</div>
        `;
        messages.appendChild(aiDiv);
        messages.scrollTop = messages.scrollHeight;
    } catch (e) {
        const errDiv = document.createElement("div");
        errDiv.style.cssText = "color:#ef4444; padding:10px;";
        errDiv.innerText = `AI Assistant Error: ${e.message}`;
        messages.appendChild(errDiv);
    }
}

function viewScanReport(scanId) {
    // Report links are plain anchors opened in a new tab, so the auth token
    // travels as a query parameter (the backend also accepts it that way).
    window.open(`${API_BASE}/reports/${scanId}/html?token=${encodeURIComponent(AUTH_TOKEN || "")}`, '_blank');
}

