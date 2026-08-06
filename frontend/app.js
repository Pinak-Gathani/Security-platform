const API_BASE = `${window.location.origin}/api/v1`;
let AUTH_TOKEN = null;
let trendChartInstance = null;
let severityChartInstance = null;

// Initialize Application
document.addEventListener("DOMContentLoaded", () => {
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
});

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
        const response = await fetch(`${API_BASE}/scans/upload`, {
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
        const response = await fetch(`${API_BASE}/scans`);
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
    let highCount = 0;

    scans.forEach(s => {
        criticalCount += (s.critical_count || 0);
        highCount += (s.high_count || 0);
    });

    const elTotal = document.getElementById("stat-total-scans");
    if (elTotal) elTotal.innerText = totalScans;

    const elCrit = document.getElementById("stat-critical-vulns");
    if (elCrit) elCrit.innerText = criticalCount;

    const elHigh = document.getElementById("stat-high-vulns");
    if (elHigh) elHigh.innerText = criticalCount + highCount;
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
            </td>
        `;
        tableBody.appendChild(tr);
    });
}

async function loadReportsData(scansList = null) {
    const tableBody = document.getElementById("reports-table-body");
    if (!tableBody) return;
    tableBody.innerHTML = "";

    let scans = scansList;
    if (!scans) {
        try {
            const res = await fetch(`${API_BASE}/scans`);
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
        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td><strong>Security Audit Report - ${scan.id}</strong></td>
            <td>${scan.target}</td>
            <td>${scan.total_vulnerabilities || 0} Findings (${scan.critical_count || 0} Critical)</td>
            <td><span style="color:#ef4444; font-weight:600;">Risk Score: ${riskScore} / 10</span></td>
            <td>
                <a href="${API_BASE}/reports/${scan.id}/html" target="_blank" class="btn btn-sm btn-outline"><i class="fa-solid fa-file-code"></i> HTML Report</a>
                <a href="${API_BASE}/reports/${scan.id}/json" target="_blank" class="btn btn-sm btn-outline"><i class="fa-solid fa-code"></i> JSON Data</a>
            </td>
        `;
        tableBody.appendChild(tr);
    });
}

async function handleScanSubmit(e) {
    e.preventDefault();
    const target = document.getElementById("scan-target-input").value;
    const targetType = document.querySelector('input[name="target_type"]:checked').value;
    
    const checkboxes = document.querySelectorAll('input[name="scan_types"]:checked');
    const scanTypes = Array.from(checkboxes).map(cb => cb.value);

    try {
        const res = await fetch(`${API_BASE}/scans`, {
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

async function loadAssetsData() {
    const tableBody = document.getElementById("assets-table-body");
    if (!tableBody) return;
    tableBody.innerHTML = `
        <tr>
            <td><strong>Production Web Portal</strong></td>
            <td>https://app.corp-securescan.internal</td>
            <td>Website URL</td>
            <td>Engineering</td>
            <td><span style="color:#10b981;">Active</span></td>
            <td>2026-08-01</td>
        </tr>
        <tr>
            <td><strong>PCI Core Payment API</strong></td>
            <td>192.168.10.45</td>
            <td>IP Address</td>
            <td>IT Infrastructure</td>
            <td><span style="color:#10b981;">Active</span></td>
            <td>2026-08-03</td>
        </tr>
    `;
}

async function loadCveCatalog() {
    const listContainer = document.getElementById("cve-catalog-list");
    if (!listContainer) return;
    listContainer.innerHTML = `
        <div class="cve-item-card">
            <div class="cve-header">
                <div class="cve-title">CVE-2024-3094 - XZ Utils Backdoor Remote Code Execution</div>
                <div class="cve-badge">CRITICAL 10.0</div>
            </div>
            <p style="font-size:13px; color:#9ca3af;">Malicious code discovered in XZ Utils versions 5.6.0 and 5.6.1 allowing SSH authentication bypass and unauthorized command execution.</p>
        </div>
        <div class="cve-item-card">
            <div class="cve-header">
                <div class="cve-title">CVE-2021-44228 - Log4Shell RCE Vulnerability</div>
                <div class="cve-badge">CRITICAL 10.0</div>
            </div>
            <p style="font-size:13px; color:#9ca3af;">Apache Log4j2 JNDI features do not protect against attacker controlled LDAP lookups.</p>
        </div>
    `;
}

async function handleAIChatSend() {
    const input = document.getElementById("ai-chat-input");
    const text = input.value.trim();
    if (!text) return;

    const messages = document.getElementById("ai-chat-messages");
    
    const userDiv = document.createElement("div");
    userDiv.className = "chat-msg user";
    userDiv.innerText = text;
    messages.appendChild(userDiv);

    input.value = "";

    setTimeout(() => {
        const aiDiv = document.createElement("div");
        aiDiv.className = "chat-msg ai";
        aiDiv.innerHTML = `
            <div class="msg-author"><i class="fa-solid fa-robot"></i> SecureScan AI Assistant</div>
            <div class="msg-text">Regarding '${text}': Ensure user inputs are parameterized, validate inputs against strict whitelist regex patterns, and enforce HTTPS with HSTS headers across all microservices.</div>
        `;
        messages.appendChild(aiDiv);
        messages.scrollTop = messages.scrollHeight;
    }, 600);
}

function viewScanReport(scanId) {
    window.open(`${API_BASE}/reports/${scanId}/html`, '_blank');
}
