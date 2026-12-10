
let languageChart = null;

const escapeHTML = value => String(value ?? "").replace(
    /[&<>"']/g,
    char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]
);

async function scanRepo() {
    const repo = document.getElementById("repo").value.trim();
    const message = document.getElementById("message");
    const button = document.getElementById("scanBtn");
    const results = document.getElementById("results");

    if (!repo) {
        message.textContent = "Enter a GitHub repository URL.";
        return;
    }

    button.disabled = true;
    button.textContent = "ANALYZING...";
    message.textContent = "Inspecting repository, dependencies and security...";
    results.hidden = true;

    try {
        const response = await fetch(
            `/api/scan?repo=${encodeURIComponent(repo)}`
        );
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Scan failed.");
        }

        const set = (id, value) => {
            document.getElementById(id).textContent = value ?? "N/A";
        };

        set("repoName", data.name);
        set("description", data.description || "No description provided.");
        set("stars", data.stars.toLocaleString());
        set("forks", data.forks.toLocaleString());
        set("watchers", data.watchers.toLocaleString());
        set("issues", data.issues.toLocaleString());
        set("health", data.health_score);
        set("license", data.license);
        set("branch", data.default_branch);
        set("contributors", data.contributors);
        set("releases", data.releases);
        set("commit", data.last_commit
            ? new Date(data.last_commit).toLocaleDateString() : "N/A");
        set("updated", new Date(data.updated).toLocaleDateString());
        set("size", data.size.toLocaleString() + " KB");
        set("archived", data.archived ? "Yes" : "No");

        document.getElementById("repoLink").href = data.url;

        const languages = data.languages || {};
        const labels = Object.keys(languages);
        const values = Object.values(languages);

        if (languageChart) languageChart.destroy();

        languageChart = new Chart(
            document.getElementById("languageChart"),
            {
                type: "doughnut",
                data: {
                    labels,
                    datasets: [{
                        data: values,
                        backgroundColor: [
                            "#00f5a0", "#00b8ff", "#a78bfa",
                            "#ffb454", "#ff6482", "#e879f9"
                        ],
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: {
                            position: "bottom",
                            labels: {
                                color: "#dce6f2",
                                padding: 15
                            }
                        }
                    }
                }
            }
        );

        const languageList = document.getElementById("languageList");
        languageList.innerHTML = labels.map((language, i) =>
            `<div>${escapeHTML(language)}: <b>${values[i]}%</b></div>`
        ).join("") || "No language data available.";

        renderIntelligence(data);

        results.hidden = false;
        message.textContent = "✓ All analysis modules completed.";
        results.scrollIntoView({ behavior: "smooth" });

    } catch (error) {
        message.textContent = "⚠ " + error.message;
    } finally {
        button.disabled = false;
        button.textContent = "SCAN REPOSITORY ↗";
    }
}

function renderIntelligence(data) {
    let section = document.getElementById("advancedResults");

    if (!section) {
        section = document.createElement("section");
        section.id = "advancedResults";
        document.getElementById("results").appendChild(section);
    }

    const dependencies = data.dependencies || [];
    const security = data.security || {};
    const findings = security.findings || [];

    const outdated = dependencies.filter(
        d => d.status === "Update available"
    ).length;

    const unpinned = dependencies.filter(
        d => d.status === "Unpinned"
    ).length;

    const high = findings.filter(
        f => f.severity === "High"
    ).length;

    const depRows = dependencies.length
        ? dependencies.map(d => `
            <tr>
                <td>${escapeHTML(d.name)}</td>
                <td>${escapeHTML(d.current)}</td>
                <td>${escapeHTML(d.latest)}</td>
                <td>${escapeHTML(d.ecosystem)}</td>
                <td>${escapeHTML(d.status)}</td>
            </tr>
        `).join("")
        : `<tr><td colspan="5">No supported dependency manifests found.</td></tr>`;

    const securityRows = findings.length
        ? findings.map(f => `
            <tr>
                <td>${escapeHTML(f.type)}</td>
                <td>${escapeHTML(f.file)}</td>
                <td>${escapeHTML(f.line || "N/A")}</td>
                <td>${escapeHTML(f.severity)}</td>
                <td>${escapeHTML(f.evidence)}</td>
            </tr>
        `).join("")
        : `<tr><td colspan="5">No potential findings in inspected files.</td></tr>`;

    section.innerHTML = `
        <div class="upgrade-heading">
            <div>
                <p class="muted">ADVANCED ANALYSIS</p>
                <h2>Repository Intelligence</h2>
            </div>
            <button class="pdf-button" onclick="downloadReport()">
                ↓ EXPORT PDF REPORT
            </button>
        </div>

        <div class="stats">
            <div class="stat">
                <span>PACKAGES CHECKED</span>
                <h2>${dependencies.length}</h2>
            </div>
            <div class="stat">
                <span>UPDATES AVAILABLE</span>
                <h2>${outdated}</h2>
            </div>
            <div class="stat">
                <span>UNPINNED PACKAGES</span>
                <h2>${unpinned}</h2>
            </div>
            <div class="stat">
                <span>HIGH SEVERITY FLAGS</span>
                <h2>${high}</h2>
            </div>
        </div>

        <div class="panel intelligence-panel">
            <h3>01 / DEPENDENCY INSPECTOR</h3>
            <p class="muted">
                Package inventory and latest-version comparison.
                Limited to supported manifests.
            </p>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>PACKAGE</th>
                            <th>CURRENT</th>
                            <th>LATEST</th>
                            <th>ECOSYSTEM</th>
                            <th>STATUS</th>
                        </tr>
                    </thead>
                    <tbody>${depRows}</tbody>
                </table>
            </div>
            <p class="disclaimer">
                Version comparisons are informational. Review compatibility
                and changelogs before updating packages.
            </p>
        </div>

        <div class="panel intelligence-panel">
            <h3>02 / SECURITY INSPECTOR</h3>
            <p class="muted">
                ${security.files_checked || 0} source files inspected.
                ${findings.length} potential findings.
            </p>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>FINDING</th>
                            <th>FILE</th>
                            <th>LINE</th>
                            <th>SEVERITY</th>
                            <th>EVIDENCE</th>
                        </tr>
                    </thead>
                    <tbody>${securityRows}</tbody>
                </table>
            </div>
            <p class="disclaimer">
                ${escapeHTML(security.note || "Automated inspection only.")}
            </p>
        </div>
    `;
}

function downloadReport() {
    const repo = document.getElementById("repo").value.trim();
    if (!repo) return;

    window.location.href =
        `/api/report?repo=${encodeURIComponent(repo)}`;
}

document.getElementById("repo").addEventListener("keydown", event => {
    if (event.key === "Enter") scanRepo();
});
