"use strict";

let DATA = null;

const $ = id => document.getElementById(id);

const LEVELS = {
    P1: "Critical",
    P2: "High",
    P3: "Medium",
    P4: "Low"
};

const escapeHTML = value =>
    String(value ?? "").replace(
        /[&<>"']/g,
        c => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        })[c]
    );

const e = escapeHTML;

function formatDate(value) {

    if (!value) return "Not available";

    const date = new Date(value);

    return Number.isNaN(date.getTime())
        ? "Invalid date"
        : date.toLocaleString();
}

function pill(value, color = "muted") {

    return `<span class="pill ${e(color)}">
                ${e(value)}
            </span>`;
}

function table(headers, rows) {

    if (!rows.length) {
        return '<div class="empty">No matching records.</div>';
    }

    return `
        <table>
            <thead>
                <tr>
                    ${headers.map(h =>
                        `<th>${e(h)}</th>`
                    ).join("")}
                </tr>
            </thead>

            <tbody>
                ${rows.map(row => `
                    <tr>
                        ${row.map(cell =>
                            `<td>${cell}</td>`
                        ).join("")}
                    </tr>
                `).join("")}
            </tbody>
        </table>
    `;
}

function renderMetrics() {

    const s = DATA.summary;

    const kube = DATA.evidence.kubernetes;

    const cards = [
        [
            "Managed applications",
            s.registered_assets,
            `${s.assessed_assets} assessed`,
            "info"
        ],
        [
            "Active findings",
            s.active,
            "Recorded unresolved issues",
            "warning"
        ],
        [
            "Resolved findings",
            s.resolved,
            "No longer detected under comparable coverage",
            "success"
        ],
        [
            "Overdue findings",
            s.overdue,
            "Past remediation deadline",
            s.overdue ? "danger" : "muted"
        ],
        [
            "P1 critical priority",
            s.priorities.P1,
            "Highest remediation priority",
            "danger"
        ],
        [
            "P2 high priority",
            s.priorities.P2,
            "Elevated remediation priority",
            "P2"
        ],
        [
            "Coverage uncertainty",
            s.unconfirmed,
            "Absences not confirmed as resolved",
            "warning"
        ],
        [
            "Kubernetes checks",
            kube
                ? `${kube.passed}/${kube.total_checks}`
                : "N/A",
            "Last recorded security verification",
            kube && kube.status === "passed"
                ? "success" : "muted"
        ]
    ];

    $("metrics").innerHTML = cards.map(
        ([label, value, note, color]) => `
            <article class="metric">
                <div class="metric-label">${e(label)}</div>
                <div class="metric-value ${e(color)}">
                    ${e(value)}
                </div>
                <div class="metric-note">${e(note)}</div>
            </article>
        `
    ).join("");
}

function renderPriorities() {

    const priorities = DATA.summary.priorities;

    const maximum = Math.max(
        1, ...Object.values(priorities)
    );

    $("priorities").innerHTML = Object.entries(
        LEVELS
    ).map(([level, label]) => {

        const count = priorities[level];

        return `
            <div class="priority-row">
                <span class="${level}">
                    ${level} ${label}
                </span>

                <progress
                    class="${level}"
                    max="${maximum}"
                    value="${count}"
                    aria-label="${level} findings">
                </progress>

                <strong>${count}</strong>
            </div>
        `;

    }).join("");
}

function renderApplications() {

    const rows = DATA.assets.map(a => {

        let status = pill("Not assessed", "warning");

        if (a.data_status === "recorded") {

            status = pill(
                a.active
                    ? "Findings detected"
                    : "No active findings",
                a.active ? "warning" : "success"
            );

        } else if (a.data_status === "target_changed") {

            status = pill("Target changed", "danger");
        }

        const recorded = a.data_status === "recorded";

        return [
            e(a.name),
            e(a.owner),
            pill(
                a.criticality,
                a.criticality === "high"
                    ? "danger" : "info"
            ),
            e(a.exposure),
            recorded ? e(a.active) : "N/A",
            recorded ? e(a.overdue) : "N/A",
            e(a.scan_count),
            status,
            e(formatDate(a.last_scan))
        ];

    });

    $("asset-table").innerHTML = table(
        [
            "Application", "Owner", "Criticality",
            "Exposure", "Active", "Overdue",
            "Scans", "Assessment", "Last scan"
        ],
        rows
    );
}

function renderFilters() {

    const options = DATA.assets.map(a => `
        <option value="${e(a.name)}">
            ${e(a.name)}
        </option>
    `).join("");

    const asset = $("asset-filter").value;
    const trend = $("trend-asset").value;

    $("asset-filter").innerHTML =
        '<option value="">All applications</option>' + options;

    $("trend-asset").innerHTML = options;

    if (DATA.assets.some(a => a.name === asset)) {
        $("asset-filter").value = asset;
    }

    if (DATA.assets.some(a => a.name === trend)) {
        $("trend-asset").value = trend;
    }
}

function renderTrend() {

    const asset = $("trend-asset").value;

    const history = DATA.history.filter(
        h => h.asset === asset
    ).slice(-15);

    if (!history.length) {

        $("trend").innerHTML = `
            <div class="empty">
                No historical assessments for this application.
            </div>
        `;

        return;
    }

    const W = 500;
    const H = 180;
    const LEFT = 38;
    const RIGHT = 20;
    const TOP = 18;
    const BOTTOM = 35;

    const values = history.map(
        h => Math.max(0, Number(h.active_findings))
    );

    const maximum = Math.max(1, ...values);

    const points = values.map((value, index) => {

        const x = values.length === 1
            ? W / 2
            : LEFT + index *
                (W - LEFT - RIGHT) / (values.length - 1);

        const y = H - BOTTOM -
            value * (H - TOP - BOTTOM) / maximum;

        return [x, y];

    });

    const line = points.map(
        p => p.join(",")
    ).join(" ");

    const grid = [0, 0.5, 1].map(fraction => {

        const y = H - BOTTOM -
            fraction * (H - TOP - BOTTOM);

        return `
            <line x1="${LEFT}" y1="${y}"
                  x2="${W - RIGHT}" y2="${y}"
                  stroke="#263449"/>

            <text x="7" y="${y + 4}"
                  font-size="10" fill="#91a3bc">
                ${Number((maximum * fraction).toFixed(1))}
            </text>
        `;

    }).join("");

    const dots = points.map(([x, y], i) => `
        <circle cx="${x}" cy="${y}"
                r="4.5" fill="#38bdf8">
            <title>
                ${e(formatDate(history[i].observed_at))}:
                ${values[i]} active findings
            </title>
        </circle>
    `).join("");

    $("trend").innerHTML = `
        <svg viewBox="0 0 ${W} ${H}"
             role="img"
             aria-label="Historical active findings">

            ${grid}

            <polyline
                points="${line}"
                fill="none"
                stroke="#38bdf8"
                stroke-width="2.5"
                stroke-linejoin="round"
                stroke-linecap="round"/>

            ${dots}

            <text x="${LEFT}" y="${H - 8}"
                  fill="#91a3bc" font-size="10">
                Oldest shown
            </text>

            <text x="${W - RIGHT}" y="${H - 8}"
                  text-anchor="end"
                  fill="#91a3bc" font-size="10">
                Latest
            </text>

        </svg>

        <p>
            ${history.length} assessment(s) shown.
            Latest: ${values[values.length - 1]} active findings.
        </p>
    `;
}

function renderFindings() {

    if (!DATA) return;

    const search = $("search").value.toLowerCase().trim();
    const asset = $("asset-filter").value;
    const priority = $("priority-filter").value;
    const status = $("status-filter").value;

    const filtered = DATA.findings.filter(f => {

        if (asset && f.asset !== asset) return false;

        if (priority && f.priority !== priority) return false;

        if (
            status === "active" &&
            f.status === "resolved"
        ) return false;

        if (
            ["resolved", "reopened"].includes(status) &&
            f.status !== status
        ) return false;

        const text = [
            f.asset, f.identifier, f.category, f.finding_id
        ].join(" ").toLowerCase();

        return !search || text.includes(search);

    });

    $("finding-count").textContent =
        `${filtered.length} matching findings`;

    const rows = filtered.map(f => [

        e(f.identifier || f.finding_id),
        e(f.asset),
        e(f.category),

        pill(f.priority, f.priority),

        e(Number(f.score).toFixed(1)) +
            (f.provisional ? " (provisional)" : ""),

        pill(
            f.status,
            f.status === "resolved"
                ? "success" : "warning"
        ),

        e(
            f.observation === "coverage_changed"
                ? "Coverage changed"
                : f.observation
        ),

        e(f.occurrences),
        e(formatDate(f.first_seen)),
        e(formatDate(f.last_seen)),

    ]);

    $("finding-table").innerHTML = table(
        [
            "Identifier", "Application", "Category",
            "Priority", "Risk score", "Status",
            "Observation", "Occurrences",
            "First seen", "Last seen"
        ],
        rows
    );
}

function renderSLA() {

    const assets = new Map(
        DATA.assets.map(a => [a.name, a])
    );

    const active = DATA.findings.filter(
        f => f.status !== "resolved"
    ).sort(
        (a, b) => Date.parse(a.due_at) - Date.parse(b.due_at)
    );

    const rows = active.map(f => [

        e(f.identifier || f.finding_id),
        e(f.asset),

        e(assets.get(f.asset)?.owner || "Unknown"),

        pill(f.priority, f.priority),

        e(formatDate(f.due_at)),

        pill(
            f.overdue ? "Overdue" : "Within SLA",
            f.overdue ? "danger" : "info"
        ),

        e(f.reopen_count),

    ]);

    $("sla-table").innerHTML = table(
        [
            "Finding", "Application", "Owner",
            "Priority", "Deadline", "SLA status",
            "Reopened"
        ],
        rows
    );
}

function renderEvidence() {

    const kube = DATA.evidence.kubernetes;

    if (!kube) {

        $("kubernetes-evidence").innerHTML = `
            <div class="empty">
                No Kubernetes verification report available.
            </div>
        `;

    } else {

        $("kubernetes-evidence").innerHTML = `

            <div class="evidence-number ${
                kube.status === "passed"
                    ? "success" : "warning"
            }">
                ${e(kube.passed)}/${e(kube.total_checks)}
            </div>

            <p>
                Last recorded verification:
                ${e(formatDate(kube.verified_at))}
            </p>

            ${kube.controls.map(c => `
                <div class="evidence-row">
                    <span>${e(c.control)}</span>

                    ${pill(
                        c.status,
                        c.status === "passed"
                            ? "success" : "warning"
                    )}
                </div>
            `).join("")}
        `;
    }

    const portfolio = DATA.evidence.portfolio;

    if (!portfolio) {

        $("portfolio-evidence").innerHTML = `
            <div class="empty">
                No portfolio assessment report available.
            </div>
        `;

    } else {

        $("portfolio-evidence").innerHTML = `

            <div class="evidence-number ${
                portfolio.failed ? "danger" : "info"
            }">
                ${e(portfolio.successful)}
            </div>

            <p>Successful assessments in latest batch</p>
            <p>Failed assessments: ${e(portfolio.failed)}</p>
            <p>Batch status: ${e(portfolio.status)}</p>
            <p>${e(formatDate(portfolio.generated_at))}</p>

            ${portfolio.assessments.map(a => `
                <div class="evidence-row">
                    <span>${e(a.asset)}</span>
                    ${pill(
                        a.status,
                        a.status === "completed"
                            ? "info" : "danger"
                    )}
                </div>
            `).join("")}
        `;
    }
}

async function refresh() {

    $("refresh").disabled = true;

    try {

        const response = await fetch(
            "/api/overview",
            { cache: "no-store" }
        );

        if (!response.ok) {
            throw new Error("Unable to retrieve security data");
        }

        DATA = await response.json();

        $("organization").textContent = DATA.organization;

        $("updated").textContent =
            `Loaded: ${formatDate(DATA.generated_at)}`;

        renderMetrics();
        renderPriorities();
        renderApplications();
        renderFilters();
        renderTrend();
        renderFindings();
        renderSLA();
        renderEvidence();

        const s = DATA.summary;

        const missing = s.registered_assets -
                        s.assessed_assets;

        $("notice").className = "";

        $("notice").textContent =
            `${s.assessed_assets}/${s.registered_assets} ` +
            `applications assessed. ` +
            (
                missing
                    ? "Some applications lack comparable assessment data. "
                    : ""
            ) +
            (
                !DATA.database_available
                    ? "Monitoring database unavailable. "
                    : ""
            ) +
            "Statistics reflect recorded evidence, not a new scan.";

    } catch (error) {

        $("notice").className = "error";

        $("notice").textContent =
            "Refresh failed. Any visible data may be stale. " +
            error.message;

    } finally {

        $("refresh").disabled = false;
    }
}

$("refresh").addEventListener("click", refresh);

$("trend-asset").addEventListener(
    "change", renderTrend
);

$("search").addEventListener(
    "input", renderFindings
);

for (const id of [
    "asset-filter",
    "priority-filter",
    "status-filter"
]) {

    $(id).addEventListener(
        "change", renderFindings
    );
}

refresh();
