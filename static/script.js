const storageKey = "securepassx:lastPassword";
let strengthChart;
let datasetChart;

async function fetchJson(url, options = {}) {
    const response = await fetch(url, options);
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.error || "Request failed");
    }
    return data;
}

function setStoragePassword(password) {
    if (password) {
        sessionStorage.setItem(storageKey, password);
    }
}

function getStoragePassword() {
    return sessionStorage.getItem(storageKey) || "";
}

function createCard(label, value) {
    const card = document.createElement("div");
    card.className = "data-card";
    card.innerHTML = `<span>${label}</span><strong>${value}</strong>`;
    return card;
}

function renderKeyValueGrid(targetId, entries) {
    const target = document.getElementById(targetId);
    if (!target) return;
    target.innerHTML = "";
    entries.forEach(([label, value]) => target.appendChild(createCard(label, value)));
}

function renderList(targetId, items) {
    const target = document.getElementById(targetId);
    if (!target) return;
    target.innerHTML = "";
    items.forEach((item) => {
        const li = document.createElement("li");
        li.textContent = item;
        target.appendChild(li);
    });
}

function fillSharedMetrics(metrics) {
    const mapping = {
        "metric-analyzed": metrics.passwords_analyzed,
        "metric-attacks": metrics.attacks_run,
        "metric-entropy": `${metrics.average_entropy} bits`,
        "metric-reports": metrics.reports_generated,
    };
    Object.entries(mapping).forEach(([id, value]) => {
        const element = document.getElementById(id);
        if (element) {
            element.textContent = value;
        }
    });
}

async function loadOverviewMetrics() {
    const metrics = await fetchJson("/api/metrics");
    fillSharedMetrics(metrics);
}

async function analyzePassword() {
    const input = document.getElementById("password-input");
    const status = document.getElementById("analyzer-status");
    if (!input || !status) return;
    const password = input.value.trim();
    if (!password) {
        status.textContent = "Enter a password to begin";
        return;
    }

    status.textContent = "Analyzing password";
    setStoragePassword(password);

    try {
        const data = await fetchJson("/api/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password, persist: true }),
        });

        renderKeyValueGrid("feature-grid", [
            ["Length", data.features.length],
            ["Uppercase Count", data.features.uppercase_count],
            ["Lowercase Count", data.features.lowercase_count],
            ["Digit Count", data.features.digit_count],
            ["Symbol Count", data.features.symbol_count],
            ["Entropy", `${data.features.entropy} bits`],
            ["Dictionary Word", data.features.dictionary_word],
            ["Sequential Pattern", data.features.sequential_pattern],
            ["Repeated Pattern", data.features.repeated_pattern],
            ["Year Pattern", data.features.year_pattern],
            ["Keyboard Pattern", data.features.keyboard_pattern],
        ]);

        document.getElementById("rule-strength").textContent = data.rule_based.strength;
        document.getElementById("rule-score").textContent = `${data.rule_based.security_score}/100`;
        document.getElementById("entropy-value").textContent = `${data.features.entropy} bits`;
        document.getElementById("crack-time").textContent = data.rule_based.estimated_crack_time;

        renderKeyValueGrid("rule-breakdown", [
            ["Length Score", data.rule_based.score_breakdown.length_score],
            ["Complexity Score", data.rule_based.score_breakdown.complexity_score],
            ["Entropy Score", data.rule_based.score_breakdown.entropy_score],
            ["Pattern Risk", data.rule_based.score_breakdown.pattern_risk],
            ["Dictionary Risk", data.rule_based.score_breakdown.dictionary_risk],
        ]);

        renderKeyValueGrid("ml-grid", [
            ["Final Predicted Class", data.ml_prediction.prediction],
            ["Model Accuracy", data.ml_prediction.accuracy ? `${data.ml_prediction.accuracy}%` : "Stored model"],
            ["Last Trained", data.ml_prediction.trained_at],
        ]);

        renderKeyValueGrid("ml-probabilities", Object.entries(data.ml_prediction.probabilities));
        renderList("recommendations-list", data.recommendations);
        status.textContent = `${data.rule_based.strength} password analyzed successfully`;
    } catch (error) {
        status.textContent = error.message;
    }
}

async function generateReport() {
    const input = document.getElementById("password-input");
    const status = document.getElementById("analyzer-status");
    if (!input || !status) return;
    const password = input.value.trim();
    if (!password) {
        status.textContent = "Enter a password before generating a report";
        return;
    }

    try {
        const data = await fetchJson("/api/report", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password }),
        });
        status.innerHTML = `Report ready: <a href="${data.download_url}">${data.filename}</a>`;
    } catch (error) {
        status.textContent = error.message;
    }
}

async function generateHashes() {
    const input = document.getElementById("hash-source-input");
    const status = document.getElementById("hash-status");
    if (!input || !status) return;
    const text = input.value.trim();
    if (!text) {
        status.textContent = "Enter text to generate hashes";
        return;
    }
    setStoragePassword(text);

    try {
        const data = await fetchJson("/api/hash", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ text }),
        });

        const hashCards = document.getElementById("hash-cards");
        hashCards.innerHTML = "";
        Object.entries(data.hashes).forEach(([name, payload]) => {
            const wrapper = document.createElement("div");
            wrapper.className = "report-card";
            wrapper.innerHTML = `
                <span>${name}</span>
                <strong>${payload.value}</strong>
                <span>Hash Length: ${payload.length}</span>
                <button class="cyber-button copy-button" data-value="${payload.value}" type="button">Copy</button>
            `;
            hashCards.appendChild(wrapper);
        });

        const visual = data.visualization;
        document.getElementById("stage-input").textContent = visual.input_password;
        document.getElementById("stage-padding").textContent = `${visual.padding.message_length_bits} bits -> ${visual.padding.padded_length_bits} bits`;
        document.getElementById("stage-blocks").textContent = `${visual.blocks.length} block(s)`;
        document.getElementById("stage-final-hash").textContent = visual.final_hash;
        document.getElementById("ascii-output").textContent = visual.ascii_values.map((item) => `${item.character} = ${item.ascii}`).join("\n");
        document.getElementById("binary-output").textContent = visual.binary_values.map((item) => `${item.character} = ${item.binary}`).join("\n");
        document.getElementById("blocks-output").textContent = visual.blocks.map((block, index) => `Block ${index + 1}\n${block}`).join("\n\n");

        const roundsOutput = document.getElementById("rounds-output");
        roundsOutput.innerHTML = "";
        visual.rounds.forEach((round) => {
            const pill = document.createElement("div");
            pill.className = "round-pill";
            pill.textContent = `Round ${round.round}: ${round.message_word}`;
            roundsOutput.appendChild(pill);
        });
        status.textContent = "Hashes and SHA-256 stages generated";
    } catch (error) {
        status.textContent = error.message;
    }
}

async function generateSmartAttack() {
    const input = document.getElementById("attack-seed-input");
    const status = document.getElementById("attack-status");
    if (!input || !status) return;
    const password = input.value.trim();
    if (!password) {
        status.textContent = "Enter a seed password to build attack candidates";
        return;
    }
    setStoragePassword(password);

    try {
        const data = await fetchJson("/api/smart-attack", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password }),
        });
        document.getElementById("pattern-type").textContent = data.pattern_type;
        document.getElementById("pattern-base").textContent = data.base_token;
        renderList("smart-candidates", data.candidates);
        status.textContent = "Smart attack candidates generated";
    } catch (error) {
        status.textContent = error.message;
    }
}

async function runAttackDemo() {
    const hashInput = document.getElementById("target-hash-input");
    const seedInput = document.getElementById("attack-seed-input");
    const status = document.getElementById("attack-status");
    if (!hashInput || !seedInput || !status) return;
    const targetHash = hashInput.value.trim();
    if (!targetHash) {
        status.textContent = "Paste a hash before running the attack demo";
        return;
    }

    try {
        const data = await fetchJson("/api/crack", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ hash: targetHash, seed_password: seedInput.value.trim() }),
        });
        document.getElementById("attack-result").textContent = data.status;
        document.getElementById("recovered-password").textContent = data.recovered_password || "Not recovered";
        document.getElementById("attack-time").textContent = data.time_taken_display;
        document.getElementById("attack-algorithm").textContent = data.algorithm;
        document.getElementById("attack-console").textContent = data.console.join("\n");

        renderList("attack-explanation", [
            `Why password was cracked: ${data.explanation.why_cracked}`,
            `Detected Pattern: ${data.explanation.detected_pattern}`,
            `Dictionary Word Usage: ${data.explanation.dictionary_word_usage}`,
            `Predictable Suffix: ${data.explanation.predictable_suffix}`,
            ...data.explanation.security_recommendations,
        ]);

        status.textContent = data.status === "CRACKED" ? "Attack successful in demo" : "Attack completed without a match";
        await loadAttackLogs();
    } catch (error) {
        status.textContent = error.message;
    }
}

async function loadAttackLogs() {
    const container = document.getElementById("attack-log-list");
    if (!container) return;
    const data = await fetchJson("/api/metrics");
    container.innerHTML = "";
    data.logs.forEach((log) => {
        const card = document.createElement("div");
        card.className = "report-card";
        card.innerHTML = `
            <span>${log.created_at}</span>
            <strong>${log.attack_type} | ${log.result}</strong>
            <span>Recovered Password: ${log.cracked_password}</span>
            <span>Time Taken: ${log.time_taken}s</span>
            <span>Candidates: ${log.generated_candidates.join(", ") || "n/a"}</span>
        `;
        container.appendChild(card);
    });
}

function createOrUpdateChart(currentChart, canvasId, type, labels, values, colors) {
    const context = document.getElementById(canvasId);
    if (!context) return currentChart;
    if (currentChart) currentChart.destroy();
    return new Chart(context, {
        type,
        data: {
            labels,
            datasets: [
                {
                    data: values,
                    backgroundColor: colors,
                    borderColor: "#08131f",
                    borderWidth: 2,
                },
            ],
        },
        options: {
            plugins: {
                legend: { labels: { color: "#ecfff7" } },
            },
            scales: type === "bar" ? {
                y: { ticks: { color: "#ecfff7" }, grid: { color: "rgba(84,255,186,0.12)" } },
                x: { ticks: { color: "#ecfff7" }, grid: { color: "rgba(84,255,186,0.08)" } },
            } : {},
        },
    });
}

async function loadAnalytics() {
    const status = document.getElementById("analytics-status");
    if (!status) return;
    const data = await fetchJson("/api/metrics");
    status.textContent = "Metrics loaded";

    fillSharedMetrics(data);

    const accuracy = data.model.accuracy ? `${data.model.accuracy}%` : "Stored model";
    document.getElementById("model-accuracy").textContent = accuracy;
    document.getElementById("dataset-size").textContent = data.model.dataset_size;
    document.getElementById("analytics-attacks").textContent = data.attacks_run;
    document.getElementById("analytics-updated").textContent = data.updated_at;

    strengthChart = createOrUpdateChart(
        strengthChart,
        "strength-chart",
        "doughnut",
        Object.keys(data.strength_distribution),
        Object.values(data.strength_distribution),
        ["#ff6d7d", "#ffcc66", "#3fe0a1", "#54ffba"],
    );
    datasetChart = createOrUpdateChart(
        datasetChart,
        "dataset-chart",
        "bar",
        Object.keys(data.model.distribution),
        Object.values(data.model.distribution),
        ["#ff6d7d", "#ffcc66", "#54ffba"],
    );

    const reportList = document.getElementById("report-list");
    reportList.innerHTML = "";
    if (!data.reports.length) {
        reportList.appendChild(createCard("Reports", "No reports generated yet"));
        return;
    }

    data.reports.forEach((report) => {
        const card = document.createElement("div");
        card.className = "report-card";
        card.innerHTML = `
            <span>${report.created_at}</span>
            <strong>Rule Score: ${report.rule_score} | ML Score: ${report.ml_score}</strong>
            <span>Entropy: ${report.entropy}</span>
            <span>${report.recommendation}</span>
            <a href="/reports/${report.file_name}">Download ${report.file_name}</a>
        `;
        reportList.appendChild(card);
    });
}

function bindCopyButtons() {
    document.addEventListener("click", async (event) => {
        const target = event.target;
        if (!(target instanceof HTMLElement) || !target.classList.contains("copy-button")) return;
        const value = target.dataset.value || "";
        if (!value) return;
        await navigator.clipboard.writeText(value);
        target.textContent = "Copied";
    });
}

function syncStoredPassword() {
    const stored = getStoragePassword();
    const analyzerInput = document.getElementById("password-input");
    const hashInput = document.getElementById("hash-source-input");
    const attackInput = document.getElementById("attack-seed-input");
    if (analyzerInput && stored) analyzerInput.value = stored;
    if (hashInput && stored) hashInput.value = stored;
    if (attackInput && stored) attackInput.value = stored;
}

window.addEventListener("DOMContentLoaded", async () => {
    bindCopyButtons();
    syncStoredPassword();

    if (document.getElementById("metric-analyzed")) {
        await loadOverviewMetrics();
    }
    if (document.getElementById("analyze-button")) {
        document.getElementById("analyze-button").addEventListener("click", analyzePassword);
        document.getElementById("report-button").addEventListener("click", generateReport);
        document.getElementById("toggle-password").addEventListener("click", () => {
            const input = document.getElementById("password-input");
            const button = document.getElementById("toggle-password");
            const showing = input.type === "text";
            input.type = showing ? "password" : "text";
            button.textContent = showing ? "Show" : "Hide";
        });
    }
    if (document.getElementById("hash-button")) {
        document.getElementById("hash-button").addEventListener("click", generateHashes);
    }
    if (document.getElementById("smart-attack-button")) {
        document.getElementById("smart-attack-button").addEventListener("click", generateSmartAttack);
        document.getElementById("crack-button").addEventListener("click", runAttackDemo);
        await loadAttackLogs();
    }
    if (document.getElementById("analytics-status")) {
        await loadAnalytics();
    }
});
