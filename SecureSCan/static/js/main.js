const severityIcons = {
  Critical: "bi-x-octagon-fill",
  High:     "bi-exclamation-triangle-fill",
  Medium:   "bi-exclamation-circle-fill",
  Low:      "bi-info-circle-fill",
};

function show(id)  { document.getElementById(id).classList.remove("d-none"); }
function hide(id)  { document.getElementById(id).classList.add("d-none"); }

async function startScan() {
  const url = document.getElementById("urlInput").value.trim();
  const errBox = document.getElementById("inputError");

  errBox.classList.add("d-none");
  hide("results");
  hide("allClear");

  if (!url) {
    errBox.textContent = "Please enter a URL before scanning.";
    errBox.classList.remove("d-none");
    return;
  }

  show("loader");
  document.getElementById("scanBtn").disabled = true;

  try {
    const res = await fetch("/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    const data = await res.json();
    hide("loader");

    if (data.error) {
      errBox.textContent = data.error;
      errBox.classList.remove("d-none");
      return;
    }

    renderResults(data);

  } catch (e) {
    hide("loader");
    errBox.textContent = "An unexpected error occurred. Please try again.";
    errBox.classList.remove("d-none");
  } finally {
    document.getElementById("scanBtn").disabled = false;
  }
}

function renderResults(data) {
  if (data.total === 0) {
    show("allClear");
    return;
  }

  // summary cards
  const summaryEl = document.getElementById("summaryCards");
  summaryEl.innerHTML = "";
  const sevOrder = ["Critical", "High", "Medium", "Low"];

  sevOrder.forEach(sev => {
    const count = data.summary[sev] || 0;
    summaryEl.innerHTML += `
      <div class="col-6 col-md-3">
        <div class="summary-card ${sev}">
          <div class="fs-1 fw-bold">${count}</div>
          <div class="fw-semibold">${sev}</div>
        </div>
      </div>`;
  });

  // findings
  const container = document.getElementById("findingsContainer");
  container.innerHTML = "";

  const sorted = [...data.findings].sort((a, b) =>
    sevOrder.indexOf(a.severity) - sevOrder.indexOf(b.severity)
  );

  sorted.forEach(f => {
    const icon = severityIcons[f.severity] || "bi-question-circle";
    container.innerHTML += `
      <div class="finding-card ${f.severity} p-3 mb-3">
        <div class="d-flex align-items-center justify-content-between mb-1">
          <span class="fw-semibold">
            <i class="bi ${icon} me-2"></i>${f.check}
          </span>
          <span class="severity-badge badge-${f.severity}">${f.severity}</span>
        </div>
        <p class="text-muted mb-0 small">${f.description}</p>
      </div>`;
  });

  show("results");
}

// allow pressing Enter to trigger scan
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("urlInput").addEventListener("keypress", e => {
    if (e.key === "Enter") startScan();
  });
});
