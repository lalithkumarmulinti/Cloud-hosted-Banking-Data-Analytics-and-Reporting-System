document.addEventListener("DOMContentLoaded", function () {
  // ------------------------------------------------------------------
  // Utilities: Escaping, CSRF, Fetch & Live Toast Notifications
  // ------------------------------------------------------------------
  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  async function postJson(url, payload) {
    return fetch(url, {
      method: "POST",
      headers: {
        "X-CSRF-Token": getCsrfToken(),
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(payload),
    });
  }

  function showToast(message, category) {
    const container = document.getElementById("toastContainer");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = "toast alert-" + (category || "info");
    toast.innerHTML =
      "<span>" +
      escapeHtml(message) +
      '</span><button type="button" class="alert-close" aria-label="Dismiss">&times;</button>';

    const closeBtn = toast.querySelector(".alert-close");
    if (closeBtn) {
      closeBtn.addEventListener("click", function () {
        toast.remove();
      });
    }

    container.appendChild(toast);
    window.setTimeout(function () {
      if (toast.parentNode) toast.remove();
    }, 6500);
  }

  function formatNowTime() {
    return new Date().toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function formatInrClient(val) {
    const num = Number(val || 0);
    return (
      "₹" +
      num.toLocaleString("en-IN", {
        minimumFractionDigits: 2,
        maximumFractionDigits: 2,
      })
    );
  }

  function buildTxRowHtml(tx, options) {
    const includeAccount = Boolean(options && options.includeAccount);
    const includeTxId = Boolean(options && options.includeTxId);
    const includeSign = Boolean(options && options.includeSign);
    const interactive = Boolean(options && options.interactive);
    const showFlagReason = Boolean(options && options.showFlagReason);

    const isCredit = tx.is_credit || tx.type === "DEPOSIT" || tx.type === "TRANSFER_IN";
    const signPrefix = includeSign ? (isCredit ? "+" : "-") : "";
    const amountClass = includeSign ? (isCredit ? "text-success" : "text-danger") : "";
    const badgeClass = "tx-" + String(tx.type || "").toLowerCase();
    const rowAttrs = interactive
      ? ' class="tx-row-interactive ' +
        (tx.flagged ? "row-flagged" : "") +
        '"' +
        ' data-tx-id="' +
        escapeHtml(tx.transaction_id) +
        '"' +
        ' data-account-id="' +
        escapeHtml(tx.account_id) +
        '"' +
        ' data-type="' +
        escapeHtml(tx.type) +
        '"' +
        ' data-counterparty="' +
        escapeHtml(tx.counterparty_account_id || "SELF") +
        '"' +
        ' data-amount="' +
        escapeHtml(tx.amount_formatted) +
        '"' +
        ' data-timestamp="' +
        escapeHtml(tx.timestamp_formatted) +
        '"' +
        ' data-description="' +
        escapeHtml(tx.description || "-") +
        '"' +
        ' data-flagged="' +
        (tx.flagged ? "true" : "false") +
        '"' +
        ' data-flag-reason="' +
        escapeHtml(tx.flag_reason || "") +
        '"'
      : ' class="' + (tx.flagged ? "row-flagged" : "") + '"';

    const complianceHtml = tx.flagged
      ? '<span class="badge badge-warning" title="' +
        escapeHtml(tx.flag_reason || "") +
        '">FLAGGED</span>' +
        (showFlagReason && tx.flag_reason
          ? '<div class="flag-reason">' + escapeHtml(tx.flag_reason) + "</div>"
          : "")
      : '<span class="badge badge-neutral">CLEAR</span>';

    return (
      "<tr" +
      rowAttrs +
      ">" +
      '<td class="mono nowrap">' +
      escapeHtml(tx.timestamp_formatted) +
      "</td>" +
      (includeTxId
        ? '<td class="mono small-text">' + escapeHtml(tx.transaction_id) + "</td>"
        : "") +
      (includeAccount
        ? '<td class="mono fw-semibold">' + escapeHtml(tx.account_id) + "</td>"
        : "") +
      '<td><span class="tx-badge ' +
      escapeHtml(badgeClass) +
      '">' +
      escapeHtml(tx.type) +
      "</span></td>" +
      '<td class="mono">' +
      escapeHtml(tx.counterparty_account_id || "SELF") +
      "</td>" +
      "<td>" +
      escapeHtml(tx.description || "-") +
      "</td>" +
      '<td class="text-right mono fw-semibold ' +
      amountClass +
      '">' +
      signPrefix +
      escapeHtml(tx.amount_formatted) +
      "</td>" +
      "<td>" +
      complianceHtml +
      "</td>" +
      "</tr>"
    );
  }

  // ------------------------------------------------------------------
  // Shared Navigation & Flash Alerts
  // ------------------------------------------------------------------
  const navToggle = document.getElementById("navToggle");
  const navLinks = document.getElementById("navLinks");
  if (navToggle && navLinks) {
    navToggle.addEventListener("click", function () {
      const isOpen = navLinks.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", String(isOpen));
    });
  }

  document.querySelectorAll(".alert-close").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const alertEl = btn.closest(".alert");
      if (alertEl) alertEl.remove();
    });
  });

  // ------------------------------------------------------------------
  // Registration Role & Password Validation
  // ------------------------------------------------------------------
  const roleSelect = document.getElementById("role");
  const analystCodeGroup = document.getElementById("analystCodeGroup");
  if (roleSelect && analystCodeGroup) {
    const syncRoleField = function () {
      analystCodeGroup.classList.toggle("hidden", roleSelect.value !== "analyst");
    };
    roleSelect.addEventListener("change", syncRoleField);
    syncRoleField();
  }

  const registerForm = document.getElementById("registerForm");
  if (registerForm) {
    registerForm.addEventListener("submit", function (event) {
      const pwd = document.getElementById("password");
      const confirmPwd = document.getElementById("confirm_password");
      if (pwd && confirmPwd && pwd.value !== confirmPwd.value) {
        event.preventDefault();
        confirmPwd.setCustomValidity("Passwords do not match.");
        confirmPwd.reportValidity();
      } else if (confirmPwd) {
        confirmPwd.setCustomValidity("");
      }
    });
  }

  // ------------------------------------------------------------------
  // Preset Pills & Client-Side Positive INR Validation
  // ------------------------------------------------------------------
  document.querySelectorAll(".pill-btn").forEach(function (pill) {
    pill.addEventListener("click", function () {
      const targetId = pill.getAttribute("data-target");
      const amountVal = pill.getAttribute("data-amount");
      const targetInput = targetId ? document.getElementById(targetId) : null;
      if (targetInput && amountVal) {
        targetInput.value = amountVal;
        targetInput.dispatchEvent(new Event("input", { bubbles: true }));
        targetInput.focus();
      }
    });
  });

  function validateAmountForm(form) {
    const amountInput = form.querySelector('input[name="amount"]');
    if (amountInput) {
      const parsed = Number(amountInput.value);
      if (!amountInput.value || Number.isNaN(parsed) || parsed <= 0) {
        amountInput.setCustomValidity("Please enter a positive INR amount greater than ₹0.00.");
        amountInput.reportValidity();
        return false;
      }
      amountInput.setCustomValidity("");
    }

    const recipientInput = form.querySelector('input[name="recipient_account_id"]');
    if (recipientInput) {
      const cleaned = recipientInput.value.trim();
      if (!/^\d{10}$/.test(cleaned)) {
        recipientInput.setCustomValidity("Enter a valid 10-digit Indian bank account number.");
        recipientInput.reportValidity();
        return false;
      }
      recipientInput.setCustomValidity("");
    }
    return true;
  }

  document.querySelectorAll(".js-amount-form").forEach(function (form) {
    if (form.classList.contains("js-async-tx-form") || form.classList.contains("js-async-transfer-form")) {
      return;
    }
    form.addEventListener("submit", function (event) {
      if (!validateAmountForm(form)) {
        event.preventDefault();
      }
    });
  });

  // ------------------------------------------------------------------
  // Dynamic Customer Dashboard (/dashboard): Async Deposit/Withdraw + Sync
  // ------------------------------------------------------------------
  const liveBalanceAmount = document.getElementById("liveBalanceAmount");
  const recentTransactionsWrap = document.getElementById("recentTransactionsWrap");
  const dashboardLastSync = document.getElementById("dashboardLastSync");
  const syncDashboardBtn = document.getElementById("syncDashboardBtn");

  function renderRecentTransactions(transactions) {
    if (!recentTransactionsWrap) return;
    if (!transactions || transactions.length === 0) {
      recentTransactionsWrap.innerHTML =
        '<div class="empty-state" id="recentTransactionsEmpty">' +
        "<p>No transactions yet. Use the Deposit form above to add funds in ₹ INR.</p>" +
        "</div>";
      return;
    }

    const rowsHtml = transactions
      .map(function (tx) {
        return buildTxRowHtml(tx, { includeSign: true });
      })
      .join("");

    recentTransactionsWrap.innerHTML =
      '<div class="table-responsive">' +
      '<table class="data-table">' +
      "<thead><tr>" +
      "<th>Timestamp (UTC)</th><th>Type</th><th>Counterparty</th><th>Description</th>" +
      '<th class="text-right">Amount (INR)</th><th>Compliance</th>' +
      "</tr></thead>" +
      '<tbody id="recentTransactionsBody">' +
      rowsHtml +
      "</tbody></table></div>";
  }

  async function syncDashboard() {
    if (!liveBalanceAmount) return;
    try {
      const resp = await fetch("/api/account/summary", {
        headers: { Accept: "application/json" },
      });
      if (!resp.ok) return;
      const data = await resp.json();
      liveBalanceAmount.textContent = data.balance_formatted;
      renderRecentTransactions(data.recent_transactions);
      if (dashboardLastSync) {
        dashboardLastSync.textContent = "Synced " + formatNowTime();
      }
    } catch (_) {
      // Silently ignore transient poll failure
    }
  }

  if (syncDashboardBtn) {
    syncDashboardBtn.addEventListener("click", function () {
      syncDashboard();
      showToast("Account balance and recent ledger refreshed.", "info");
    });
  }

  document.querySelectorAll(".js-async-tx-form").forEach(function (form) {
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (!validateAmountForm(form)) return;

      const apiUrl = form.getAttribute("data-api-url");
      const submitBtn = form.querySelector('button[type="submit"]');
      const originalLabel = submitBtn ? submitBtn.textContent : "";
      if (submitBtn) {
        submitBtn.classList.add("is-loading");
        submitBtn.textContent = "Processing...";
      }

      try {
        const formData = new FormData(form);
        const resp = await postJson(apiUrl, {
          amount: formData.get("amount"),
          description: formData.get("description"),
        });
        const data = await resp.json();
        if (!resp.ok) {
          showToast(data.error || "Transaction failed.", "danger");
          return;
        }

        if (liveBalanceAmount) {
          liveBalanceAmount.textContent = data.balance_formatted;
        }
        form.reset();
        showToast(data.message, data.category || "success");
        await syncDashboard();
      } catch (_) {
        showToast("Network error while submitting transaction.", "danger");
      } finally {
        if (submitBtn) {
          submitBtn.classList.remove("is-loading");
          submitBtn.textContent = originalLabel;
        }
      }
    });
  });

  if (liveBalanceAmount) {
    window.setInterval(syncDashboard, 10000);
  }

  // ------------------------------------------------------------------
  // Dynamic Transfer Page (/transfer): Live Recipient Lookup & Async Transfer
  // ------------------------------------------------------------------
  const recipientInput = document.getElementById("recipient_account_id");
  const recipientLookupStatus = document.getElementById("recipientLookupStatus");
  const transferForm = document.getElementById("transferForm");
  const transferBalanceAmount = document.getElementById("transferBalanceAmount");

  if (recipientInput && recipientLookupStatus) {
    let lookupTimer = null;
    const defaultHint = "Must be an active 10-digit CloudBank account different from your own.";

    recipientInput.addEventListener("input", function () {
      const val = recipientInput.value.trim();
      window.clearTimeout(lookupTimer);

      if (!val) {
        recipientLookupStatus.className = "field-hint";
        recipientLookupStatus.textContent = defaultHint;
        return;
      }

      if (!/^\d{10}$/.test(val)) {
        recipientLookupStatus.className = "field-hint";
        recipientLookupStatus.textContent = "Enter all 10 digits to verify beneficiary...";
        return;
      }

      recipientLookupStatus.className = "field-hint";
      recipientLookupStatus.textContent = "Verifying account " + val + "...";

      lookupTimer = window.setTimeout(async function () {
        try {
          const resp = await fetch("/api/account/lookup/" + encodeURIComponent(val), {
            headers: { Accept: "application/json" },
          });
          const data = await resp.json();
          if (!resp.ok || !data.found) {
            recipientLookupStatus.className = "field-hint lookup-err";
            recipientLookupStatus.textContent = "Account " + val + " not found.";
            return;
          }
          if (data.is_self) {
            recipientLookupStatus.className = "field-hint lookup-err";
            recipientLookupStatus.textContent = "Cannot transfer funds to your own account.";
            return;
          }
          if (!data.is_active) {
            recipientLookupStatus.className = "field-hint lookup-err";
            recipientLookupStatus.textContent = "Account " + val + " is inactive.";
            return;
          }
          recipientLookupStatus.className = "field-hint lookup-ok";
          recipientLookupStatus.textContent = "Verified Beneficiary: " + data.full_name + " (ACTIVE)";
        } catch (_) {
          recipientLookupStatus.className = "field-hint";
          recipientLookupStatus.textContent = defaultHint;
        }
      }, 250);
    });
  }

  if (transferForm && transferForm.classList.contains("js-async-transfer-form")) {
    transferForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (!validateAmountForm(transferForm)) return;

      const apiUrl = transferForm.getAttribute("data-api-url");
      const submitBtn = transferForm.querySelector('button[type="submit"]');
      const originalLabel = submitBtn ? submitBtn.textContent : "";
      if (submitBtn) {
        submitBtn.classList.add("is-loading");
        submitBtn.textContent = "Transferring...";
      }

      try {
        const formData = new FormData(transferForm);
        const resp = await postJson(apiUrl, {
          recipient_account_id: formData.get("recipient_account_id"),
          amount: formData.get("amount"),
          description: formData.get("description"),
        });
        const data = await resp.json();
        if (!resp.ok) {
          showToast(data.error || "Transfer failed.", "danger");
          return;
        }

        if (transferBalanceAmount) {
          transferBalanceAmount.textContent = data.balance_formatted;
        }
        transferForm.reset();
        if (recipientLookupStatus) {
          recipientLookupStatus.className = "field-hint";
          recipientLookupStatus.textContent =
            "Must be an active 10-digit CloudBank account different from your own.";
        }
        const warningEl = document.getElementById("thresholdWarning");
        if (warningEl) warningEl.classList.add("hidden");
        showToast(data.message, data.category || "success");
      } catch (_) {
        showToast("Network error while initiating transfer.", "danger");
      } finally {
        if (submitBtn) {
          submitBtn.classList.remove("is-loading");
          submitBtn.textContent = originalLabel;
        }
      }
    });
  }

  // ------------------------------------------------------------------
  // Dynamic Transaction History (/history): Live Filtering Without Reload
  // ------------------------------------------------------------------
  const historyFilterForm = document.getElementById("historyFilterForm");
  const historyTableWrap = document.getElementById("historyTableWrap");
  const historyCount = document.getElementById("historyCount");
  const historyBalance = document.getElementById("historyBalance");
  const historyExportBtn = document.getElementById("historyExportBtn");
  const historySyncStatus = document.getElementById("historySyncStatus");
  const historyResetBtn = document.getElementById("historyResetBtn");

  if (historyFilterForm && historyTableWrap) {
    let historyDebounce = null;

    function buildFilterQuery(form) {
      const params = new URLSearchParams();
      new FormData(form).forEach(function (val, key) {
        const trimmed = String(val || "").trim();
        if (trimmed) params.set(key, trimmed);
      });
      return params.toString();
    }

    async function refreshHistory() {
      const query = buildFilterQuery(historyFilterForm);
      const apiUrl = historyFilterForm.getAttribute("data-api-url") + (query ? "?" + query : "");
      if (historySyncStatus) historySyncStatus.textContent = "Updating...";

      try {
        const resp = await fetch(apiUrl, { headers: { Accept: "application/json" } });
        if (!resp.ok) return;
        const data = await resp.json();

        if (historyBalance) historyBalance.textContent = data.balance_formatted;
        if (historyCount) historyCount.textContent = String(data.count);
        if (historyExportBtn) {
          const base = historyExportBtn.getAttribute("data-base-url");
          historyExportBtn.setAttribute("href", base + (query ? "?" + query : ""));
        }
        window.history.replaceState(null, "", window.location.pathname + (query ? "?" + query : ""));

        if (!data.transactions || data.transactions.length === 0) {
          historyTableWrap.innerHTML =
            '<div class="empty-state"><p>No transactions match the selected filters.</p></div>';
        } else {
          const rows = data.transactions
            .map(function (tx) {
              return buildTxRowHtml(tx, {
                includeTxId: true,
                includeSign: true,
                showFlagReason: true,
              });
            })
            .join("");
          historyTableWrap.innerHTML =
            '<div class="table-responsive"><table class="data-table"><thead><tr>' +
            "<th>Timestamp (UTC)</th><th>Transaction ID</th><th>Type</th><th>Counterparty</th>" +
            '<th>Description</th><th class="text-right">Amount (INR)</th><th>Status &amp; Reason</th>' +
            "</tr></thead><tbody>" +
            rows +
            "</tbody></table></div>";
        }
        if (historySyncStatus) historySyncStatus.textContent = "Updated " + formatNowTime();
      } catch (_) {
        if (historySyncStatus) historySyncStatus.textContent = "Sync error";
      }
    }

    historyFilterForm.addEventListener("submit", function (event) {
      event.preventDefault();
      refreshHistory();
    });

    historyFilterForm.querySelectorAll("input, select").forEach(function (el) {
      const evtName = el.tagName === "INPUT" && el.type === "text" ? "input" : "change";
      el.addEventListener(evtName, function () {
        window.clearTimeout(historyDebounce);
        historyDebounce = window.setTimeout(refreshHistory, evtName === "input" ? 260 : 50);
      });
    });

    if (historyResetBtn) {
      historyResetBtn.addEventListener("click", function (event) {
        event.preventDefault();
        historyFilterForm.reset();
        historyFilterForm.querySelectorAll("input[type='text'], input[type='date']").forEach(function (el) {
          el.value = "";
        });
        historyFilterForm.querySelectorAll("select").forEach(function (el) {
          el.selectedIndex = 0;
        });
        refreshHistory();
      });
    }
  }

  // ------------------------------------------------------------------
  // Dynamic Analyst Compliance Analytics (/analytics): Live Feed + Charts + Modal
  // ------------------------------------------------------------------
  const analyticsFilterForm = document.getElementById("analyticsFilterForm");
  const analyticsTableWrap = document.getElementById("analyticsTableWrap");

  if (analyticsFilterForm && analyticsTableWrap) {
    let volumeChart = null;
    let trendChart = null;
    let liveFeedEnabled = true;
    let analyticsTimer = null;
    let analyticsDebounce = null;

    const liveFeedToggleBtn = document.getElementById("liveFeedToggleBtn");
    const refreshAnalyticsBtn = document.getElementById("refreshAnalyticsBtn");
    const flaggedToggleBtn = document.getElementById("flaggedToggleBtn");
    const analyticsExportBtn = document.getElementById("analyticsExportBtn");
    const analyticsResetBtn = document.getElementById("analyticsResetBtn");
    const analyticsLastUpdated = document.getElementById("analyticsLastUpdated");

    function initCharts(chartData) {
      if (typeof Chart === "undefined" || !chartData) return;

      const typeCanvas = document.getElementById("volumeByTypeChart");
      if (typeCanvas && chartData.volume_by_type) {
        volumeChart = new Chart(typeCanvas, {
          type: "doughnut",
          data: {
            labels: chartData.volume_by_type.labels,
            datasets: [
              {
                data: chartData.volume_by_type.values,
                backgroundColor: ["#059669", "#dc2626", "#2563eb", "#7c3aed"],
                borderWidth: 2,
                borderColor: "#ffffff",
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
              legend: { position: "bottom" },
              tooltip: {
                callbacks: {
                  label: function (ctx) {
                    return ctx.label + ": " + formatInrClient(ctx.parsed);
                  },
                },
              },
            },
          },
        });
      }

      const trendCanvas = document.getElementById("dailyTrendChart");
      if (trendCanvas && chartData.daily_trend) {
        trendChart = new Chart(trendCanvas, {
          type: "bar",
          data: {
            labels: chartData.daily_trend.labels,
            datasets: [
              {
                label: "Deposits (₹)",
                data: chartData.daily_trend.deposits,
                backgroundColor: "rgba(5, 150, 105, 0.85)",
                borderRadius: 4,
              },
              {
                label: "Withdrawals (₹)",
                data: chartData.daily_trend.withdrawals,
                backgroundColor: "rgba(220, 38, 38, 0.82)",
                borderRadius: 4,
              },
              {
                label: "Transfers (₹)",
                data: chartData.daily_trend.transfers,
                backgroundColor: "rgba(37, 99, 235, 0.85)",
                borderRadius: 4,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
              y: {
                beginAtZero: true,
                ticks: {
                  callback: function (value) {
                    return "₹" + Number(value).toLocaleString("en-IN");
                  },
                },
              },
            },
            plugins: {
              legend: { position: "bottom" },
              tooltip: {
                callbacks: {
                  label: function (ctx) {
                    return ctx.dataset.label + ": " + formatInrClient(ctx.parsed.y);
                  },
                },
              },
            },
          },
        });
      }
    }

    initCharts(window.__CLOUDBANK_INITIAL_CHART_DATA__);

    function getAnalyticsQuery() {
      const params = new URLSearchParams();
      new FormData(analyticsFilterForm).forEach(function (val, key) {
        const trimmed = String(val || "").trim();
        if (trimmed) params.set(key, trimmed);
      });
      return params.toString();
    }

    function syncFlaggedToggleUi(flaggedCount) {
      if (!flaggedToggleBtn) return;
      const flaggedSelect = analyticsFilterForm.querySelector('select[name="flagged"]');
      const isFlaggedOnly = flaggedSelect && flaggedSelect.value === "true";
      flaggedToggleBtn.className = "btn " + (isFlaggedOnly ? "btn-outline" : "btn-warning");
      if (isFlaggedOnly) {
        flaggedToggleBtn.textContent = "Show All Transactions";
      } else {
        flaggedToggleBtn.innerHTML =
          'Flagged Only (<span id="flaggedBtnCount">' + escapeHtml(flaggedCount) + "</span>)";
      }
    }

    async function refreshAnalytics(showFeedback) {
      const query = getAnalyticsQuery();
      const apiUrl = analyticsFilterForm.getAttribute("data-api-url") + (query ? "?" + query : "");
      try {
        const resp = await fetch(apiUrl, { headers: { Accept: "application/json" } });
        if (!resp.ok) return;
        const data = await resp.json();

        const kpis = data.kpis;
        const setText = function (id, val) {
          const el = document.getElementById(id);
          if (el) el.textContent = val;
        };
        setText("kpiActiveAccounts", kpis.active_accounts_count);
        setText("kpiSystemBalance", kpis.total_system_balance_formatted);
        setText("kpiDeposits", kpis.total_deposits_formatted);
        setText("kpiWithdrawals", kpis.total_withdrawals_formatted);
        setText("kpiTransfers", kpis.total_transfer_volume_formatted);
        setText("kpiFlagged", kpis.flagged_count);
        setText("kpiTxTotal", kpis.total_tx_count);
        setText("analyticsCount", data.count);

        syncFlaggedToggleUi(kpis.flagged_count);

        if (analyticsExportBtn) {
          const base = analyticsExportBtn.getAttribute("data-base-url");
          analyticsExportBtn.setAttribute("href", base + (query ? "?" + query : ""));
        }
        window.history.replaceState(null, "", window.location.pathname + (query ? "?" + query : ""));

        if (volumeChart && data.chart_data && data.chart_data.volume_by_type) {
          volumeChart.data.labels = data.chart_data.volume_by_type.labels;
          volumeChart.data.datasets[0].data = data.chart_data.volume_by_type.values;
          volumeChart.update("none");
        }
        if (trendChart && data.chart_data && data.chart_data.daily_trend) {
          trendChart.data.labels = data.chart_data.daily_trend.labels;
          trendChart.data.datasets[0].data = data.chart_data.daily_trend.deposits;
          trendChart.data.datasets[1].data = data.chart_data.daily_trend.withdrawals;
          trendChart.data.datasets[2].data = data.chart_data.daily_trend.transfers;
          trendChart.update("none");
        }

        if (!data.transactions || data.transactions.length === 0) {
          analyticsTableWrap.innerHTML =
            '<div class="empty-state"><p>No system transactions found for the current filter criteria.</p></div>';
        } else {
          const rows = data.transactions
            .map(function (tx) {
              return buildTxRowHtml(tx, {
                includeAccount: true,
                interactive: true,
                showFlagReason: true,
              });
            })
            .join("");
          analyticsTableWrap.innerHTML =
            '<div class="table-responsive"><table class="data-table"><thead><tr>' +
            "<th>Timestamp (UTC)</th><th>Account ID</th><th>Type</th><th>Counterparty</th>" +
            '<th>Description</th><th class="text-right">Amount (INR)</th><th>Compliance Flag</th>' +
            '</tr></thead><tbody id="analyticsTableBody">' +
            rows +
            "</tbody></table></div>";
        }

        if (analyticsLastUpdated) {
          analyticsLastUpdated.textContent = "Updated " + formatNowTime();
        }
        if (showFeedback) {
          showToast("Compliance analytics synchronized.", "info");
        }
      } catch (_) {
        if (analyticsLastUpdated) analyticsLastUpdated.textContent = "Sync paused";
      }
    }

    function startAnalyticsPolling() {
      window.clearInterval(analyticsTimer);
      if (liveFeedEnabled) {
        analyticsTimer = window.setInterval(function () {
          refreshAnalytics(false);
        }, 5000);
      }
    }
    startAnalyticsPolling();

    if (liveFeedToggleBtn) {
      liveFeedToggleBtn.addEventListener("click", function () {
        liveFeedEnabled = !liveFeedEnabled;
        liveFeedToggleBtn.innerHTML =
          '<span class="live-dot ' +
          (liveFeedEnabled ? "" : "paused") +
          '" aria-hidden="true"></span> Live Feed: ' +
          (liveFeedEnabled ? "ON" : "PAUSED");
        startAnalyticsPolling();
      });
    }

    if (refreshAnalyticsBtn) {
      refreshAnalyticsBtn.addEventListener("click", function () {
        refreshAnalytics(true);
      });
    }

    if (flaggedToggleBtn) {
      flaggedToggleBtn.addEventListener("click", function () {
        const flaggedSelect = analyticsFilterForm.querySelector('select[name="flagged"]');
        if (!flaggedSelect) return;
        flaggedSelect.value = flaggedSelect.value === "true" ? "" : "true";
        refreshAnalytics(false);
      });
    }

    analyticsFilterForm.addEventListener("submit", function (event) {
      event.preventDefault();
      refreshAnalytics(false);
    });

    analyticsFilterForm.querySelectorAll("input, select").forEach(function (el) {
      const evtName = el.tagName === "INPUT" && el.type === "text" ? "input" : "change";
      el.addEventListener(evtName, function () {
        window.clearTimeout(analyticsDebounce);
        analyticsDebounce = window.setTimeout(function () {
          refreshAnalytics(false);
        }, evtName === "input" ? 260 : 50);
      });
    });

    if (analyticsResetBtn) {
      analyticsResetBtn.addEventListener("click", function (event) {
        event.preventDefault();
        analyticsFilterForm.querySelectorAll("input[type='text'], input[type='date']").forEach(function (el) {
          el.value = "";
        });
        analyticsFilterForm.querySelectorAll("select").forEach(function (el) {
          el.selectedIndex = 0;
        });
        refreshAnalytics(false);
      });
    }

    // Transaction Inspector Modal (event delegation for dynamically updated rows)
    const txModal = document.getElementById("txInspectorModal");
    const txModalClose = document.getElementById("txModalClose");
    const txModalBody = document.getElementById("txModalBody");

    if (txModal && txModalBody) {
      analyticsTableWrap.addEventListener("click", function (event) {
        const row = event.target.closest(".tx-row-interactive");
        if (!row) return;
        const isFlagged = row.getAttribute("data-flagged") === "true";
        const flagReason = row.getAttribute("data-flag-reason") || "None";
        txModalBody.innerHTML =
          "<dt>Transaction ID</dt><dd class='mono'>" +
          escapeHtml(row.getAttribute("data-tx-id")) +
          "</dd>" +
          "<dt>Account ID</dt><dd class='mono'>" +
          escapeHtml(row.getAttribute("data-account-id")) +
          "</dd>" +
          "<dt>Timestamp (UTC)</dt><dd class='mono'>" +
          escapeHtml(row.getAttribute("data-timestamp")) +
          "</dd>" +
          "<dt>Type</dt><dd>" +
          escapeHtml(row.getAttribute("data-type")) +
          "</dd>" +
          "<dt>Amount (INR)</dt><dd class='mono fw-semibold'>" +
          escapeHtml(row.getAttribute("data-amount")) +
          "</dd>" +
          "<dt>Counterparty</dt><dd class='mono'>" +
          escapeHtml(row.getAttribute("data-counterparty")) +
          "</dd>" +
          "<dt>Description</dt><dd>" +
          escapeHtml(row.getAttribute("data-description")) +
          "</dd>" +
          "<dt>Compliance Status</dt><dd>" +
          (isFlagged
            ? '<span class="badge badge-warning">FLAGGED</span>'
            : '<span class="badge badge-neutral">CLEAR</span>') +
          "</dd>" +
          "<dt>Flag Reason</dt><dd>" +
          escapeHtml(flagReason) +
          "</dd>";
        txModal.classList.remove("hidden");
      });

      if (txModalClose) {
        txModalClose.addEventListener("click", function () {
          txModal.classList.add("hidden");
        });
      }
      txModal.addEventListener("click", function (event) {
        if (event.target === txModal) {
          txModal.classList.add("hidden");
        }
      });
    }
  }
});
