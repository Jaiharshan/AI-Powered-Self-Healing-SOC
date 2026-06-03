(() => {
  const toastEl = document.getElementById("toast");
  let toastTimer = null;

  function escapeHTML(str) {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function showToast(title, body, kind) {
    if (!toastEl) return;

    toastEl.className = "toast";
    if (kind === "ok") toastEl.classList.add("toast-ok");
    if (kind === "bad") toastEl.classList.add("toast-bad");

    toastEl.innerHTML = `
      <div class="toast-title">${escapeHTML(title)}</div>
      <div class="toast-body">${escapeHTML(body || "")}</div>
    `;

    toastEl.classList.add("toast-show");

    if (toastTimer) window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => {
      toastEl.classList.remove("toast-show");
    }, 2800);
  }

  async function postJSON(url, payload) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });

    let data = null;
    try {
      data = await resp.json();
    } catch (_e) {
    }

    if (!resp.ok) {
      const message =
        (data && (data.error || data.message)) || `HTTP ${resp.status} ${resp.statusText}`;
      throw new Error(message);
    }

    return data;
  }

  function setFeedbackPill(tr, label) {
    const pill = tr.querySelector("[data-feedback-pill]");
    if (!pill) return;

    pill.textContent = label;

    pill.classList.remove("pill-fb-tp", "pill-fb-fp", "pill-fb-unknown");
    const cls = `pill-fb-${String(label).toLowerCase()}`;
    pill.classList.add(cls);
  }

  // Feedback buttons (TP / FP)
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-feedback]");
    if (!btn) return;

    const wrap = btn.closest("[data-alert-id]");
    if (!wrap) return;

    const alertId = wrap.getAttribute("data-alert-id");
    const label = btn.getAttribute("data-feedback");
    if (!alertId || !label) return;

    const tr = btn.closest("tr");
    const wasDisabled = btn.disabled;
    btn.disabled = true;

    try {
      await postJSON(`/feedback/${encodeURIComponent(alertId)}`, { label });
      if (tr) setFeedbackPill(tr, label);
      showToast("Feedback Saved", `Alert #${alertId} marked as ${label}.`, "ok");
    } catch (err) {
      showToast("Feedback Failed", err && err.message ? err.message : "Unknown error", "bad");
    } finally {
      btn.disabled = wasDisabled;
    }
  });

  // Self-heal runner (in-page)
  const selfHealBtn = document.getElementById("selfHealBtn");
  const selfHealOut = document.getElementById("selfHealResult");

  if (selfHealBtn && selfHealOut) {
    selfHealBtn.addEventListener("click", async () => {
      const prevText = selfHealBtn.textContent;
      selfHealBtn.disabled = true;
      selfHealBtn.textContent = "Running...";

      try {
        const data = await postJSON("/self_heal", {});
        const actions = (data && data.actions) || [];

        if (!actions.length) {
          selfHealOut.classList.add("empty");
          selfHealOut.textContent = "No actions this cycle.";
        } else {
          selfHealOut.classList.remove("empty");
          selfHealOut.innerHTML = `
            <ul>
              ${actions.map((a) => `<li>${escapeHTML(a)}</li>`).join("")}
            </ul>
            <div class="muted" style="margin-top:10px;">
              Tip: refresh the page to see updated tables.
            </div>
          `;
        }

        showToast("Self-Heal Complete", `Ran ${actions.length} action(s).`, "ok");
      } catch (err) {
        selfHealOut.classList.add("empty");
        selfHealOut.textContent = "Self-heal failed. Check server logs.";
        showToast("Self-Heal Failed", err && err.message ? err.message : "Unknown error", "bad");
      } finally {
        selfHealBtn.disabled = false;
        selfHealBtn.textContent = prevText;
      }
    });
  }

  // Reset DB confirmation
  document.querySelectorAll("form[data-confirm-reset]").forEach((form) => {
    form.addEventListener("submit", (e) => {
      const ok = window.confirm("Reset the database? This deletes alerts and blocked IPs.");
      if (!ok) e.preventDefault();
    });
  });
})();

