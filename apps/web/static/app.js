window.PodPilotPage.register("app.js", (page) => {
(() => {
  // Keep all rows available to exports, but show at most twenty at once.
  document.querySelectorAll(".resource-table-wrap").forEach((wrap) => {
    const table = wrap.querySelector("table");
    if (!table) return;
    const sizeTable = () => {
      const rows = table.tBodies[0]?.rows;
      if (!rows || rows.length <= 20) { wrap.style.maxHeight = "none"; return; }
      const top = table.getBoundingClientRect().top;
      const bottom = rows[19].getBoundingClientRect().bottom;
      if (bottom > top) wrap.style.maxHeight = `${Math.ceil(bottom - top) + 2}px`;
      wrap.tabIndex = 0;
      wrap.setAttribute("role", "region");
      if (!wrap.hasAttribute("aria-label")) wrap.setAttribute("aria-label", `Scrollable table: ${rows.length} rows`);
    };
    const observer = new ResizeObserver(sizeTable);
    observer.observe(table);
    page.cleanup(() => observer.disconnect());
    sizeTable();
  });
  const connectorMenu = document.querySelector(".connector-admin-menu");
  if (connectorMenu) {
    const summary = connectorMenu.querySelector("summary");
    const positionMenu = () => {
      connectorMenu.style.setProperty("--connector-menu-height", `${Math.max(60, summary.getBoundingClientRect().top - 14)}px`);
    };
    page.on(connectorMenu, "toggle", positionMenu);
    page.on(window, "resize", positionMenu);
    page.on(document, "click", (event) => {
      if (!connectorMenu.contains(event.target) || event.target.closest(".connector-admin-panel a")) connectorMenu.open = false;
    });
    page.on(document, "keydown", (event) => {
      if (event.key === "Escape" && connectorMenu.open) {
        connectorMenu.open = false;
        summary.focus();
        event.preventDefault();
      }
    });
    page.on(document, "focusin", (event) => {
      if (!connectorMenu.contains(event.target)) connectorMenu.open = false;
    });
    positionMenu();
  }
  const sidebarGrip = document.querySelector(".sidebar-resizer");
  const sidebar = document.querySelector(".sidebar");
  const sidebarWidthKey = "podpilot-sidebar-width";
  if (sidebarGrip && sidebar) {
    const maxWidth = () => Math.min(480, Math.floor(window.innerWidth * .45));
    const applyWidth = (width) => {
      const value = Math.max(200, Math.min(maxWidth(), Math.round(width)));
      document.documentElement.style.setProperty("--sidebar-user-width", `${value}px`);
      sidebarGrip.setAttribute("aria-valuenow", String(value));
      sidebarGrip.setAttribute("aria-valuemax", String(maxWidth()));
      try { localStorage.setItem(sidebarWidthKey, String(value)); } catch (_) {}
    };
    let dragging = false;
    page.on(sidebarGrip, "pointerdown", (event) => {
      if (event.button !== 0) return;
      dragging = true;
      sidebarGrip.setPointerCapture(event.pointerId);
      event.preventDefault();
    });
    page.on(sidebarGrip, "pointermove", (event) => {
      if (dragging) applyWidth(event.clientX - sidebar.getBoundingClientRect().left);
    });
    page.on(sidebarGrip, "pointerup", () => { dragging = false; });
    page.on(sidebarGrip, "lostpointercapture", () => { dragging = false; });
    const resetWidth = () => {
      document.documentElement.style.removeProperty("--sidebar-user-width");
      try { localStorage.removeItem(sidebarWidthKey); } catch (_) {}
      sidebarGrip.setAttribute("aria-valuenow", String(Math.round(sidebar.getBoundingClientRect().width)));
    };
    page.on(sidebarGrip, "dblclick", resetWidth);
    page.on(sidebarGrip, "keydown", (event) => {
      if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
        event.preventDefault();
        applyWidth(sidebar.getBoundingClientRect().width + (event.key === "ArrowRight" ? 10 : -10));
      } else if (event.key === "Home") { event.preventDefault(); resetWidth(); }
    });
    sidebarGrip.setAttribute("aria-valuenow", String(Math.round(sidebar.getBoundingClientRect().width)));
    page.on(window, "resize", () => {
      const saved = parseInt(document.documentElement.style.getPropertyValue("--sidebar-user-width"), 10);
      if (window.innerWidth > 640 && Number.isFinite(saved)) applyWidth(saved);
    });
  }
  const themePreferenceKey = "podpilot-color-theme";
  const supportedThemes = new Set(["classic", "dark", "light", "medium-light", "cibc-red", "orange", "grafana-compact"]);
  let activeTheme = supportedThemes.has(document.documentElement.dataset.theme)
    ? document.documentElement.dataset.theme : "classic";
  try {
    const savedTheme = window.localStorage.getItem(themePreferenceKey);
    if (supportedThemes.has(savedTheme)) activeTheme = savedTheme;
  } catch (_error) { /* Preference storage is optional. */ }
  document.documentElement.dataset.theme = activeTheme;

  // Orange folds advanced settings; other themes retain their expanded layout.
  const configDisclosures = Array.from(document.querySelectorAll('[data-orange-disclosure]'));
  let disclosureTheme = null;
  const orangeDisclosureState = new WeakMap();
  const syncConfigDisclosures = (theme) => {
    if (theme === disclosureTheme) return;
    configDisclosures.forEach((details) => {
      if (disclosureTheme === 'orange') orangeDisclosureState.set(details, details.open);
      details.open = theme === 'orange' ? (orangeDisclosureState.get(details) ?? false) : true;
    });
    disclosureTheme = theme;
  };
  syncConfigDisclosures(activeTheme);
  page.on(document, 'invalid', (event) => {
    if (!(event.target instanceof Element)) return;
    let parent = event.target.parentElement;
    while (parent) {
      if (parent instanceof HTMLDetailsElement) parent.open = true;
      parent = parent.parentElement;
    }
  }, true);

  const modelTlsSelect = document.querySelector('[data-model-tls-mode]');
  if (modelTlsSelect instanceof HTMLSelectElement) {
    const customCaField = document.querySelector('[data-model-custom-ca]');
    const tlsWarning = document.querySelector('[data-model-tls-warning]');
    const syncModelTlsFields = () => {
      const mode = modelTlsSelect.value;
      if (customCaField) customCaField.hidden = mode !== 'custom_ca';
      if (tlsWarning) tlsWarning.hidden = mode !== 'insecure' && mode !== 'plaintext';
    };
    syncModelTlsFields();
    modelTlsSelect.addEventListener('change', syncModelTlsFields);
  }

  const themeOptions = Array.from(document.querySelectorAll("[data-theme-option]"));
  const applyTheme = (nextTheme) => {
    const resolvedTheme = supportedThemes.has(nextTheme) ? nextTheme : "classic";
    document.documentElement.dataset.theme = resolvedTheme;
    syncConfigDisclosures(resolvedTheme);
    themeOptions.forEach((option) => {
      option.setAttribute("aria-pressed", String(option.dataset.themeOption === resolvedTheme));
    });
    try { window.localStorage.setItem(themePreferenceKey, resolvedTheme); } catch (_error) { /* Preference storage is optional. */ }
  };
  themeOptions.forEach((themeOption) => {
    themeOption.setAttribute("aria-pressed", String(themeOption.dataset.themeOption === activeTheme));
    themeOption.addEventListener("click", () => applyTheme(themeOption.dataset.themeOption));
  });

  const renderTime = document.querySelector("#render-time");
  if (renderTime) {
    const parsed = new Date(renderTime.dateTime);
    if (!Number.isNaN(parsed.valueOf())) {
      renderTime.textContent = new Intl.DateTimeFormat(undefined, {
        dateStyle: "medium",
        timeStyle: "medium",
        timeZone: "UTC",
      }).format(parsed) + " UTC";
    }
  }

  const csrf = document.querySelector('meta[name="podpilot-csrf"]')?.content;
  const toast = document.querySelector("#action-toast");
  let toastTimeoutId = null;
  const showToast = (message, tone = "error", timeout = 8000) => {
    if (!toast) return;
    if (toastTimeoutId !== null) window.clearTimeout(toastTimeoutId);
    toast.replaceChildren();
    const copy = document.createElement("span");
    copy.textContent = message;
    const dismiss = document.createElement("button");
    dismiss.type = "button";
    dismiss.className = "toast-dismiss";
    dismiss.setAttribute("aria-label", "Dismiss notification");
    dismiss.textContent = "×";
    dismiss.addEventListener("click", () => { toast.hidden = true; });
    toast.append(copy, dismiss);
    toast.classList.toggle("success", tone === "success");
    toast.classList.toggle("warning", tone === "warning");
    toast.hidden = false;
    if (timeout > 0) {
      toastTimeoutId = page.timeout(() => {
        toast.hidden = true;
        toastTimeoutId = null;
      }, timeout);
    }
  };
  const pendingNotice = window.sessionStorage.getItem("podpilot-action-notice");
  if (pendingNotice && toast) {
    window.sessionStorage.removeItem("podpilot-action-notice");
    try {
      const notice = JSON.parse(pendingNotice);
      if (notice.message) {
        showToast(notice.message, notice.tone, notice.tone === "success" ? 5000 : 8000);
      }
      if (notice.focus === "probe-diagnostics") {
        const diagnostics = document.querySelector(".probe-diagnostics");
        if (diagnostics) diagnostics.open = true;
      }
    } catch (_error) {
      window.sessionStorage.removeItem("podpilot-action-notice");
    }
  }
  const nearScrollEnd = (element) => !element || element.scrollHeight - element.clientHeight - element.scrollTop <= 48;
  const chatScrollRestoreKey = `podpilot-chat-completion-scroll:${window.location.pathname}`;
  const latestThread = document.querySelector(".ask-thread[data-scroll-latest]");
  if (latestThread) {
    let restoredTop = null;
    try {
      const saved = JSON.parse(window.sessionStorage.getItem(chatScrollRestoreKey) || "null");
      window.sessionStorage.removeItem(chatScrollRestoreKey);
      if (saved && Date.now() - saved.at < 60000 && Number.isFinite(saved.top)) restoredTop = saved.top;
    } catch (_error) { /* Scroll restoration is optional. */ }
    window.requestAnimationFrame(() => {
      if (latestThread.isConnected) latestThread.scrollTop = restoredTop ?? latestThread.scrollHeight;
    });
  }
  document.querySelectorAll(".analyze-button").forEach((button) => {
    button.addEventListener("click", async () => {
      if (!csrf || !button.dataset.analyzeUrl) return;
      button.disabled = true;
      button.textContent = "Analyzing…";
      try {
        const response = await page.fetch(button.dataset.analyzeUrl, {
          method: "POST",
          headers: {"X-PodPilot-CSRF": csrf},
          credentials: "same-origin",
        });
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.detail || "The investigation could not be created.");
        }
        window.location.assign(response.url);
      } catch (error) {
        if (toast) {
          toast.textContent = error.message;
          toast.hidden = false;
        }
        button.disabled = false;
        button.textContent = "Analyze";
      }
    });
  });

  const settingsForm = document.querySelector("#model-settings-form");
  const probeButton = document.querySelector("#probe-model");
  const sendSettingsRequest = async (url, body) => {
    let response;
    try {
      response = await page.fetch(url, {
        method: "POST",
        headers: {"X-PodPilot-CSRF": csrf, "Content-Type": "application/x-www-form-urlencoded"},
        credentials: "same-origin",
        body,
      });
    } catch (_error) {
      throw new Error(
        "PodPilot did not return a response. Check the Route/OAuth proxy and the API pod logs, then try again.",
      );
    }
    const responseText = await response.text();
    let payload = {};
    try { payload = responseText ? JSON.parse(responseText) : {}; } catch (_error) { /* proxy text */ }
    if (!response.ok) {
      const proxyDetail = responseText && !responseText.trimStart().startsWith("<")
        ? responseText.trim().slice(0, 500)
        : "";
      throw new Error(payload.detail || proxyDetail || `PodPilot request failed (HTTP ${response.status}).`);
    }
    return payload;
  };
  if (settingsForm?.dataset.saveUrl) {
    const reasoningChecks = Array.from(
      settingsForm.querySelectorAll('input[name^="reasoning_effort_"]'),
    );
    const defaultReasoning = settingsForm.querySelector('select[name="default_reasoning_effort"]');
    const syncReasoningDefaults = () => {
      if (!defaultReasoning) return;
      const enabled = new Set(
        reasoningChecks.filter((item) => item.checked).map((item) => item.name.replace("reasoning_effort_", "")),
      );
      Array.from(defaultReasoning.options).forEach((option) => {
        option.disabled = Boolean(option.value) && !enabled.has(option.value);
      });
      if (defaultReasoning.value && !enabled.has(defaultReasoning.value)) {
        defaultReasoning.value = "";
      }
    };
    reasoningChecks.forEach((item) => item.addEventListener("change", syncReasoningDefaults));
    syncReasoningDefaults();
    settingsForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const submit = settingsForm.querySelector('button[type="submit"]');
      if (submit) { submit.disabled = true; submit.textContent = "Saving…"; }
      try {
        const payload = await sendSettingsRequest(settingsForm.dataset.saveUrl, new URLSearchParams(new FormData(settingsForm)));
        window.location.assign(`/settings/model?edit=${encodeURIComponent(payload.profile_id)}`);
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        if (submit) { submit.disabled = false; submit.textContent = "Save profile"; }
      }
    });
  }

  if (probeButton?.dataset.probeUrl) {
    probeButton.addEventListener("click", async () => {
      probeButton.disabled = true;
      probeButton.textContent = "Testing…";
      try {
        const payload = await sendSettingsRequest(probeButton.dataset.probeUrl, "");
        const notice = payload.status === "ready"
          ? {tone: "success", message: "Connection test passed. This model is ready for PodPilot workflows."}
          : {focus: "probe-diagnostics"};
        window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify(notice));
        window.location.reload();
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        probeButton.disabled = false;
        probeButton.textContent = "Test connection";
      }
    });
  }
  document.querySelectorAll(".model-action").forEach((button) => {
    button.addEventListener("click", async () => {
      if (!csrf || !button.dataset.actionUrl) return;
      if (button.dataset.confirm && !window.confirm(button.dataset.confirm)) return;
      button.disabled = true;
      try {
        const payload = await sendSettingsRequest(button.dataset.actionUrl, "");
        if (button.dataset.actionKind === "delete") {
          const message = Object.prototype.hasOwnProperty.call(payload, "activated_profile_id")
            ? payload.activated_profile_id
              ? "Model deleted. Another ready model was activated automatically."
              : "Model deleted. PodPilot will run without AI until a model is configured and activated."
            : "Model deleted.";
          window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify({tone: "success", message}));
        }
        window.location.assign("/settings/model");
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        button.disabled = false;
      }
    });
  });

  const embeddingForm = document.querySelector("#embedding-settings-form");
  if (embeddingForm?.dataset.saveUrl) {
    const embTlsSelect = embeddingForm.querySelector("[data-embedding-tls-mode]");
    const embCustomCa = embeddingForm.querySelector("[data-embedding-custom-ca]");
    const embTlsWarning = embeddingForm.querySelector("[data-embedding-tls-warning]");
    const syncEmbeddingTls = () => {
      if (!embTlsSelect) return;
      const mode = embTlsSelect.value;
      if (embCustomCa) embCustomCa.hidden = mode !== "custom_ca";
      if (embTlsWarning) embTlsWarning.hidden = mode !== "insecure" && mode !== "plaintext";
    };
    embTlsSelect?.addEventListener("change", syncEmbeddingTls);
    syncEmbeddingTls();
    embeddingForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const submit = embeddingForm.querySelector('button[type="submit"]');
      if (submit) { submit.disabled = true; submit.textContent = "Saving…"; }
      try {
        await sendSettingsRequest(embeddingForm.dataset.saveUrl, new URLSearchParams(new FormData(embeddingForm)));
        window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify({
          tone: "success",
          message: "Embeddings endpoint saved. Click Test embeddings to enable hybrid vector search.",
        }));
        window.location.assign("/settings/model#embeddings-settings");
        window.location.reload();
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        if (submit) { submit.disabled = false; submit.textContent = "Save embeddings"; }
      }
    });
  }
  const probeEmbeddingButton = document.querySelector("#probe-embedding");
  if (probeEmbeddingButton?.dataset.probeUrl) {
    probeEmbeddingButton.addEventListener("click", async () => {
      probeEmbeddingButton.disabled = true;
      probeEmbeddingButton.textContent = "Testing…";
      try {
        const payload = await sendSettingsRequest(probeEmbeddingButton.dataset.probeUrl, "");
        const notice = payload.status === "ready"
          ? {tone: "success", message: `Embeddings test passed (${payload.dimensions || "?"}-dim). Hybrid search is active for Cluster Memory.`}
          : {tone: "danger", message: payload.last_error || "Embeddings test failed."};
        window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify(notice));
        window.location.reload();
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        probeEmbeddingButton.disabled = false;
        probeEmbeddingButton.textContent = "Test embeddings";
      }
    });
  }
  const deleteEmbeddingButton = document.querySelector("#delete-embedding");
  if (deleteEmbeddingButton?.dataset.deleteUrl) {
    deleteEmbeddingButton.addEventListener("click", async () => {
      if (deleteEmbeddingButton.dataset.confirm && !window.confirm(deleteEmbeddingButton.dataset.confirm)) return;
      deleteEmbeddingButton.disabled = true;
      try {
        await sendSettingsRequest(deleteEmbeddingButton.dataset.deleteUrl, "");
        window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify({
          tone: "success",
          message: "Embeddings endpoint removed. Cluster Memory is using lexical FTS5 search.",
        }));
        window.location.assign("/settings/model#embeddings-settings");
        window.location.reload();
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        deleteEmbeddingButton.disabled = false;
      }
    });
  }

  const setupTagEditor = (form, {onChange} = {}) => {
    const tagEditor = form?.querySelector("[data-tag-editor]");
    if (!tagEditor) return {commit: () => true, tags: new Map()};
    const tagInput = tagEditor.querySelector("[data-tag-input]");
    const tagList = tagEditor.querySelector("[data-tag-list]");
    const tagValue = form.querySelector("[data-tags-value]");
    const tagError = form.querySelector("[data-tag-error]");
    const tags = new Map();
    const showError = (message = "") => {
      if (!tagError) return;
      tagError.textContent = message;
      tagError.hidden = !message;
    };
    const sync = () => {
      if (tagValue) {
        tagValue.value = JSON.stringify(Object.fromEntries(
          Array.from(tags.entries()).sort(([left], [right]) => left.localeCompare(right)),
        ));
      }
      tagList?.replaceChildren();
      tags.forEach((value, key) => {
        const chip = document.createElement("span");
        chip.className = "tag-chip";
        const copy = document.createElement("span");
        copy.textContent = value ? `${key}:${value}` : key;
        const remove = document.createElement("button");
        remove.type = "button";
        remove.setAttribute("aria-label", `Remove tag ${copy.textContent}`);
        remove.textContent = "×";
        remove.addEventListener("click", () => {
          tags.delete(key);
          sync();
          tagInput?.focus();
        });
        chip.append(copy, remove);
        tagList?.append(chip);
      });
      onChange?.(tags);
    };
    const add = (rawTag) => {
      const tag = rawTag.trim();
      if (!tag) return true;
      const separator = tag.indexOf(":");
      const key = (separator === -1 ? tag : tag.slice(0, separator)).trim();
      const value = (separator === -1 ? "" : tag.slice(separator + 1)).trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/.test(key)) {
        showError("Tag names may use letters, numbers, dots, underscores, and hyphens.");
        return false;
      }
      if (separator !== -1 && !value) {
        showError("Add a value after the colon, or remove the colon for a single-word tag.");
        return false;
      }
      if (value && !/^[A-Za-z0-9][A-Za-z0-9_.:/ -]{0,126}$/.test(value)) {
        showError("Tag values may use letters, numbers, spaces, dots, underscores, slashes, colons, and hyphens.");
        return false;
      }
      if (!tags.has(key) && tags.size >= 30) {
        showError("A tag set can contain at most 30 tags.");
        return false;
      }
      tags.set(key, value);
      showError();
      sync();
      return true;
    };
    const commit = () => {
      if (!tagInput?.value.trim()) return true;
      const rawTags = tagInput.value.split(",").map((item) => item.trim()).filter(Boolean);
      for (const rawTag of rawTags) {
        if (!add(rawTag)) return false;
      }
      tagInput.value = "";
      return true;
    };
    try {
      Object.entries(JSON.parse(tagEditor.dataset.tags || "{}")).forEach(([key, value]) => {
        tags.set(String(key), String(value));
      });
    } catch (_error) { /* server data is validated before rendering */ }
    sync();
    tagInput?.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === ",") {
        event.preventDefault();
        commit();
      } else if (event.key === "Backspace" && !tagInput.value && tags.size) {
        const lastKey = Array.from(tags.keys()).at(-1);
        tags.delete(lastKey);
        sync();
      }
    });
    tagInput?.addEventListener("blur", commit);
    tagEditor.addEventListener("click", () => tagInput?.focus());
    return {commit, input: tagInput, tags};
  };

  const knowledgeForm = document.querySelector("#knowledge-form");
  if (knowledgeForm?.dataset.saveUrl) {
    const improveBtn = knowledgeForm.querySelector("[data-memory-improve]");
    const undoBtn = knowledgeForm.querySelector("[data-memory-undo]");
    const titleInput = knowledgeForm.querySelector('input[name="title"]');
    const contentInput = knowledgeForm.querySelector('textarea[name="content"]');
    let previousDraft = null;
    if (improveBtn instanceof HTMLButtonElement && contentInput instanceof HTMLTextAreaElement) {
      improveBtn.addEventListener("click", async () => {
        if (!csrf || !improveBtn.dataset.improveUrl) return;
        const draftContent = contentInput.value.trim();
        if (draftContent.length < 10) {
          showToast("Write a short note (10+ characters) first, then click Improve draft.", true);
          contentInput.focus();
          return;
        }
        const originalLabel = improveBtn.textContent;
        improveBtn.disabled = true;
        improveBtn.textContent = "Improving…";
        try {
          const payload = new URLSearchParams({
            title: titleInput instanceof HTMLInputElement ? titleInput.value : "",
            content: contentInput.value,
          });
          const response = await fetch(improveBtn.dataset.improveUrl, {
            method: "POST",
            headers: {
              "X-PodPilot-CSRF": csrf,
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: payload.toString(),
          });
          const data = await response.json().catch(() => ({}));
          if (!response.ok) {
            showToast(data.detail || "Unable to improve draft.", true);
            return;
          }
          previousDraft = {
            title: titleInput instanceof HTMLInputElement ? titleInput.value : "",
            content: contentInput.value,
          };
          if (titleInput instanceof HTMLInputElement && data.title) {
            titleInput.value = data.title;
          }
          if (data.content) {
            contentInput.value = data.content;
          }
          if (undoBtn instanceof HTMLButtonElement) undoBtn.hidden = false;
          showToast(`Draft improved with ${data.model || "active model"}. Review before saving.`);
        } catch (_err) {
          showToast("Unable to reach PodPilot to improve the draft.", true);
        } finally {
          improveBtn.disabled = false;
          improveBtn.textContent = originalLabel;
        }
      });
    }
    if (undoBtn instanceof HTMLButtonElement && contentInput instanceof HTMLTextAreaElement) {
      undoBtn.addEventListener("click", () => {
        if (!previousDraft) return;
        if (titleInput instanceof HTMLInputElement) titleInput.value = previousDraft.title;
        contentInput.value = previousDraft.content;
        previousDraft = null;
        undoBtn.hidden = true;
        showToast("Restored previous draft.");
      });
    }
    const knowledgeClusterIds = knowledgeForm.querySelector("[data-knowledge-cluster-ids]");
    const knowledgeClusterBoxes = Array.from(knowledgeForm.querySelectorAll("[data-knowledge-cluster]"));
    const syncKnowledgeClusters = () => {
      if (knowledgeClusterIds) {
        knowledgeClusterIds.value = JSON.stringify(
          knowledgeClusterBoxes.filter((item) => item.checked).map((item) => item.value),
        );
      }
    };
    const matchPreview = knowledgeForm.querySelector("[data-knowledge-tag-matches]");
    const knowledgeTags = setupTagEditor(knowledgeForm, {onChange: (requiredTags) => {
      if (!matchPreview) return;
      if (!requiredTags.size) {
        matchPreview.textContent = "No required tags: leave clusters and tags empty to apply to all clusters and chats.";
        return;
      }
      const matchingNames = knowledgeClusterBoxes.filter((item) => {
        try {
          const clusterTags = JSON.parse(item.dataset.clusterTags || "{}");
          return Array.from(requiredTags).every(([key, value]) => clusterTags[key] === value);
        } catch (_error) { return false; }
      }).map((item) => item.dataset.clusterName || item.value);
      matchPreview.textContent = matchingNames.length
        ? `Tag match: ${matchingNames.join(", ")}.`
        : "No configured clusters currently match every required tag.";
    }});
    knowledgeClusterBoxes.forEach((item) => item.addEventListener("change", syncKnowledgeClusters));
    syncKnowledgeClusters();
    knowledgeForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!knowledgeTags.commit()) {
        knowledgeTags.input?.focus();
        return;
      }
      const submit = knowledgeForm.querySelector('button[type="submit"]');
      if (submit) { submit.disabled = true; submit.textContent = "Saving…"; }
      try {
        const payload = await sendSettingsRequest(
          knowledgeForm.dataset.saveUrl,
          new URLSearchParams(new FormData(knowledgeForm)),
        );
        window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify({
          tone: "success",
          message: "Memory saved.",
        }));
        window.location.assign(`/memory?edit=${encodeURIComponent(payload.document_id)}`);
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        if (submit) { submit.disabled = false; submit.textContent = "Save memory"; }
      }
    });
  }
  document.querySelectorAll(".knowledge-status").forEach((button) => {
    button.addEventListener("click", async () => {
      if (!button.dataset.statusUrl) return;
      button.disabled = true;
      try {
        const payload = await sendSettingsRequest(
          button.dataset.statusUrl,
          new URLSearchParams({enabled: button.dataset.enabled || "false"}),
        );
        window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify({
          tone: "success",
          message: `Knowledge entry ${payload.status}.`,
        }));
        window.location.reload();
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        button.disabled = false;
      }
    });
  });
  document.querySelectorAll(".knowledge-delete").forEach((button) => {
    button.addEventListener("click", async () => {
      if (!button.dataset.deleteUrl) return;
      const promptText = button.dataset.confirm || "Permanently delete this memory entry?";
      if (!window.confirm(promptText)) return;
      button.disabled = true;
      try {
        await sendSettingsRequest(button.dataset.deleteUrl, new URLSearchParams());
        window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify({
          tone: "success",
          message: "Memory entry deleted.",
        }));
        window.location.assign("/memory");
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        button.disabled = false;
      }
    });
  });

  const clusterSettingsForm = document.querySelector("#cluster-settings-form");
  if (clusterSettingsForm?.dataset.saveUrl) {
    const verifyCheckbox = clusterSettingsForm.querySelector('[name="tls_verify_checkbox"]');
    const verifyValue = clusterSettingsForm.querySelector('[name="tls_verify"]');
    const visibilityCheckbox = clusterSettingsForm.querySelector('[name="is_enabled_checkbox"]');
    const visibilityValue = clusterSettingsForm.querySelector('[name="is_enabled"]');
    const clusterTagEditor = setupTagEditor(clusterSettingsForm);
    verifyCheckbox?.addEventListener("change", () => {
      if (verifyValue) verifyValue.value = verifyCheckbox.checked ? "true" : "false";
    });
    visibilityCheckbox?.addEventListener("change", () => {
      if (visibilityValue) visibilityValue.value = visibilityCheckbox.checked ? "true" : "false";
    });
    clusterSettingsForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!clusterTagEditor.commit()) {
        clusterTagEditor.input?.focus();
        return;
      }
      const submit = clusterSettingsForm.querySelector('button[type="submit"]');
      const priorSubmitText = submit?.textContent || "Save cluster";
      if (submit) { submit.disabled = true; submit.textContent = "Saving…"; }
      try {
        const payload = await sendSettingsRequest(
          clusterSettingsForm.dataset.saveUrl,
          new URLSearchParams(new FormData(clusterSettingsForm)),
        );
        window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify({
          tone: "success",
          message: payload.detail || clusterSettingsForm.dataset.successMessage || "Cluster connection saved. Test it before using it for Ask PodPilot.",
        }));
        const redirectTemplate = clusterSettingsForm.dataset.redirectTemplate;
        if (redirectTemplate) {
          window.location.assign(redirectTemplate.replace("{cluster_id}", encodeURIComponent(payload.cluster_id)));
        } else {
          const redirectBase = clusterSettingsForm.dataset.redirectBase || "/settings/clusters";
          window.location.assign(`${redirectBase}?edit=${encodeURIComponent(payload.cluster_id)}`);
        }
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        if (submit) { submit.disabled = false; submit.textContent = priorSubmitText; }
      }
    });
  }
  document.querySelectorAll(".cluster-action").forEach((button) => {
    button.addEventListener("click", async () => {
      if (!button.dataset.actionUrl) return;
      if (button.dataset.confirm && !window.confirm(button.dataset.confirm)) return;
      button.disabled = true;
      const prior = button.textContent;
      button.textContent = button.dataset.actionKind === "test"
        ? "Testing…"
        : button.dataset.actionKind === "detect" ? "Detecting…"
        : button.dataset.actionKind === "delete" ? "Deleting…" : "Working…";
      try {
        const payload = await sendSettingsRequest(button.dataset.actionUrl, "");
        const passed = payload.status === "ready";
        window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify({
          tone: passed || ["disabled", "deleted"].includes(payload.status) ? "success" : "error",
          message: payload.detail || (
            payload.status === "deleted" ? "Cluster deleted."
              : "Cluster connection tested."
          ),
        }));
        if (button.dataset.redirectUrl) {
          window.location.assign(button.dataset.redirectUrl);
        } else {
          window.location.reload();
        }
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        button.disabled = false;
        button.textContent = prior;
      }
    });
  });

  document.querySelectorAll(".run-checks-action").forEach((button) => {
    button.addEventListener("click", async () => {
      if (!csrf || !button.dataset.actionUrl) return;
      button.disabled = true;
      button.textContent = "Investigating…";
      try {
        const response = await page.fetch(button.dataset.actionUrl, {
          method: "POST",
          headers: {"X-PodPilot-CSRF": csrf},
          credentials: "same-origin",
        });
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.detail || "The diagnostic checks could not be completed.");
        }
        window.location.assign(response.url);
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        button.disabled = false;
        button.textContent = "Run safe checks";
      }
    });
  });
  const chatForm = document.querySelector("#investigation-chat-form");
  if (chatForm?.dataset.chatUrl) {
    chatForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!csrf) return;
      const submit = chatForm.querySelector('button[type="submit"]');
      if (submit) { submit.disabled = true; submit.textContent = "Thinking…"; }
      try {
        const response = await page.fetch(chatForm.dataset.chatUrl, {
          method: "POST",
          headers: {
            "X-PodPilot-CSRF": csrf,
            "Content-Type": "application/x-www-form-urlencoded",
          },
          credentials: "same-origin",
          body: new URLSearchParams(new FormData(chatForm)),
        });
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.detail || "PodPilot could not answer this question.");
        }
        window.location.assign(response.url);
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        if (submit) { submit.disabled = false; submit.textContent = "Ask PodPilot"; }
      }
    });
  }
  const adhocForm = document.querySelector(".adhoc-chat-form");
  const incidentHandoff = document.querySelector("[data-incident-handoff-start-url]");
  if (incidentHandoff?.dataset.incidentHandoffStartUrl && csrf) {
    const handoffStatus = incidentHandoff.querySelector("[data-incident-handoff-status]");
    const startIncidentHandoff = async () => {
      if (incidentHandoff.dataset.startRequested === "true") return;
      incidentHandoff.dataset.startRequested = "true";
      try {
        const response = await page.fetch(incidentHandoff.dataset.incidentHandoffStartUrl, {
          method: "POST",
          headers: {"X-PodPilot-CSRF": csrf},
          credentials: "same-origin",
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) {
          throw new Error(payload.detail || "PodPilot could not start the incident follow-up.");
        }
        window.location.assign(payload.url || window.location.pathname);
      } catch (error) {
        delete incidentHandoff.dataset.startRequested;
        if (handoffStatus) {
          handoffStatus.replaceChildren();
          const label = document.createElement("strong");
          label.textContent = "The follow-up did not start. ";
          handoffStatus.append(label, document.createTextNode("Reload the page to retry."));
        }
        showToast(error.message);
      }
    };
    void startIncidentHandoff();
  }
  const starterButtons = Array.from(document.querySelectorAll("[data-starter-prompt]"));
  const starterActions = Array.from(document.querySelectorAll("[data-starter-available]"));
  const clusterPicker = document.querySelector("[data-cluster-picker]");
  const executionMode = adhocForm?.querySelector('[name="execution_mode"]');
  const askSubmit = adhocForm?.querySelector("[data-ask-submit]");
  const askLayout = document.querySelector("[data-ask-layout]");
  const activitySidebar = document.getElementById("investigation-activity-sidebar");
  const activitySidebarToggle = document.querySelector("[data-activity-sidebar-toggle]");
  const activitySidebarToggleLabel = activitySidebarToggle?.querySelector("[data-activity-sidebar-toggle-label]");
  const activitySidebarPreferenceKey = "podpilot-evidence-panel-open";
  const setActivitySidebarVisibility = (open, {persist = false} = {}) => {
    if (!askLayout || !activitySidebar || !activitySidebarToggle) return;
    activitySidebar.hidden = false;
    activitySidebar.querySelectorAll(":scope > :not(.activity-rail-toggle)").forEach((section) => { section.hidden = !open; });
    askLayout.classList.toggle("activity-sidebar-collapsed", !open);
    activitySidebarToggle.setAttribute("aria-expanded", String(open));
    activitySidebarToggle.setAttribute("aria-label", open ? "Hide evidence panel" : "Show evidence panel");
    activitySidebarToggle.title = open ? "Hide evidence panel" : "Show evidence panel";
    if (activitySidebarToggleLabel) activitySidebarToggleLabel.textContent = open ? "Hide evidence" : "Show evidence";
    if (open) {
      const panel = activitySidebar.querySelector(".activity-timeline-panel");
      if (panel) panel.scrollTop = panel.scrollHeight;
    }
    if (persist) {
      try { window.localStorage.setItem(activitySidebarPreferenceKey, String(open)); } catch (_error) { /* Preference storage is optional. */ }
    }
  };
  if (activitySidebar && activitySidebarToggle) {
    let activitySidebarOpen = true;
    try { activitySidebarOpen = window.localStorage.getItem(activitySidebarPreferenceKey) !== "false"; } catch (_error) { /* Use the default. */ }
    setActivitySidebarVisibility(activitySidebarOpen);
    activitySidebarToggle.addEventListener("click", () => {
      setActivitySidebarVisibility(askLayout.classList.contains("activity-sidebar-collapsed"), {persist: true});
    });
  }
  const actionModeNotice = document.querySelector("[data-action-mode-notice]");
  const softNavigate = (url) => {
    if (typeof window.PodPilotPage?.navigate === "function") {
      void window.PodPilotPage.navigate(url);
    } else {
      window.location.assign(url);
    }
  };
  let smoothScrollFrame = 0;
  const smoothFollowBottom = (container) => {
    if (!container) return;
    if (smoothScrollFrame) return;
    const glide = () => {
      smoothScrollFrame = 0;
      if (!container.isConnected) return;
      const target = Math.max(0, container.scrollHeight - container.clientHeight);
      const diff = target - container.scrollTop;
      if (diff <= 1) {
        container.scrollTop = target;
        return;
      }
      container.scrollTop += Math.max(1, diff * 0.22);
      smoothScrollFrame = window.requestAnimationFrame(glide);
    };
    smoothScrollFrame = window.requestAnimationFrame(glide);
  };
  const stopSmoothFollow = () => {
    if (smoothScrollFrame) {
      window.cancelAnimationFrame(smoothScrollFrame);
      smoothScrollFrame = 0;
    }
  };
  page.cleanup(stopSmoothFollow);
  document.querySelector(".ask-thread")?.addEventListener("wheel", stopSmoothFollow, {passive: true});
  document.querySelector(".ask-thread")?.addEventListener("touchstart", stopSmoothFollow, {passive: true});
  const streamAnimateKey = "podpilot-animate-latest-reply";
  const titleAnimateKey = "podpilot-animate-chat-title";
  const animateNewChatTitle = () => {
    let pending = null;
    try {
      const raw = window.sessionStorage.getItem(titleAnimateKey);
      if (raw) {
        window.sessionStorage.removeItem(titleAnimateKey);
        pending = JSON.parse(raw);
      }
    } catch (_e) { /* optional */ }
    if (!pending || pending.path !== window.location.pathname || Date.now() - Number(pending.at || 0) > 15000) return;
    const heading = document.querySelector(".ask-session-title h2");
    if (!heading) return;
    const fullTitle = (heading.textContent || "").trim();
    if (!fullTitle) return;
    heading.textContent = "";
    let offset = 0;
    const step = () => {
      if (!heading.isConnected) return;
      const slice = fullTitle.slice(offset, offset + 2);
      if (slice) {
        const span = document.createElement("span");
        span.className = "stream-char-fade";
        span.textContent = slice;
        heading.append(span);
        offset += 2;
        window.requestAnimationFrame(step);
      } else {
        window.setTimeout(() => {
          if (heading.isConnected) heading.textContent = fullTitle;
        }, 220);
      }
    };
    window.requestAnimationFrame(step);
  };
  animateNewChatTitle();
  const animateLatestAssistantReply = () => {
    let pending = null;
    try {
      const raw = window.sessionStorage.getItem(streamAnimateKey);
      if (raw) {
        window.sessionStorage.removeItem(streamAnimateKey);
        pending = JSON.parse(raw);
      }
    } catch (_e) { /* optional */ }
    if (!pending || pending.path !== window.location.pathname || Date.now() - Number(pending.at || 0) > 15000) return;
    const thread = document.querySelector(".ask-thread");
    const messages = thread ? Array.from(thread.querySelectorAll(".chat-message.chat-assistant:not(.chat-pending)")) : [];
    const latest = messages[messages.length - 1];
    if (!latest) return;

    const blocks = Array.from(latest.children).filter((el) => !el.classList.contains("chat-meta"));
    if (!blocks.length) return;

    const steps = [];
    const restoreNodes = [];
    let totalChars = 0;

    blocks.forEach((block) => {
      if (block.classList.contains("chat-markdown")) {
        const walker = document.createTreeWalker(block, NodeFilter.SHOW_TEXT);
        const textEntries = [];
        let node = walker.nextNode();
        while (node) {
          if (node.nodeValue && node.nodeValue.length > 0 && !node.parentElement?.closest("table, pre")) {
            const parentEl = node.parentElement;
            const isInlineCode = Boolean(parentEl && parentEl.tagName === "CODE" && !parentEl.closest("pre"));
            textEntries.push({node, full: node.nodeValue, isInlineCode, parentEl});
            totalChars += node.nodeValue.length;
          }
          node = walker.nextNode();
        }
        const tableRows = Array.from(block.querySelectorAll("tbody tr"));
        const preBlocks = Array.from(block.querySelectorAll("pre"));
        textEntries.forEach((entry) => {
          if (entry.isInlineCode && entry.parentEl) {
            entry.parentEl.classList.add("stream-block-hidden");
          } else {
            const host = document.createElement("span");
            host.className = "stream-text-host";
            entry.node.parentNode?.insertBefore(host, entry.node);
            entry.node.nodeValue = "";
            entry.host = host;
            restoreNodes.push({host, node: entry.node, full: entry.full});
          }
        });
        tableRows.forEach((row) => row.classList.add("stream-block-hidden"));
        preBlocks.forEach((pre) => pre.classList.add("stream-block-hidden"));
        block.classList.add("stream-block-hidden");
        steps.push({kind: "markdown", block, entries: textEntries, tableRows, preBlocks});
      } else {
        const tableRows = Array.from(block.querySelectorAll("tbody tr"));
        tableRows.forEach((row) => row.classList.add("stream-block-hidden"));
        block.classList.add("stream-block-hidden");
        steps.push({kind: "reveal", block, tableRows});
      }
    });
    if (!steps.length) return;

    latest.classList.add("is-streaming-reply");

    // Option #1: Letter Fade-In (adaptive 2-char micro-chunks, capped ~2.4s on very long replies)
    const chunkSize = totalChars > 900 ? Math.min(8, Math.ceil(totalChars / 180)) : 2;
    const chunksPerFrame = totalChars > 600 ? 2 : 1;
    let stepIndex = 0;
    let entryIndex = 0;
    let charIndex = 0;
    let rowIndex = 0;
    let preIndex = 0;
    let frameId = 0;
    let lastRowAt = 0;
    let finished = false;

    const cleanupSpans = () => {
      restoreNodes.forEach(({host, node, full}) => {
        node.nodeValue = full;
        host.remove();
      });
      latest.querySelectorAll(".stream-block-hidden").forEach((el) => el.classList.remove("stream-block-hidden"));
      latest.classList.remove("is-streaming-reply");
    };

    const finishImmediately = () => {
      if (finished) return;
      finished = true;
      if (frameId) window.cancelAnimationFrame(frameId);
      cleanupSpans();
      latest.removeEventListener("click", finishImmediately);
    };

    latest.addEventListener("click", finishImmediately, {once: true});
    page.cleanup(finishImmediately);

    const tick = (now) => {
      if (finished) return;
      const follow = thread ? (thread.scrollHeight - thread.scrollTop - thread.clientHeight) < 90 : false;
      const step = steps[stepIndex];
      if (!step) {
        finishImmediately();
        return;
      }
      step.block.classList.remove("stream-block-hidden");

      if (step.kind === "reveal") {
        if (!step.block.classList.contains("stream-row-fade")) {
          step.block.classList.add("stream-row-fade");
          lastRowAt = now;
        }
        if (step.tableRows && rowIndex < step.tableRows.length) {
          if (now - lastRowAt >= 55) {
            const row = step.tableRows[rowIndex++];
            row.classList.remove("stream-block-hidden");
            row.classList.add("stream-row-fade");
            lastRowAt = now;
          }
        } else {
          stepIndex += 1;
          rowIndex = 0;
        }
      } else {
        if (entryIndex < step.entries.length) {
          for (let c = 0; c < chunksPerFrame && entryIndex < step.entries.length; c += 1) {
            const entry = step.entries[entryIndex];
            if (entry.isInlineCode && entry.parentEl) {
              entry.parentEl.classList.remove("stream-block-hidden");
              entry.parentEl.classList.add("stream-char-fade");
              entryIndex += 1;
              charIndex = 0;
              continue;
            }
            const nextSlice = entry.full.slice(charIndex, charIndex + chunkSize);
            if (nextSlice) {
              const span = document.createElement("span");
              span.className = "stream-char-fade";
              span.textContent = nextSlice;
              entry.host?.appendChild(span);
            }
            charIndex += chunkSize;
            if (charIndex >= entry.full.length) {
              entryIndex += 1;
              charIndex = 0;
            }
          }
        } else if (preIndex < step.preBlocks.length) {
          if (now - lastRowAt >= 70) {
            const pre = step.preBlocks[preIndex++];
            pre.classList.remove("stream-block-hidden");
            pre.classList.add("stream-row-fade");
            lastRowAt = now;
          }
        } else if (rowIndex < step.tableRows.length) {
          if (now - lastRowAt >= 55) {
            const row = step.tableRows[rowIndex++];
            row.classList.remove("stream-block-hidden");
            row.classList.add("stream-row-fade");
            lastRowAt = now;
          }
        } else {
          stepIndex += 1;
          entryIndex = 0;
          charIndex = 0;
          rowIndex = 0;
          preIndex = 0;
        }
      }

      if (follow && thread) smoothFollowBottom(thread);
      if (stepIndex < steps.length) {
        frameId = window.requestAnimationFrame(tick);
      } else {
        window.setTimeout(finishImmediately, 220);
      }
    };
    frameId = window.requestAnimationFrame(tick);
  };
  animateLatestAssistantReply();
  const modelPicker = adhocForm?.querySelector("[data-model-picker]");
  if (modelPicker) {
    const modelSelect = modelPicker.querySelector("#chat-model-select");
    const reasoningSelect = modelPicker.querySelector("#reasoning-effort");
    const pickerLabel = modelPicker.querySelector("[data-model-picker-label]");
    const modelPrefKey = "podpilot-selected-chat-model";
    const reasoningPrefKey = "podpilot-selected-reasoning-effort";
    if (modelSelect) {
      try {
        const saved = window.localStorage.getItem(modelPrefKey);
        if (saved && Array.from(modelSelect.options).some((opt) => opt.value === saved)) {
          modelSelect.value = saved;
        }
      } catch (_e) { /* optional */ }
    }
    if (reasoningSelect && !reasoningSelect.disabled) {
      try {
        const savedReasoning = window.localStorage.getItem(reasoningPrefKey);
        if (savedReasoning && Array.from(reasoningSelect.options).some((opt) => opt.value === savedReasoning)) {
          reasoningSelect.value = savedReasoning;
        }
      } catch (_e) { /* optional */ }
    }
    const syncModelPickerLabel = () => {
      if (!pickerLabel) return;
      const selectedOption = modelSelect?.selectedOptions?.[0];
      const fullModelName = selectedOption?.dataset?.chatModel
        || selectedOption?.textContent?.trim()
        || modelPicker.dataset.defaultModel
        || "Model";
      const shortModelName = fullModelName.includes("/") ? fullModelName.split("/").pop() : fullModelName;
      const reasoningVal = reasoningSelect?.value || "";
      const reasoningText = reasoningVal && reasoningVal !== "provider_default"
        ? reasoningVal.charAt(0).toUpperCase() + reasoningVal.slice(1)
        : "";
      pickerLabel.textContent = reasoningText ? `${shortModelName} · ${reasoningText}` : shortModelName;
      pickerLabel.title = fullModelName;
    };
    modelSelect?.addEventListener("change", () => {
      try { window.localStorage.setItem(modelPrefKey, modelSelect.value); } catch (_e) { /* optional */ }
      syncModelPickerLabel();
    });
    reasoningSelect?.addEventListener("change", () => {
      try { window.localStorage.setItem(reasoningPrefKey, reasoningSelect.value); } catch (_e) { /* optional */ }
      syncModelPickerLabel();
    });
    syncModelPickerLabel();
    document.addEventListener("click", (event) => {
      if (modelPicker.open && !modelPicker.contains(event.target)) {
        modelPicker.open = false;
      }
    });
  }
  const composerTextarea = adhocForm?.querySelector("textarea[name='message']");
  const resizeComposerTextarea = () => {
    if (!composerTextarea) return;
    const styles = window.getComputedStyle(composerTextarea);
    const lineHeight = Number.parseFloat(styles.lineHeight) || 23;
    const verticalChrome = Number.parseFloat(styles.paddingTop)
      + Number.parseFloat(styles.paddingBottom)
      + Number.parseFloat(styles.borderTopWidth)
      + Number.parseFloat(styles.borderBottomWidth);
    const minRows = Number.parseInt(composerTextarea.dataset.minRows || "2", 10);
    const maxRows = Number.parseInt(composerTextarea.dataset.maxRows || "4", 10);
    const minHeight = Math.ceil((lineHeight * minRows) + verticalChrome);
    const maxHeight = Math.ceil((lineHeight * maxRows) + verticalChrome);
    composerTextarea.style.height = "auto";
    const contentHeight = composerTextarea.scrollHeight
      + Number.parseFloat(styles.borderTopWidth)
      + Number.parseFloat(styles.borderBottomWidth);
    composerTextarea.style.height = `${Math.min(Math.max(contentHeight, minHeight), maxHeight)}px`;
    composerTextarea.style.overflowY = contentHeight > maxHeight ? "auto" : "hidden";
  };
  const updateAskSubmitAvailability = () => {
    if (!askSubmit || askSubmit.type !== "submit") return;
    const ready = executionMode?.value === "action"
      ? adhocForm.dataset.actionModelReady === "true"
      : adhocForm.dataset.readOnlyModelReady === "true";
    const hasSelectedCluster = Boolean(
      clusterPicker?.querySelector("[data-cluster-checkbox]:checked")
    );
    askSubmit.disabled = !ready || !hasSelectedCluster;
    if (!askSubmit.classList.contains("composer-send-button")) {
      askSubmit.textContent = "Submit";
    } else {
      askSubmit.setAttribute("aria-label", "Submit");
      askSubmit.title = "Send";
    }
  };
  const composerDraftKey = adhocForm?.dataset.chatUrl
    ? `podpilot-composer-draft:${adhocForm.dataset.chatUrl}`
    : null;
  if (composerTextarea && !composerTextarea.disabled) {
    const savedDraft = composerDraftKey ? window.sessionStorage.getItem(composerDraftKey) : "";
    if (!composerTextarea.value && savedDraft) composerTextarea.value = savedDraft;
    composerTextarea.addEventListener("input", () => {
      resizeComposerTextarea();
      if (!composerDraftKey) return;
      if (composerTextarea.value) window.sessionStorage.setItem(composerDraftKey, composerTextarea.value);
      else window.sessionStorage.removeItem(composerDraftKey);
    });
    window.requestAnimationFrame(() => {
      resizeComposerTextarea();
      composerTextarea.focus({preventScroll: true});
    });
  }
  if (executionMode && askSubmit) {
    const updateModeAvailability = () => {
      const actionModeSelected = executionMode.value === "action";
      askLayout?.classList.toggle("action-session", actionModeSelected);
      if (actionModeNotice) actionModeNotice.hidden = !actionModeSelected;
      updateAskSubmitAvailability();
    };
    executionMode.addEventListener("change", updateModeAvailability);
    updateModeAvailability();
  }
  if (clusterPicker) {
    const checkboxes = Array.from(clusterPicker.querySelectorAll("[data-cluster-checkbox]"));
    const hidden = document.querySelector("[data-cluster-ids]");
    const pickerLabel = clusterPicker.querySelector("[data-cluster-picker-label]");
    const pickerCount = clusterPicker.querySelector("[data-cluster-picker-count]");
    const clusterSearch = clusterPicker.querySelector("[data-cluster-search]");
    const filterTabs = Array.from(clusterPicker.querySelectorAll("[data-cluster-filter]"));
    let clusterFilter = filterTabs.find((tab) => tab.getAttribute("aria-selected") === "true")?.dataset.clusterFilter || "all";
    const maxSelected = Number.parseInt(clusterPicker.dataset.maxSelected || "10", 10);
    page.on(document, "pointerdown", (event) => {
      if (clusterPicker.open && !clusterPicker.contains(event.target)) {
        clusterPicker.open = false;
      }
    });
    const applyClusterFilters = () => {
      const query = clusterSearch?.value.trim().toLowerCase() || "";
      clusterPicker.querySelectorAll("[data-cluster-option]").forEach((option) => {
        const checkbox = option.querySelector("[data-cluster-checkbox]");
        const matchesStatus = clusterFilter === "all" || checkbox?.dataset.connected === "true";
        const matchesSearch = !query || option.dataset.search.toLowerCase().includes(query);
        option.hidden = !matchesStatus || !matchesSearch;
      });
    };
    const updatePicker = (changed) => {
      const selected = checkboxes.filter((item) => item.checked);
      if (selected.length > maxSelected && changed) changed.checked = false;
      const bounded = checkboxes.filter((item) => item.checked);
      if (clusterPicker.closest("[data-delegated-connect-form]")) {
        const selectedEnvironment = bounded[0]?.dataset.environment || "";
        checkboxes.forEach((item) => {
          if (!item.checked) {
            item.disabled = item.dataset.connected === "true" || Boolean(
              selectedEnvironment && item.dataset.environment !== selectedEnvironment
            );
          }
        });
      }
      if (hidden) hidden.value = JSON.stringify(bounded.map((item) => item.value));
      const names = bounded.map((item) => item.closest("label")?.querySelector("strong")?.textContent || "cluster");
      if (pickerLabel) {
        pickerLabel.replaceChildren();
        if (names.length) {
          names.forEach((name) => {
            const chip = document.createElement("span");
            chip.className = "cluster-picker-chip";
            chip.textContent = name;
            pickerLabel.append(chip);
          });
        } else {
          if (clusterPicker.hasAttribute("data-cluster-selection-required")) {
            const required = document.createElement("span");
            required.className = "cluster-picker-required";
            const icon = document.createElement("span");
            icon.className = "cluster-picker-required-icon";
            icon.setAttribute("aria-hidden", "true");
            icon.textContent = "!";
            const label = document.createElement("span");
            label.textContent = "Select cluster(s) first";
            required.append(icon, label);
            pickerLabel.append(required);
          } else {
            const placeholder = document.createElement("span");
            placeholder.className = "cluster-picker-placeholder";
            placeholder.textContent = "Select clusters";
            pickerLabel.append(placeholder);
          }
        }
        pickerLabel.setAttribute(
          "aria-label",
          names.length
            ? `Selected clusters: ${names.join(", ")}`
            : clusterPicker.hasAttribute("data-cluster-selection-required")
              ? "Select cluster(s) first"
              : "No clusters selected",
        );
      }
      if (pickerCount) pickerCount.textContent = `${bounded.length}/${maxSelected}`;
      updateAskSubmitAvailability();
      starterActions.forEach((button) => {
        button.disabled = button.dataset.starterAvailable !== "true" || bounded.length === 0;
      });
    };
    checkboxes.forEach((checkbox) => checkbox.addEventListener("change", () => {
      if (
        checkbox.checked
        && checkbox.dataset.connected === "false"
        && checkbox.dataset.loginUrl
        && !clusterPicker.closest("[data-delegated-connect-form]")
      ) {
        const requestedIds = checkboxes.filter((item) => item.checked).map((item) => item.value);
        const loginUrl = new URL(checkbox.dataset.loginUrl, window.location.origin);
        loginUrl.searchParams.set("retry", checkbox.value);
        loginUrl.searchParams.set(
          "next",
          `/ask?new=1&cluster_ids=${requestedIds.join(",")}`,
        );
        checkbox.checked = false;
        window.location.assign(loginUrl.toString());
        return;
      }
      updatePicker(checkbox);
    }));
    clusterSearch?.addEventListener("input", applyClusterFilters);
    filterTabs.forEach((tab) => tab.addEventListener("click", () => {
      clusterFilter = tab.dataset.clusterFilter || "all";
      filterTabs.forEach((item) => {
        item.setAttribute("aria-selected", String(item === tab));
      });
      applyClusterFilters();
    }));
    applyClusterFilters();
    updatePicker();
  }
  starterButtons.forEach((button) => {
    button.addEventListener("click", () => {
      if (!adhocForm || button.disabled) return;
      const selected = Array.from(
        adhocForm.querySelectorAll("[data-cluster-checkbox]:checked")
      );
      if (!selected.length) {
        if (clusterPicker) clusterPicker.open = true;
        showToast("Select at least one cluster before starting an investigation.");
        return;
      }
      const textarea = adhocForm.querySelector("textarea[name='message']");
      if (!textarea) return;
      textarea.value = button.dataset.starterPrompt || "";
      textarea.dispatchEvent(new Event("input", {bubbles: true}));
      adhocForm.requestSubmit();
    });
  });
  const workloadStarterForm = document.querySelector("[data-workload-starter-form]");
  document.querySelector("[data-workload-starter-open]")?.addEventListener("click", () => {
    if (!workloadStarterForm) return;
    workloadStarterForm.hidden = false;
    workloadStarterForm.querySelector("input[name='namespace']")?.focus();
  });
  document.querySelector("[data-workload-starter-cancel]")?.addEventListener("click", () => {
    if (workloadStarterForm) workloadStarterForm.hidden = true;
  });
  workloadStarterForm?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!adhocForm || !workloadStarterForm.checkValidity()) return;
    const namespace = workloadStarterForm.elements.namespace.value.trim();
    const resource = workloadStarterForm.elements.resource.value.trim();
    const textarea = adhocForm.querySelector("textarea[name='message']");
    if (!namespace || !resource || !textarea) return;
    textarea.value = `Troubleshoot the workload or Pod named ${resource} in namespace ${namespace} across the selected clusters. Use read-only checks to inspect status, owner relationships, events, readiness, and relevant bounded logs. Cite observed evidence and do not make changes.`;
    textarea.dispatchEvent(new Event("input", {bubbles: true}));
    adhocForm.requestSubmit();
  });
  const delegatedConnectForm = document.querySelector("[data-delegated-connect-form]");
  if (delegatedConnectForm?.dataset.connectUrl) {
    delegatedConnectForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!csrf) return;
      const submit = delegatedConnectForm.querySelector('button[type="submit"]');
      if (submit) { submit.disabled = true; submit.textContent = "Connecting…"; }
      try {
        const response = await page.fetch(delegatedConnectForm.dataset.connectUrl, {
          method: "POST",
          headers: {"X-PodPilot-CSRF": csrf, "Content-Type": "application/x-www-form-urlencoded"},
          credentials: "same-origin",
          body: new URLSearchParams(new FormData(delegatedConnectForm)),
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) {
          const failedNames = Array.isArray(payload.failed)
            ? payload.failed.map((item) => item.cluster_name).filter(Boolean)
            : [];
          throw new Error(
            failedNames.length
              ? `${payload.detail || "Cluster login failed"} ${failedNames.join(", ")}. Check the credentials and retry.`
              : payload.detail || "PodPilot could not connect the selected clusters.",
          );
        }
        const failedItems = Array.isArray(payload.failed) ? payload.failed : [];
        const failed = failedItems.length;
        window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify({
          tone: failed ? "warning" : "success",
          message: failed
            ? `${payload.connected.length} cluster(s) connected. Retry required for: ${failedItems.map((item) => item.cluster_name).join(", ")}.`
            : `${payload.connected.length} cluster(s) connected.`,
        }));
        const nextUrl = delegatedConnectForm.elements.next_url?.value || "/ask?new=1";
        if (failed) {
          const retryUrl = new URL("/delegated/connect", window.location.origin);
          retryUrl.searchParams.set("retry", failedItems.map((item) => item.cluster_id).join(","));
          retryUrl.searchParams.set("next", nextUrl.startsWith("/ask") ? nextUrl : "/ask?new=1");
          window.location.assign(`${retryUrl.pathname}${retryUrl.search}`);
        } else {
          window.location.assign(nextUrl.startsWith("/ask") ? nextUrl : "/ask?new=1");
        }
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
      if (submit) { submit.disabled = false; submit.textContent = "Add selected clusters"; }
    }
  });
  }
  const adminLoginForm = document.querySelector("[data-admin-login-form]");
  if (adminLoginForm?.dataset.loginUrl) {
    adminLoginForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!csrf) return;
      const submit = adminLoginForm.querySelector('button[type="submit"]');
      if (submit) { submit.disabled = true; submit.textContent = "Verifying…"; }
      try {
        const response = await page.fetch(adminLoginForm.dataset.loginUrl, {
          method: "POST",
          headers: {"X-PodPilot-CSRF": csrf, "Content-Type": "application/x-www-form-urlencoded"},
          credentials: "same-origin",
          body: new URLSearchParams(new FormData(adminLoginForm)),
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) {
          throw new Error(payload.detail || "Admin sign-in failed.");
        }
        window.location.assign(payload.redirect_url || "/settings/clusters");
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        if (submit) { submit.disabled = false; submit.textContent = "Verify admin access"; }
      }
    });
  }
  const adminLogoutButton = document.querySelector("[data-admin-logout-url]");
  if (adminLogoutButton?.dataset.adminLogoutUrl) {
    adminLogoutButton.addEventListener("click", async () => {
      if (!csrf) {
        window.location.assign("/session/logout");
        return;
      }
      try {
        const response = await page.fetch(adminLogoutButton.dataset.adminLogoutUrl, {
          method: "POST",
          headers: {"X-PodPilot-CSRF": csrf},
          credentials: "same-origin",
        });
        const payload = await response.json().catch(() => ({}));
        window.location.assign(payload.redirect_url || "/ask?new=1");
      } catch {
        window.location.assign("/session/logout");
      }
    });
  }
  document.querySelectorAll("[data-delegated-remove-url]").forEach((button) => {
    button.addEventListener("click", async () => {
      const clusterName = button.dataset.clusterName || "this cluster";
      if (!csrf || !window.confirm(`Remove and revoke the ${clusterName} sign-in? Existing conversations that use it will require reconnection.`)) return;
      button.disabled = true;
      button.textContent = "Removing…";
      try {
        const response = await page.fetch(button.dataset.delegatedRemoveUrl, {
          method: "POST",
          headers: {"X-PodPilot-CSRF": csrf},
          credentials: "same-origin",
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.detail || "PodPilot could not remove the cluster sign-in.");
        window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify({
          tone: "success",
          message: `${clusterName} was removed from this PodPilot session.`,
        }));
        window.location.assign("/delegated/connect");
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        button.disabled = false;
        button.textContent = "Remove";
      }
    });
  });
  document.querySelector("[data-delegated-disconnect-url]")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    if (!csrf || !window.confirm("Clear and revoke every current cluster sign-in? Your saved cluster list and conversations will remain.")) return;
    button.disabled = true;
    button.textContent = "Removing…";
    try {
      const response = await page.fetch(button.dataset.delegatedDisconnectUrl, {
        method: "POST",
        headers: {"X-PodPilot-CSRF": csrf},
        credentials: "same-origin",
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.detail || "PodPilot could not clear the cluster sign-ins.");
      window.sessionStorage.setItem("podpilot-action-notice", JSON.stringify({
        tone: "success",
        message: "Cluster sign-ins cleared. Select clusters and sign in again.",
      }));
      window.location.assign("/delegated/connect");
    } catch (error) {
      if (toast) { toast.textContent = error.message; toast.hidden = false; }
      button.disabled = false;
      button.textContent = "Remove all sign-ins";
    }
  });
  const appendOptimisticTurn = (question) => {
    const panel = document.querySelector(".ask-panel");
    if (!panel) return null;
    const empty = panel.querySelector(".ask-empty");
    if (empty) empty.hidden = true;
    let thread = panel.querySelector(".ask-thread");
    if (!thread) {
      thread = document.createElement("div");
      thread.className = "chat-thread ask-thread";
      thread.dataset.scrollLatest = "";
      panel.querySelector(".panel-header")?.insertAdjacentElement("afterend", thread);
    }
    const userMessage = document.createElement("article");
    userMessage.className = "chat-message chat-user optimistic-message";
    const userMeta = document.createElement("div");
    userMeta.className = "chat-meta";
    const userName = document.querySelector(".identity-copy strong")?.textContent || "You";
    const userStrong = document.createElement("strong");
    userStrong.textContent = userName;
    userMeta.append(userStrong);
    const userContent = document.createElement("div");
    userContent.className = "chat-markdown";
    userContent.textContent = question;
    userMessage.append(userMeta, userContent);

    const pending = document.createElement("article");
    pending.className = "chat-message chat-assistant chat-pending optimistic-message";
    const pendingMeta = document.createElement("div");
    pendingMeta.className = "chat-meta";
    const pendingStrong = document.createElement("strong");
    pendingStrong.textContent = "PodPilot";
    const pendingLabel = document.createElement("span");
    pendingLabel.textContent = "investigating";
    pendingMeta.append(pendingStrong, pendingLabel);
    const thinking = document.createElement("div");
    thinking.className = "thinking-state";
    thinking.setAttribute("role", "status");
    thinking.setAttribute("aria-live", "polite");
    const spinner = document.createElement("span");
    spinner.className = "thinking-spinner";
    spinner.setAttribute("aria-hidden", "true");
    const thinkingCopy = document.createElement("div");
    const thinkingTitle = document.createElement("strong");
    thinkingTitle.textContent = "Live investigation";
    const thinkingStatus = document.createElement("p");
    thinkingStatus.textContent = "PodPilot is choosing and running useful checks.";
    thinkingCopy.append(thinkingTitle, thinkingStatus);
    thinking.append(spinner, thinkingCopy);
    pending.append(pendingMeta, thinking);
    thread.append(userMessage, pending);
    thread.scrollTop = thread.scrollHeight;
    return {empty, thread, nodes: [userMessage, pending]};
  };

  document.querySelectorAll("[data-followup-form]").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!csrf) return;
      const button = form.querySelector('button[type="submit"]');
      const label = form.querySelector("strong")?.textContent?.trim() || "Suggested check";
      const optimistic = appendOptimisticTurn(`Run suggested check: ${label}`);
      if (button) { button.disabled = true; button.textContent = "Starting…"; }
      try {
        const response = await page.fetch(form.action, {
          method: "POST",
          headers: {"X-PodPilot-CSRF": csrf},
          credentials: "same-origin",
        });
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.detail || "PodPilot could not run this suggested check.");
        }
        softNavigate(response.url);
      } catch (error) {
        optimistic?.nodes.forEach((node) => node.remove());
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        if (button) { button.disabled = false; button.textContent = "Run check"; }
      }
    });
  });

  const bindOperationDialog = (button) => {
    if (button.dataset.operationBound === "true") return;
    button.dataset.operationBound = "true";
    button.addEventListener("click", () => {
      const dialog = document.getElementById(button.dataset.operationOpen);
      if (dialog instanceof HTMLDialogElement && !dialog.open) dialog.showModal();
    });
  };
  const bindOperationDialogChrome = (dialog) => {
    dialog.querySelector("[data-operation-close]")?.addEventListener("click", () => dialog.close());
    if (dialog.dataset.operationBound === "true") return;
    dialog.dataset.operationBound = "true";
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
  };
  const operationDisplayText = (value) => String(value || "")
    .replaceAll("\\r\\n", "\n")
    .replaceAll("\\n", "\n")
    .replaceAll("\\t", "\t");
  const operationText = (value) => typeof value === "string"
    ? operationDisplayText(value)
    : JSON.stringify(value, null, 2);
  const operationFilterReason = (value) => ({
    "Credential-like values were redacted.": "Sensitive values were redacted.",
    "Kubernetes managedFields were omitted.": "Kubernetes-managed metadata was removed.",
    "Runner output reached its retained byte limit.": "Some command output was too long to display.",
    "Oversized JSON was replaced with structural metadata.": "A large response was summarized.",
    "The timeline retains bounded output excerpts.": "Only part of the command output is shown.",
  })[String(value || "")] || String(value || "");
  const operationTime = (value, includeDate = false) => {
    const parsed = value ? new Date(value) : null;
    if (!parsed || Number.isNaN(parsed.valueOf())) return "";
    return `${parsed.toLocaleString("en-CA", {
      ...(includeDate ? {year: "numeric", month: "2-digit", day: "2-digit"} : {}),
      hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
      timeZone: "America/Toronto",
    })} EST`;
  };
  let lastLiveOperationsSnapshot = null;
  const updateLiveOperations = (operations) => {
    const timeline = document.querySelector("[data-operation-timeline]");
    const count = document.querySelector("[data-activity-count]");
    if (!timeline || !Array.isArray(operations)) return;
    const panel = timeline.closest(".activity-tab-panel");
    const followUpdates = nearScrollEnd(panel);
    const previousKeys = new Set(Array.from(timeline.querySelectorAll("[data-live-operation]"), row => row.dataset.operationKey));
    const hasNewEntries = operations.some((item, index) => !previousKeys.has(String(item.tool_call_id || `operation-${index + 1}`)));
    const operationsSnapshot = JSON.stringify(operations);
    if (operationsSnapshot === lastLiveOperationsSnapshot) return;
    lastLiveOperationsSnapshot = operationsSnapshot;
    const operationKeys = new Set(operations.map((item) => String(item.tool_call_id || "")));
    timeline.querySelectorAll("[data-live-operation]").forEach((row) => {
      if (!operationKeys.has(row.dataset.operationKey || "")) row.remove();
    });
    document.querySelectorAll("[data-live-operation-dialog]").forEach((dialog) => {
      if (!operationKeys.has(dialog.dataset.operationKey || "")) dialog.remove();
    });

    operations.forEach((operation, index) => {
      const key = String(operation.tool_call_id || `operation-${index + 1}`);
      let row = Array.from(timeline.querySelectorAll("[data-live-operation]"))
        .find((item) => item.dataset.operationKey === key);
      if (!row) {
        row = document.createElement("li");
        row.dataset.liveOperation = "";
        row.dataset.operationKey = key;

      }
      // Current-turn operations follow saved history and retain their server order.
      timeline.insertBefore(row, timeline.querySelector("[data-operation-live-tail]"));
      row.className = `operation-event operation-status-${operation.status || "running"}`;
      row.classList.toggle("operation-write", operation.operation_kind === "write");
      const safeKey = key.replace(/[^a-zA-Z0-9_-]/g, "-");
      const dialogId = `operation-live-${timeline.dataset.runId || "run"}-${safeKey}`;
      const button = document.createElement("button");
      button.className = "operation-event-button";
      button.type = "button";
      button.dataset.operationOpen = dialogId;
      button.setAttribute("aria-haspopup", "dialog");
      button.setAttribute("aria-controls", dialogId);
      button.setAttribute("aria-label", `View ${String(operation.title || operation.tool || "operation").replaceAll("_", " ")} operation details${operation.operation_kind === "write" ? ". Write operation" : ""}${operation.content_filtered ? ". This item contains redacted or shortened content" : ""}`);
      const marker = document.createElement("span");
      marker.className = "operation-marker";
      marker.setAttribute("aria-hidden", "true");
      const body = document.createElement("div");
      body.className = "operation-event-body";
      const heading = document.createElement("div");
      heading.className = "operation-event-heading";
      const title = document.createElement("strong");
      title.textContent = String(operation.title || operation.tool || "operation").replaceAll("_", " ");
      heading.append(title);
      if (operation.content_filtered) {
        const filtered = document.createElement("span");
        filtered.className = "filtered-output-indicator";
        filtered.title = Array.isArray(operation.filter_reasons) ? operation.filter_reasons.map(operationFilterReason).join(" ") : "This item contains redacted or shortened content.";
        const image = document.createElement("img");
        image.src = "/static/icons/shield-exclamation.svg";
        image.alt = "";
        filtered.append(image);
        heading.append(filtered);
      }
      const status = document.createElement("span");
      status.className = "operation-status";
      status.textContent = String(operation.status || "running").replaceAll("_", " ");
      heading.append(status);
      const meta = document.createElement("div");
      meta.className = "operation-event-meta";
      const started = operationTime(operation.started_at);
      [started, operation.cluster_name || operation.cluster_id || "Unresolved cluster",
        Number.isFinite(operation.duration_ms) ? `${(operation.duration_ms / 1000).toFixed(1)}s` : ""]
        .filter(Boolean).forEach((value) => {
          const node = document.createElement(value === started ? "time" : "span");
          node.textContent = value;
          meta.append(node);
        });
      body.append(heading, meta);
      const preview = operation.command || operation.request;
      if (preview) {
        const code = document.createElement("code");
        code.textContent = operationText(preview);
        body.append(code);
      }
      button.append(marker, body);
      row.replaceChildren(button);
      bindOperationDialog(button);

      let dialog = Array.from(document.querySelectorAll("[data-live-operation-dialog]"))
        .find((item) => item.dataset.operationKey === key);
      if (!dialog) {
        dialog = document.createElement("dialog");
        dialog.className = "operation-dialog";
        dialog.dataset.operationDialog = "";
        dialog.dataset.liveOperationDialog = "";
        dialog.dataset.operationKey = key;
        document.body.append(dialog);
        page.cleanup(() => dialog.remove());
      }
      dialog.id = dialogId;
      dialog.setAttribute("aria-labelledby", `${dialogId}-title`);
      const dialogHeader = document.createElement("div");
      dialogHeader.className = "operation-dialog-header";
      const dialogHeading = document.createElement("div");
      const eyebrow = document.createElement("p");
      eyebrow.className = "eyebrow";
      eyebrow.textContent = `Operation ${operation.sequence || index + 1}`;
      const dialogTitle = document.createElement("h2");
      dialogTitle.id = `${dialogId}-title`;
      dialogTitle.textContent = String(operation.title || operation.tool || "operation").replaceAll("_", " ");
      dialogHeading.append(eyebrow, dialogTitle);
      const close = document.createElement("button");
      close.type = "button";
      close.dataset.operationClose = "";
      close.setAttribute("aria-label", "Close operation details");
      close.textContent = "×";
      dialogHeader.append(dialogHeading, close);
      const content = document.createElement("div");
      content.className = "operation-dialog-content";
      const facts = document.createElement("dl");
      facts.className = "operation-facts";
      const factValues = [
        ["Cluster", operation.cluster_name || operation.cluster_id || "Unresolved"],
        ["Status", String(operation.status || "running").replaceAll("_", " ")],
        ["Started", operationTime(operation.started_at, true)],
        ["Completed", operationTime(operation.completed_at, true)],
        ["Duration", Number.isFinite(operation.duration_ms) ? `${(operation.duration_ms / 1000).toFixed(2)} seconds` : ""],
        ["Exit code", operation.exit_code ?? ""],
      ];
      factValues.filter(([, value]) => value !== "").forEach(([label, value]) => {
        const fact = document.createElement("div");
        const term = document.createElement("dt");
        const description = document.createElement("dd");
        term.textContent = label;
        description.textContent = String(value);
        fact.append(term, description);
        facts.append(fact);
      });
      content.append(facts);
      if (operation.content_filtered) {
        const notice = document.createElement("div");
        notice.className = "operation-filter-notice";
        const image = document.createElement("img");
        image.src = "/static/icons/shield-exclamation.svg";
        image.alt = "";
        const noticeBody = document.createElement("div");
        const noticeTitle = document.createElement("strong");
        noticeTitle.textContent = "This item contains redacted or shortened content";
        const reasons = document.createElement("ul");
        (operation.filter_reasons || []).forEach((reason) => {
          const item = document.createElement("li");
          item.textContent = operationFilterReason(reason);
          reasons.append(item);
        });
        noticeBody.append(noticeTitle, reasons);
        notice.append(image, noticeBody);
        content.append(notice);
      }
      const sections = [
        ["Command", operation.command], ["Request", operation.request],
        ["Standard output", operation.stdout_excerpt], ["Standard error", operation.stderr_excerpt],
        ["Observations", operation.observations], ["Limitations", operation.limitations],
        ["Error", operation.error],
      ];
      sections.filter(([, value]) => value !== undefined && value !== null && value !== "" && (!Array.isArray(value) || value.length))
        .forEach(([label, value]) => {
          const section = document.createElement("section");
          const sectionTitle = document.createElement("h3");
          sectionTitle.textContent = label;
          const pre = document.createElement("pre");
          if (["Standard error", "Limitations", "Error"].includes(label)) pre.className = "operation-error";
          const code = document.createElement("code");
          code.textContent = operationText(value);
          pre.append(code);
          section.append(sectionTitle, pre);
          content.append(section);
        });
      dialog.replaceChildren(dialogHeader, content);
      bindOperationDialogChrome(dialog);
    });
    const completedCount = Number.parseInt(timeline.dataset.completedOperationCount || "0", 10) || 0;
    const total = completedCount + operations.length;
    if (count) count.textContent = `${total} operation${total === 1 ? "" : "s"}`;
    document.querySelector("[data-activity-empty]")?.toggleAttribute("hidden", total > 0);
    // Scroll only this panel; scrolling an entry into view can also move the chat/page.
    if (panel && (hasNewEntries || followUpdates)) panel.scrollTop = panel.scrollHeight;
  };

  let writeApprovalDialog = null;
  let writeApprovalId = null;
  const updateWriteApprovals = (approvals) => {
    const approval = approvals[0];
    if (!approval) {
      writeApprovalDialog?.close();
      writeApprovalDialog?.remove();
      writeApprovalDialog = null;
      writeApprovalId = null;
      return;
    }
    if (writeApprovalId === approval.id) return;
    writeApprovalDialog?.close();
    writeApprovalDialog?.remove();
    writeApprovalId = approval.id;
    const dialog = document.createElement("dialog");
    dialog.className = "operation-dialog write-approval-dialog";
    dialog.setAttribute("aria-labelledby", "write-approval-title");
    const header = document.createElement("header");
    header.className = "operation-dialog-header";
    const title = document.createElement("h2");
    title.id = "write-approval-title";
    title.textContent = "Review and approve this change";
    header.append(title);
    const content = document.createElement("div");
    content.className = "operation-dialog-content";
    const notice = document.createElement("p");
    notice.textContent = approval.notice;
    const risk = document.createElement("p");
    risk.textContent = approval.risk;
    const facts = document.createElement("dl");
    facts.className = "operation-facts";
    for (const [label, value] of [["Cluster", approval.cluster], ["API endpoint", approval.api_url], ["Requested by", approval.requester],
      ["Cluster identity", approval.cluster_identity], ["Method", approval.method],
      ["Target", approval.path], ["Expires", new Date(approval.expires_at).toLocaleString()]]) {
      const group = document.createElement("div");
      const dt = document.createElement("dt"); dt.textContent = label;
      const dd = document.createElement("dd"); dd.textContent = value;
      group.append(dt, dd); facts.append(group);
    }
    content.append(notice, risk, facts);
    for (const [label, value] of [["Command", approval.command], ["Query parameters", approval.query],
      ["Content type", approval.content_type], ["Exact request body (sensitive values redacted)", approval.body || "No request body"],
      ["Request fingerprint", approval.request_hash]]) {
      if (!value) continue;
      const heading = document.createElement("h3"); heading.textContent = label;
      const pre = document.createElement("pre");
      const code = document.createElement("code"); code.textContent = value;
      pre.append(code); content.append(heading, pre);
    }
    const error = document.createElement("p"); error.setAttribute("role", "alert");
    const actions = document.createElement("div"); actions.className = "write-approval-actions";
    const reject = document.createElement("button"); reject.type = "button";
    reject.className = "button secondary"; reject.textContent = "Reject change";
    const approve = document.createElement("button"); approve.type = "button";
    approve.className = "button primary"; approve.textContent = "Approve and execute once";
    const decide = async (decision) => {
      reject.disabled = true; approve.disabled = true; error.textContent = "";
      try {
        const response = await page.fetch(`/api/v1/write-approvals/${encodeURIComponent(approval.id)}/${decision}`, {
          method: "POST", credentials: "same-origin", headers: {"X-PodPilot-CSRF": csrf}
        });
        if (!response.ok) {
          const payload = await response.json();
          throw new Error(payload.detail || "Unable to save your decision.");
        }
        dialog.close(); dialog.remove();
        if (writeApprovalDialog === dialog) writeApprovalDialog = null;
      } catch (failure) {
        error.textContent = failure.message || "Unable to save your decision.";
        reject.disabled = false; approve.disabled = false;
      }
    };
    reject.addEventListener("click", () => { void decide("reject"); });
    approve.addEventListener("click", () => { void decide("approve"); });
    // Escape rejects; it can never approve a mutation.
    dialog.addEventListener("cancel", (event) => { event.preventDefault(); void decide("reject"); });
    actions.append(reject, approve); content.append(error, actions);
    dialog.append(header, content); document.body.append(dialog);
    writeApprovalDialog = dialog; dialog.showModal(); reject.focus({preventScroll: true}); content.scrollTop = 0; dialog.scrollTop = 0;
  };
  page.cleanup(() => { writeApprovalDialog?.close(); writeApprovalDialog?.remove(); });

  const pendingRun = document.querySelector(".chat-pending[data-adhoc-run-id]");
  if (pendingRun) {
    const progressTitle = pendingRun.querySelector("[data-progress-title]");
    const current = pendingRun.querySelector("[data-progress-current]");
    const log = pendingRun.querySelector("[data-progress-log]");
    let lastSeq = Number.parseInt(log?.dataset.lastSeq || "-1", 10);
    const hiddenProgressPhases = new Set(["queued", "starting"]);
    const displayedProgressMessages = new Set(
      Array.from(log?.querySelectorAll("[data-progress-items] li") || [], (item) => item.textContent)
    );
    const appendPhaseUpdate = (event, seq) => {
      const phaseName = event.phase || "investigating";
      if (
        !log || !event.message || hiddenProgressPhases.has(phaseName)
        || displayedProgressMessages.has(event.message)
      ) return;
      displayedProgressMessages.add(event.message);
      const phaseGroups = Array.from(log.querySelectorAll("[data-progress-phase]"));
      let group = phaseGroups.find((item) => item.dataset.progressPhase === phaseName);
      if (!group) {
        group = document.createElement("li");
        group.className = "progress-phase stream-row-fade";
        group.dataset.progressPhase = phaseName;
        const heading = document.createElement("div");
        heading.className = "progress-phase-heading";
        const marker = document.createElement("span");
        marker.setAttribute("aria-hidden", "true");
        const label = document.createElement("small");
        label.textContent = phaseName.replaceAll("_", " ");
        heading.append(marker, label);
        const items = document.createElement("ul");
        items.className = "progress-phase-updates";
        items.dataset.progressItems = "";
        group.append(heading, items);
        log.append(group);
      }
      const items = group.querySelector("[data-progress-items]");
      if (!items) return;
      const item = document.createElement("li");
      if (Number.isFinite(seq)) item.dataset.seq = String(seq);
      items.append(item);
      const fullText = String(event.message || "");
      let offset = 0;
      const stepFade = () => {
        if (!item.isConnected) return;
        const slice = fullText.slice(offset, offset + 3);
        if (slice) {
          const span = document.createElement("span");
          span.className = "stream-char-fade";
          span.textContent = slice;
          item.append(span);
          offset += 3;
          window.requestAnimationFrame(stepFade);
        } else {
          window.setTimeout(() => {
            if (item.isConnected) item.textContent = fullText;
          }, 220);
        }
      };
      window.requestAnimationFrame(stepFade);
      const progressItemsPerPhase = phaseName === "agent_command" ? 5 : 3;
      while (items.children.length > progressItemsPerPhase) items.firstElementChild?.remove();
    };
    const addProgress = (event) => {
      const seq = Number.parseInt(event.seq, 10);
      if (Number.isFinite(seq) && seq <= lastSeq) return;
      if (Number.isFinite(seq)) lastSeq = seq;
      if (progressTitle && event.phase) {
        progressTitle.textContent = event.phase === "queued" ? "Waiting to investigate" : "Live investigation";
      }
      if (current) {
        current.textContent = event.phase === "queued"
          ? "Your request is waiting for an available worker."
          : "PodPilot is choosing and running useful checks.";
      }
      const thread = pendingRun.closest(".ask-thread");
      const followUpdates = nearScrollEnd(thread);
      const previousTop = thread?.scrollTop;
      appendPhaseUpdate(event, seq);
      if (thread) {
        if (followUpdates) smoothFollowBottom(thread);
        else thread.scrollTop = previousTop;
      }
    };
    const finish = (payload) => {
      const thread = pendingRun.closest(".ask-thread");
      const destination = new URL(payload.location || window.location.pathname, window.location.href);
      if (payload.status === "succeeded") {
        try {
          window.sessionStorage.setItem(streamAnimateKey, JSON.stringify({path: destination.pathname, at: Date.now()}));
        } catch (_error) { /* optional */ }
      }
      if (thread && !nearScrollEnd(thread) && destination.pathname === window.location.pathname) {
        try {
          window.sessionStorage.setItem(chatScrollRestoreKey, JSON.stringify({top: thread.scrollTop, at: Date.now()}));
        } catch (_error) { /* Scroll restoration is optional. */ }
      }
      softNavigate(destination.href);
    };
    let source = null;
    let poll = null;
    let progressStopped = false;
    page.cleanup(() => { progressStopped = true; });
    const cancelRun = askSubmit?.matches("[data-run-cancel]") ? askSubmit : null;
    cancelRun?.addEventListener("click", async () => {
      if (!csrf || !cancelRun.dataset.cancelUrl) return;
      if (!window.confirm(
        "Cancel this investigation? PodPilot will attempt to stop the active model request and oc command. Operations that already completed cannot be rolled back."
      )) return;
      cancelRun.disabled = true;
      if (!cancelRun.classList.contains("composer-send-button")) {
        cancelRun.textContent = "Cancelling…";
      } else {
        cancelRun.setAttribute("aria-label", "Cancelling…");
        cancelRun.title = "Cancelling…";
      }
      if (current) current.textContent = "Requesting best-effort cancellation…";
      try {
        const response = await page.fetch(cancelRun.dataset.cancelUrl, {
          method: "POST",
          headers: {"X-PodPilot-CSRF": csrf},
          credentials: "same-origin",
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.detail || "PodPilot could not cancel this request.");
        progressStopped = true;
        source?.close();
        if (poll) window.clearInterval(poll);
        window.clearTimeout(progressWatchdog);
        softNavigate(payload.location || window.location.pathname);
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        cancelRun.disabled = false;
        cancelRun.textContent = "Cancel";
      }
    });
    const configuredTimeout = Number.parseInt(pendingRun.dataset.runTimeoutMs || "180000", 10);
    const reconcileStatus = async () => {
      if (progressStopped || !pendingRun.dataset.statusUrl) return false;
      try {
        const response = await page.fetch(pendingRun.dataset.statusUrl, {credentials: "same-origin"});
        if (!response.ok) return false;
        const payload = await response.json();
        payload.events?.forEach(addProgress);
        updateLiveOperations(payload.operations || []);
        updateWriteApprovals(payload.approvals || []);
        if (!["succeeded", "failed", "cancelled"].includes(payload.status)) return false;
        progressStopped = true;
        source?.close();
        if (poll) window.clearInterval(poll);
        window.clearTimeout(progressWatchdog);
        finish(payload);
        return true;
      } catch (_error) {
        return false;
      }
    };
    const progressWatchdog = page.timeout(async () => {
      if (await reconcileStatus()) return;
      progressStopped = true;
      source?.close();
      if (poll) window.clearInterval(poll);
      pendingRun.querySelector(".thinking-spinner")?.remove();
      if (current) current.textContent = "The investigation exceeded its progress deadline. Reload to check its final status.";
    }, (Number.isFinite(configuredTimeout) ? configuredTimeout : 180000) + 15000);
    if (window.EventSource && pendingRun.dataset.eventsUrl) {
      source = page.events(pendingRun.dataset.eventsUrl);
      source.addEventListener("progress", (event) => {
        try { addProgress(JSON.parse(event.data)); } catch (_error) { /* reconnect safely */ }
      });
      source.addEventListener("operations", (event) => {
        try { updateLiveOperations(JSON.parse(event.data)); } catch (_error) { /* reconnect safely */ }
      });
      source.addEventListener("complete", (event) => {
        progressStopped = true;
        source.close();
        if (poll) window.clearInterval(poll);
        window.clearTimeout(progressWatchdog);
        try { finish(JSON.parse(event.data)); } catch (_error) { window.location.reload(); }
      });
      source.onerror = () => {
        if (!progressStopped && current) current.textContent = "Progress connection interrupted; reconnecting…";
        void reconcileStatus();
      };
    }
    poll = page.interval(() => { void reconcileStatus(); }, 1500);
  }

  if (adhocForm?.dataset.chatUrl) {
    adhocForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!csrf) return;
      const submit = adhocForm.querySelector('button[type="submit"]');
      const textarea = adhocForm.querySelector("textarea");
      const rawResponseToggle = adhocForm.querySelector('input[name="include_raw_response"]');
      const reasoningSelect = adhocForm.querySelector('select[name="reasoning_effort"]');
      const question = textarea?.value.trim() || "";
      if (!question) return;
      const selectedClusters = Array.from(
        adhocForm.querySelectorAll("[data-cluster-checkbox]:checked")
      );
      if (!selectedClusters.length) {
        if (clusterPicker) clusterPicker.open = true;
        showToast("Select at least one cluster before starting an investigation.");
        updateAskSubmitAvailability();
        return;
      }
      const requestBody = new URLSearchParams(new FormData(adhocForm));
      requestBody.set("cluster_ids", JSON.stringify(selectedClusters.map((item) => item.value)));
      requestBody.set("message", question);
      const optimistic = appendOptimisticTurn(question);
      if (textarea) {
        textarea.value = "";
        resizeComposerTextarea();
      }
      if (composerDraftKey) window.sessionStorage.removeItem(composerDraftKey);
      textarea?.focus({preventScroll: true});
      if (rawResponseToggle) rawResponseToggle.disabled = true;
      if (reasoningSelect) reasoningSelect.disabled = true;
      if (submit) {
        submit.disabled = true;
        if (!submit.classList.contains("composer-send-button")) {
          submit.textContent = "Submitting…";
        } else {
          submit.setAttribute("aria-label", "Submitting…");
          submit.title = "Sending…";
        }
      }
      try {
        const response = await page.fetch(adhocForm.dataset.chatUrl, {
          method: "POST",
          headers: {"X-PodPilot-CSRF": csrf, "Content-Type": "application/x-www-form-urlencoded"},
          credentials: "same-origin",
          body: requestBody,
        });
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.detail || "PodPilot could not investigate this question.");
        }
        if (window.location.pathname === "/ask") {
          try {
            const nextPath = new URL(response.url, window.location.href).pathname;
            window.sessionStorage.setItem(titleAnimateKey, JSON.stringify({path: nextPath, at: Date.now()}));
          } catch (_error) { /* optional */ }
        }
        softNavigate(response.url);
      } catch (error) {
        showToast(error.message);
        optimistic?.nodes.forEach((node) => node.remove());
        if (optimistic?.empty) optimistic.empty.hidden = false;
        if (textarea) {
          textarea.value = question;
          resizeComposerTextarea();
        }
        if (composerDraftKey) window.sessionStorage.setItem(composerDraftKey, question);
        if (rawResponseToggle) rawResponseToggle.disabled = false;
        if (reasoningSelect) reasoningSelect.disabled = false;
        updateAskSubmitAvailability();
      }
    });
    const textarea = adhocForm.querySelector("textarea");
    textarea?.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
        if (askSubmit?.matches("[data-run-cancel]")) return;
        event.preventDefault();
        if (adhocForm.checkValidity()) adhocForm.requestSubmit();
      }
    });
  }
  document.querySelectorAll("[data-operation-open]").forEach(bindOperationDialog);
  document.querySelectorAll("[data-operation-dialog]").forEach(bindOperationDialogChrome);
  const tablePlainText = (table) => Array.from(table.rows).map((row) =>
    Array.from(row.cells).map((cell) => cell.textContent.trim()).join("\t")
  ).join("\r\n");
  const tableEmailHtml = (table) => {
    const emailTable = table.cloneNode(true);
    const columnCount = Math.max(...Array.from(emailTable.rows).map((row) => row.cells.length));
    emailTable.removeAttribute("id");
    emailTable.removeAttribute("class");
    emailTable.setAttribute("border", "0");
    emailTable.setAttribute("cellpadding", "0");
    emailTable.setAttribute("cellspacing", "0");
    emailTable.setAttribute("width", "100%");
    emailTable.style.cssText = "width:100%;max-width:720px;border-collapse:collapse;table-layout:fixed;font-family:Arial,sans-serif;font-size:14px;line-height:1.45;color:#172b4d;";
    Array.from(emailTable.rows).forEach((row) => {
      Array.from(row.cells).forEach((cell) => {
        cell.removeAttribute("class");
        cell.setAttribute("width", `${Math.round(100 / columnCount)}%`);
        cell.style.cssText = `width:${100 / columnCount}%;padding:8px 10px;border:1px solid #b8c2cc;text-align:left;vertical-align:top;overflow-wrap:anywhere;word-break:break-word;color:#172b4d;${cell.tagName === "TH" ? "background:#edf2f7;font-weight:700;" : "background:#ffffff;"}`;
        cell.querySelectorAll("div,p,strong,em,code,a,span").forEach((element) => {
          element.removeAttribute("class");
          element.style.color = element.tagName === "A" ? "#005ea8" : "#172b4d";
          if (element.tagName === "P" || element.tagName === "DIV") element.style.margin = "0";
          if (element.tagName === "CODE") {
            element.style.fontFamily = "Consolas, monospace";
            element.style.fontSize = "0.92em";
            element.style.background = "transparent";
            element.style.border = "0";
            element.style.padding = "0";
          }
        });
      });
    });
    return emailTable.outerHTML;
  };
  const legacyCopyHtml = (html) => {
    const staging = document.createElement("div");
    staging.contentEditable = "true";
    staging.style.cssText = "position:fixed;left:-10000px;top:0;";
    staging.innerHTML = html;
    document.body.append(staging);
    const selection = window.getSelection();
    const previousRanges = selection ? Array.from({length: selection.rangeCount}, (_, index) => selection.getRangeAt(index).cloneRange()) : [];
    const range = document.createRange();
    range.selectNodeContents(staging);
    selection?.removeAllRanges();
    selection?.addRange(range);
    const copied = document.execCommand("copy");
    staging.remove();
    selection?.removeAllRanges();
    previousRanges.forEach((previousRange) => selection?.addRange(previousRange));
    return copied;
  };
  document.querySelectorAll("[data-copy-table]").forEach((button) => {
    button.addEventListener("click", async () => {
      const table = document.getElementById(button.dataset.copyTable);
      if (!table) return;
      const html = tableEmailHtml(table);
      const plainText = tablePlainText(table);
      try {
        let copied = false;
        if (navigator.clipboard?.write && window.ClipboardItem) {
          try {
            await navigator.clipboard.write([new ClipboardItem({
              "text/html": new Blob([html], {type: "text/html"}),
              "text/plain": new Blob([plainText], {type: "text/plain"}),
            })]);
            copied = true;
          } catch (_clipboardError) { /* Try the selection-based fallback below. */ }
        }
        if (!copied) copied = legacyCopyHtml(html);
        if (!copied) throw new Error("Clipboard access was unavailable.");
        showToast("Table copied with email-friendly formatting.", "success", 5000);
      } catch (_error) {
        showToast("The table could not be copied. Check this site’s clipboard permission and try again.");
      }
    });
  });
  document.querySelectorAll("[data-csv-table]").forEach((button) => {
    button.addEventListener("click", () => {
      const table = document.getElementById(button.dataset.csvTable);
      if (!table) return;
      const escapeCell = (value) => {
        const safeValue = /^[=+\-@]/.test(value) ? `'${value}` : value;
        return `"${safeValue.replaceAll('"', '""')}"`;
      };
      const csv = Array.from(table.rows).map((row) =>
        Array.from(row.cells).map((cell) => escapeCell(cell.textContent.trim())).join(",")
      ).join("\r\n");
      const url = URL.createObjectURL(new Blob([csv], {type: "text/csv;charset=utf-8"}));
      const link = document.createElement("a");
      link.href = url;
      link.download = button.dataset.csvFilename || "podpilot-metrics.csv";
      document.body.append(link);
      link.click();
      link.remove();
      page.timeout(() => URL.revokeObjectURL(url), 0);
    });
  });
  document.querySelectorAll(".delete-chat-form").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!csrf || !form.dataset.deleteUrl) return;
      if (!window.confirm("Delete this conversation and its collected evidence? Any queued or running investigation will be cancelled. This cannot be undone.")) return;
      const button = form.querySelector('button[type="submit"]');
      if (button) { button.disabled = true; button.classList.add("is-busy"); button.setAttribute("aria-busy", "true"); }
      try {
        const response = await page.fetch(form.dataset.deleteUrl, {
          method: "POST", headers: {"X-PodPilot-CSRF": csrf}, credentials: "same-origin",
        });
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.detail || "The conversation could not be deleted.");
        }
        window.location.assign(response.url);
      } catch (error) {
        if (toast) { toast.textContent = error.message; toast.hidden = false; }
        if (button) { button.disabled = false; button.classList.remove("is-busy"); button.removeAttribute("aria-busy"); }
      }
    });
  });
})();

// Delegation also covers charts inserted by live conversation updates.
(() => {
  const tooltip = document.createElement("div");
  tooltip.className = "metric-marker-tooltip";
  tooltip.id = "metric-marker-tooltip";
  tooltip.setAttribute("role", "tooltip");
  tooltip.hidden = true;
  document.body.append(tooltip);
  page.cleanup(() => tooltip.remove());
  let active = null;
  const markerFor = (target) => target instanceof Element ? target.closest("[data-metric-marker]") : null;
  const hide = () => {
    if (active) active.removeAttribute("aria-describedby");
    active = null;
    tooltip.hidden = true;
  };
  const show = (marker) => {
    if (active && active !== marker) active.removeAttribute("aria-describedby");
    active = marker;
    tooltip.textContent = marker.dataset.metricMarker;
    marker.setAttribute("aria-describedby", tooltip.id);
    tooltip.hidden = false;
    const box = marker.getBoundingClientRect();
    const width = tooltip.offsetWidth;
    const height = tooltip.offsetHeight;
    tooltip.style.left = `${Math.max(12, Math.min(box.right + 12, window.innerWidth - width - 12))}px`;
    tooltip.style.top = `${Math.max(12, Math.min(box.top, window.innerHeight - height - 12))}px`;
  };
  page.on(document, "pointerover", (event) => {
    const marker = markerFor(event.target);
    if (marker) show(marker);
  });
  page.on(document, "pointerout", (event) => {
    const marker = markerFor(event.target);
    if (marker && !marker.contains(event.relatedTarget) && !tooltip.contains(event.relatedTarget) && document.activeElement !== marker) hide();
  });
  tooltip.addEventListener("pointerleave", () => {
    if (active && document.activeElement !== active) hide();
  });
  page.on(document, "focusin", (event) => {
    const marker = markerFor(event.target);
    if (marker) show(marker);
  });
  page.on(document, "focusout", (event) => {
    if (markerFor(event.target)) hide();
  });
  page.on(document, "click", (event) => {
    const marker = markerFor(event.target);
    if (marker) show(marker);
    else if (!tooltip.contains(event.target)) hide();
  });
  page.on(document, "keydown", (event) => {
    if (event.key === "Escape") hide();
    const marker = markerFor(event.target);
    if (marker && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      show(marker);
    }
  });
  page.on(window, "resize", hide);
  page.on(document, "scroll", (event) => {
    if (event.target !== tooltip) hide();
  }, true);
})();

(() => {
  page.on(document, "click", (event) => {
    document.querySelectorAll(".composer-options[open]").forEach((menu) => {
      if (!menu.contains(event.target)) menu.open = false;
    });
  });
  page.on(document, "keydown", (event) => {
    if (event.key !== "Escape") return;
    document.querySelectorAll(".composer-options[open]").forEach((menu) => {
      menu.open = false;
      menu.querySelector("summary").focus();
    });
  });
})();

});
