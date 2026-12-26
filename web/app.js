(function () {
  const badge = document.getElementById("wasmStatus");
  const term = document.getElementById("terminalOut");
  const vaultBadge = document.getElementById("vaultBadge");
  const masterEl = document.getElementById("masterKey");
  const svcEl = document.getElementById("svcName");
  const usrEl = document.getElementById("usrName");

  document.querySelectorAll("[data-action]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const act = btn.dataset.action;
      if (act === "wrong") {
        dispatch("unlock", "incorrect-passphrase", false);
      } else if (act === "tamper") {
        dispatch("unlock", masterEl.value, true);
      } else if (act === "reset") {
        masterEl.value = "kochi-master-vault-2026!";
        dispatch("reset", masterEl.value, false);
      } else {
        dispatch(act, masterEl.value, false);
      }
    });
  });

  document.getElementById("addPrimaryBtn").addEventListener("click", () => {
    dispatch("add", masterEl.value, false);
  });

  function dispatch(action, master, tamper) {
    if (typeof window.jmjDemoDispatch !== "function") return;
    const res = JSON.parse(window.jmjDemoDispatch(JSON.stringify({
      action: action,
      master: master,
      service: svcEl.value,
      username: usrEl.value,
      tamper: tamper ? "true" : "false"
    })));

    if (!res.ok) {
      vaultBadge.textContent = "AEAD Rejected";
      term.textContent = "VaultException:\n  " + res.error;
      return;
    }

    vaultBadge.textContent = "Authenticated (" + res.vault_bytes + " B)";
    term.textContent = res.report;
    document.getElementById("mCount").textContent = res.entry_count;
    document.getElementById("mBytes").textContent = res.vault_bytes + " B";
    document.getElementById("mIters").textContent = res.kdf_iters;
  }

  try {
    if (typeof main === "function") main([]);
    badge.textContent = "TeaVM Java AOT Active";
    badge.classList.add("ready");
    dispatch("unlock", masterEl.value, false);
  } catch (err) {
    badge.textContent = "TeaVM Boot Error";
    term.textContent = "Failed to initialize teavm.js: " + err.message;
  }
})();
