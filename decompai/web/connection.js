"use strict";
(() => {
  const get = id => document.getElementById("connection-" + id);
  const dialog = get("dialog");
  let pending = false;
  const page = document.body.dataset;
  function showMode() {
    get("server").setAttribute("aria-pressed", String(Boolean(page.remote)));
    get("local").setAttribute("aria-pressed", String(!page.remote));
  }

  function applyMode(state) {
    page.connection = state.version;
    if (state.connected) page.remote = "1";
    else {
      delete page.remote;
      if (!byId("history-panel").hidden) usePanel("detection");
      byId("history-content").replaceChildren();
    }
    showMode();
    showError("");
    // The source label belongs to the open report, even when the next scan changes mode.
    if (!report) updateReport();
    else showSharing();
  }

  function show(state) {
    get("error").textContent = "";
    get("url").value = state.url;
    get("key").value = "";
    get("form").hidden = state.environment;
    get("forget").hidden = state.environment || !state.configured;
    get("state").textContent = state.environment
      ? "Подключение задано через переменные окружения. Чтобы сохранить ключ в профиле, уберите DECOMPAI_API_URL и DECOMPAI_API_TOKEN и перезапустите клиент."
      : state.configured
        ? "Сохранён ключ для «" + state.name + "». Для замены введите новый ключ."
        : "Введите ключ, выданный администратором. Клиент сохранит его в вашем профиле на этом компьютере.";
  }

  async function configure(data) {
    if (pending) return;
    pending = true;
    if (data?.mode) page.switching = "1";
    get("server").disabled = get("local").disabled = get("open").disabled = true;
    get("save").disabled = get("forget").disabled = get("close").disabled = true;
    get("error").textContent = "";
    try {
      const response = await fetch("/api/connection", data ? {
        method: "POST", headers: {"Content-Type": "application/json", "X-Connection-Version": page.connection},
        body: JSON.stringify(data)
      } : {});
      const state = await response.json();
      if (!response.ok) throw new Error(state.error || "Не удалось изменить подключение.");
      if (data?.mode) applyMode(state);
      else if (data) window.location.reload();
      else show(state);
    } catch (error) {
      if (data?.mode) showError(error.message);
      else get("error").textContent = error.message;
    } finally {
      pending = false;
      delete page.switching;
      get("server").disabled = get("local").disabled = get("open").disabled = false;
      get("save").disabled = get("forget").disabled = get("close").disabled = false;
    }
  }

  showMode();
  for (const mode of ["server", "local"]) {
    get(mode).onclick = () => {
      if (busy) return showError("Дождитесь завершения анализа, чтобы сменить режим.");
      if ((mode === "server") !== Boolean(page.remote)) configure({mode});
    };
  }
  get("open").onclick = () => {
    get("form").hidden = get("forget").hidden = true;
    get("state").textContent = "Проверяем настройки…";
    dialog.showModal();
    configure();
  };
  get("close").onclick = () => dialog.close();
  dialog.oncancel = event => { if (pending) event.preventDefault(); };
  dialog.onclose = () => { get("key").value = ""; };
  get("form").onsubmit = event => {
    event.preventDefault();
    configure({url: get("url").value.trim(), token: get("key").value.trim()});
    get("key").value = "";
  };
  get("forget").onclick = () => {
    if (confirm("Удалить сохранённый ключ и перейти в локальный режим? Сам ключ останется действующим на сервере.")) {
      configure({disconnect: true});
    }
  };
})();
