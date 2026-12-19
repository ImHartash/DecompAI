"use strict";
(() => {
  const get = id => document.getElementById("connection-" + id);
  const dialog = get("dialog");
  let pending = false;
  function show(state) {
    get("error").textContent = "";
    get("url").value = state.url;
    get("key").value = "";
    get("form").hidden = state.environment;
    get("forget").hidden = state.environment || !state.connected;
    get("state").textContent = state.environment
      ? "Подключение задано через переменные окружения. Чтобы сохранить ключ в профиле, уберите DECOMPAI_API_URL и DECOMPAI_API_TOKEN и перезапустите клиент."
      : state.connected
        ? "Сохранён ключ для «" + state.name + "». Для замены введите новый ключ."
        : "Введите ключ, выданный администратором. Клиент сохранит его в вашем профиле на этом компьютере.";
  }

  async function configure(data) {
    if (pending) return;
    pending = true;
    get("save").disabled = get("forget").disabled = get("close").disabled = true;
    get("error").textContent = "";
    try {
      const response = await fetch("/api/connection", data ? {
        method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(data)
      } : {});
      const state = await response.json();
      if (!response.ok) throw new Error(state.error || "Не удалось изменить подключение.");
      show(state);
      if (data) window.location.reload();
    } catch (error) {
      get("error").textContent = error.message;
    } finally {
      pending = false;
      get("save").disabled = get("forget").disabled = get("close").disabled = false;
    }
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
