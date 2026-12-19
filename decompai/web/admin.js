"use strict";
const el = id => document.getElementById(id);
let adminKey = "";

async function api(method, suffix = "", data) {
  const response = await fetch("/v1/keys" + suffix, {
    method, redirect: "error", cache: "no-store",
    headers: {Authorization: "Bearer " + adminKey, "Content-Type": "application/json"},
    body: data ? JSON.stringify(data) : undefined
  });
  if (response.status === 401) {
    logout();
    throw new Error("Вход не выполнен.");
  }
  if (!response.ok) throw new Error("Запрос отклонён (HTTP " + response.status + "). Обновите список.");
  if (response.status !== 204) return response.json();
}

function clearToken() {
  el("token").value = "";
  el("issued").hidden = true;
  el("issue").hidden = false;
  el("copy").textContent = "Скопировать";
}

function logout() {
  adminKey = "";
  el("content").replaceChildren();
  el("secret").value = el("error").textContent = "";
  el("login").hidden = false;
  el("logout").hidden = true;
}

async function run(action) {
  el("error").textContent = "";
  const buttons = document.querySelectorAll("button, #role, .user select");
  buttons.forEach(b => b.disabled = true);
  try { await action(); }
  catch (err) {
    if (!el("login").hidden) adminKey = "";
    el("error").textContent = err instanceof TypeError ? "Сервер недоступен. Проверьте соединение." : err.message;
  } finally { buttons.forEach(b => b.disabled = false); }
}

function node(tag, value) {
  const item = document.createElement(tag);
  item.textContent = value;
  return item;
}

async function refresh() {
  const items = await api("GET");
  const stats = await api("GET", "/stats");
  if (!adminKey) return;
  const counts = stats.counts;
  el("totals").textContent = "Отчётов " + stats.files + " · В архиве " + stats.archived +
    " · Дополнений " + stats.additions + " · Правила " + stats.ruleset +
    " · Конфигурация базы " + (stats.db_configured ? "найдена" : "отсутствует");
  el("activity").textContent = "С запуска · HIT " + (counts.HIT || 0) + " · MISS " + (counts.MISS || 0) +
    " · BYPASS " + (counts.BYPASS || 0) + " · До 10 запросов записи в минуту на ключ";
  el("events").replaceChildren(...stats.events.map(event => node("p",
    new Date(event.at * 1000).toLocaleString() + " · #" + event.key + " · " + event.action)));
  el("users").replaceChildren();
  el("count").textContent = "· активно " + items.filter(item => !item.revoked).length;
  if (!items.length) el("users").append(node("p", "Ключей пока нет. Создайте первый ключ выше."));
  for (const item of items) {
    const row = document.createElement("div");
    row.className = "row user" + (item.revoked ? " revoked" : "");
    const info = document.createElement("div");
    info.append(node("strong", item.name), node("p", "#" + item.id + " · " + item.created + " UTC"));
    const seen = stats.last_seen[item.id];
    if (seen) info.append(node("p", "Последний запрос · " + new Date(seen * 1000).toLocaleString()));
    row.append(info, node("span", item.revoked ? "Отозван" : "Активен"));
    if (!item.revoked) {
      const role = el("role").cloneNode(true);
      role.removeAttribute("id");
      role.disabled = false;
      role.setAttribute("aria-label", "Роль для " + item.name);
      if (item.role === "legacy") {
        const legacy = new Option("Legacy · прежние права", "legacy");
        legacy.disabled = true;
        role.add(legacy);
      }
      role.value = item.role;
      role.onchange = () => {
        const next = role.value;
        role.value = item.role;
        if (confirm("Изменить роль ключа #" + item.id + " с " + item.role + " на " + next + "?")) {
          run(async () => {
            await api("PATCH", "/" + item.id, {role: next});
            await refresh();
          });
        }
      };
      row.append(role);
      const button = node("button", "Отозвать");
      button.onclick = () => {
        if (confirm("Отозвать ключ «" + item.name + "» (#" + item.id + ")? Восстановить его нельзя.")) {
          run(async () => {
            await api("DELETE", "/" + item.id);
            if (el("issued").dataset.id === String(item.id)) clearToken();
            await refresh();
          });
        }
      };
      row.append(button);
    }
    el("users").append(row);
  }
  el("login").hidden = true;
  el("panel").hidden = el("logout").hidden = false;
}

el("signin").onsubmit = event => {
  event.preventDefault();
  if (!window.isSecureContext) {
    el("error").textContent = "Используйте HTTPS или локальный SSH-туннель.";
    return;
  }
  adminKey = el("secret").value.trim();
  el("secret").value = "";
  run(async () => {
    const response = await fetch("./view", {
      headers: {Authorization: "Bearer " + adminKey}, redirect: "error", cache: "no-store"
    });
    if (!response.ok) throw new Error("Вход не выполнен.");
    const view = await response.text();
    if (!adminKey) return;
    const doc = new DOMParser().parseFromString(view, "text/html");
    el("content").replaceChildren(doc.getElementById("panel"));
    bindPanel();
    await refresh();
  });
};

function bindPanel() {
  el("issue").onsubmit = event => {
    event.preventDefault();
    const name = el("name").value.trim();
    if (!name) return el("name").focus();
    run(async () => {
      const key = await api("POST", "", {name, role: el("role").value});
      if (!adminKey) return;
      el("issued-title").textContent = "Ключ для «" + key.name + "» · " + key.role;
      el("role").value = "viewer";
      el("token").value = key.token;
      el("issued").dataset.id = key.id;
      el("name").value = "";
      el("issued").hidden = false;
      el("issue").hidden = true;
      await refresh();
    });
  };
  el("copy").onclick = async () => {
    try {
      await navigator.clipboard.writeText(el("token").value);
      el("copy").textContent = "Скопировано";
    } catch { el("token").select(); }
  };
  el("close").onclick = clearToken;
  el("reload").onclick = () => run(refresh);
}

el("logout").onclick = logout;
window.addEventListener("pagehide", logout);
