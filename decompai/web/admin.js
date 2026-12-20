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

function formatSpace(bytes) {
  const units = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ"];
  let unit = 0;
  while (bytes >= 1024 && unit < units.length - 1) {
    bytes /= 1024;
    unit++;
  }
  return bytes.toLocaleString("ru-RU", {maximumFractionDigits: 1}) + " " + units[unit];
}

function showDisk(disk) {
  const meter = el("disk");
  meter.hidden = !disk?.total;
  if (meter.hidden) {
    el("space").textContent = "Нет данных о свободном месте";
    return;
  }
  meter.max = disk.total;
  meter.value = disk.used;
  el("space").textContent = "Свободно " + formatSpace(disk.free) + " из " + formatSpace(disk.total)
    + " · занято " + Math.round(100 * disk.used / disk.total) + "%";
}

function revisionLine(version) {
  return [version.created && version.created + " UTC", version.author && "ключ #" + version.author,
    version.verdict, "находок " + (version.findings ?? "—"), "балл " + (version.score ?? "—"),
    version.ruleset && "правила " + version.ruleset].filter(Boolean).join(" · ");
}

function reportRow(item) {
  const row = document.createElement("article");
  const heading = document.createElement("div");
  heading.className = "row";
  const copy = node("button", "Копировать");
  const digest = node("code", item.sha256);
  copy.onclick = async () => {
    try {
      await navigator.clipboard.writeText(item.sha256);
      copy.textContent = "Скопировано";
    } catch {
      window.getSelection().selectAllChildren(digest);
      copy.textContent = "Ctrl+C";
    }
  };
  heading.append(digest, copy);
  row.append(heading);
  const [current, ...older] = item.revisions;
  const quick = node("p", "");
  quick.append(node("strong", "Быстрый · "), current ? revisionLine(current) : "Отчёт без истории версий");
  row.append(quick);
  if (item.deep) {
    const deep = item.deep;
    const label = node("strong", "Углублённый · ");
    label.className = "deep";
    const line = node("p", "");
    line.append(label, [deep.created + " UTC", "ключ #" + deep.author,
      deep.findings != null && "находок " + deep.findings,
      deep.stages.ghidra && "функций " + deep.functions,
      deep.stages.sandbox && "событий " + deep.events,
      current && deep.base_run_id !== current.run_id && "до последнего реанализа"].filter(Boolean).join(" · "));
    row.append(line);
  }
  if (older.length) {
    const history = document.createElement("details");
    history.append(node("summary", "Предыдущие проверки · " + older.length));
    for (const version of older) history.append(node("p", revisionLine(version)));
    row.append(history);
  }
  return row;
}

function bindCatalog() {
  async function load(prefix, cursors) {
    const params = new URLSearchParams({prefix});
    if (cursors.length) params.set("before", cursors[cursors.length - 1]);
    el("report-status").textContent = "Загружаем проверки…";
    el("reports").replaceChildren();
    el("previous").hidden = el("next").hidden = true;
    let data;
    try {
      data = await api("GET", "/reports?" + params);
    } catch (error) {
      if (adminKey) el("report-status").textContent = "Не удалось получить список проверок.";
      throw error;
    }
    if (!adminKey) return;
    el("reports").replaceChildren(...data.items.map(reportRow));
    el("report-status").textContent = data.items.length
      ? "Страница " + (cursors.length + 1) + " · Показано хешей " + data.items.length + " · Сначала новые"
      : "Сохранённых проверок по этому запросу нет.";
    el("previous").hidden = !cursors.length;
    el("next").hidden = data.before === null;
    el("previous").onclick = () => run(() => load(prefix, cursors.slice(0, -1)));
    el("next").onclick = () => run(() => load(prefix, [...cursors, data.before]));
  }
  function search() {
    if (el("search").reportValidity()) return load(el("digest").value, []);
  }
  function switchTab(reports) {
    el("keys-view").hidden = reports;
    el("reports-view").hidden = !reports;
    el("keys-tab").setAttribute("aria-pressed", String(!reports));
    el("reports-tab").setAttribute("aria-pressed", String(reports));
    if (reports) run(search);
  }
  el("keys-tab").onclick = () => switchTab(false);
  el("reports-tab").onclick = () => switchTab(true);
  el("search").onsubmit = event => {
    event.preventDefault();
    run(search);
  };
  el("reset-search").onclick = () => {
    el("digest").value = "";
    run(search);
  };
  el("reload").onclick = () => run(async () => {
    await refresh();
    if (!el("reports-view").hidden) await search();
  });
}

async function refresh() {
  const items = await api("GET");
  const stats = await api("GET", "/stats");
  if (!adminKey) return;
  showDisk(stats.disk);
  const counts = stats.counts;
  el("totals").textContent = "Отчётов " + stats.files + " · Углублённых " + stats.deep + " · В архиве " + stats.archived +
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
  bindCatalog();
}

el("logout").onclick = logout;
window.addEventListener("pagehide", logout);
