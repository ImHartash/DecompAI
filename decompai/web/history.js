"use strict";

(() => {
  const box = byId("history-content");
  const names = new Map(stageNames.map(([id, name]) => [id, name]));
  const units = {ghidra: "функций", sandbox: "событий"};
  let generation = 0;

  function summary(item) {
    const labels = item.rules?.length ? " · " + item.rules.join(", ") : "";
    return (names.get(item.stage) || item.stage) + " · " + (units[item.stage] || "совпадений") +
      " " + item.count + " · DecompAI " + item.version + labels;
  }

  function changes(current, previous) {
    const result = [];
    for (const [a, b, label] of [[current, previous, "Добавлены"], [previous, current, "Сняты"]]) {
      const diff = a.rules.filter(rule => !b.rules.includes(rule));
      if (diff.length) result.push(label + " · " + diff.join(", "));
    }
    const ids = new Set([...Object.keys(current.stages), ...Object.keys(previous.stages)]);
    for (const id of ids) {
      const before = previous.stages[id], after = current.stages[id];
      if (before !== after) result.push((names.get(id) || id) + " · " +
        (stateNames[before]?.[1] || before || "—") + " → " + (stateNames[after]?.[1] || after || "—"));
    }
    return result;
  }

  async function load(message = "") {
    const sequence = ++generation;
    const source = report;
    if (busy || !source) {
      box.replaceChildren(empty("Откройте отчёт, затем запросите историю по SHA-256."));
      return;
    }
    const active = () => sequence === generation && report === source && !busy;
    const path = "/api/history/" + source.run_id;
    const headers = {"X-Connection-Version": document.body.dataset.connection};
    async function request(suffix = "", confirmation) {
      const options = confirmation
        ? {method: "POST", headers: {...headers, "X-Confirm-Summary": confirmation}} : {headers};
      const response = await fetch(path + suffix, options);
      if (!response.ok) throw new Error((await response.json()).error || "История недоступна.");
      return suffix ? response.blob() : response.json();
    }
    const status = element("p", "Загружаем историю…");
    box.replaceChildren(status);
    function button(text, action) {
      const item = element("button", text, "secondary");
      item.onclick = async () => {
        if (!active()) return;
        item.disabled = true;
        try { await action(); }
        catch (error) { status.textContent = error.message; }
        finally { item.disabled = false; }
      };
      return item;
    }

    try {
      const data = await request();
      if (!active()) return;
      const current = data.revisions[0];
      status.textContent = message || "Роль ключа · " + data.role + " · Правила на сервере " + data.ruleset;
      if (data.outdated) {
        box.append(element("p", "Версия правил отчёта отличается от текущей или неизвестна."));
        if (selectedFile && data.permissions.includes("refresh")) {
          box.append(button("Обновить по текущим правилам", () => {
            if (confirm("Отправить файл на сервер для повторного быстрого анализа?")) {
              return analyzeFiles([selectedFile], "quick", true);
            }
          }));
        }
      }
      box.append(element("h3", "Дополнения доверенных клиентов"),
        element("p", "Эти данные показаны отдельно и не меняют вердикт сервера."));
      const hasNewSummary = data.preview.some(item => {
        const previous = data.additions.find(entry => entry.author === data.key_id &&
          entry.run_id === current.run_id && entry.stage === item.stage);
        return !previous || summary(previous) !== summary(item);
      });
      if (hasNewSummary) {
        const card = element("article");
        card.append(element("strong", "К публикации для версии " + current.run_id.slice(0, 8)));
        for (const item of data.preview) card.append(element("p", summary(item)));
        card.append(button("Опубликовать сводку", async () => {
          if (!confirm("Сделать показанные данные видимыми всем пользователям сервера вместе с номером ключа и временем?")) return;
          const result = await request("", data.confirmation);
          if (active()) await load(result.saved ? "Опубликовано этапов · " + result.saved : "Такая сводка уже есть.");
        }));
        box.append(card);
      }
      if (!data.additions.length) box.append(element("p", "Опубликованных сводок пока нет."));
      for (const entry of data.additions) {
        const card = element("article");
        const label = entry.run_id === current.run_id ? "Текущая версия" : "Прошлая версия";
        card.append(element("strong", summary(entry)), element("p", label + " · " + entry.run_id.slice(0, 8) +
          " · ключ #" + entry.author + " · " + entry.created + " UTC"));
        box.append(card);
      }
      box.append(element("h3", "Серверные отчёты"));
      data.revisions.forEach((entry, index) => {
        const card = element("article");
        const title = (index ? "Архив" : "Текущий") + " · " + (entry.created ? entry.created + " UTC" : "до обновления");
        card.append(element("strong", title, index ? "" : "current"),
          element("p", [entry.run_id?.slice(0, 8), entry.author && "ключ #" + entry.author,
            entry.ruleset && "правила " + entry.ruleset].filter(Boolean).join(" · ")),
          element("p", (entry.verdict || "—") + " · балл " + (entry.score ?? "—") + " · находок " + entry.findings));
        const previous = data.revisions[index + 1];
        if (previous) {
          for (const line of changes(entry, previous)) card.append(element("p", line));
          if (entry.rules.length >= 100 || previous.rules.length >= 100) {
            card.append(element("p", "Сравнение ограничено первыми 100 идентификаторами правил."));
          }
        }
        if (entry.run_id) card.append(button("Скачать JSON", async () => {
          const blob = await request("/" + entry.run_id);
          const link = element("a");
          link.href = URL.createObjectURL(blob);
          link.download = entry.run_id + ".json";
          link.click();
          setTimeout(() => URL.revokeObjectURL(link.href), 10000);
        }));
        box.append(card);
      });
    } catch (error) {
      if (active()) status.textContent = error.message;
    }
  }

  byId("history-tab").addEventListener("click", () => load());
})();
