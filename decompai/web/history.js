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
    async function request(suffix = "", confirmation, deep = false) {
      const options = confirmation
        ? {method: "POST", headers: {...headers, [deep ? "X-Confirm-Deep" : "X-Confirm-Summary"]: confirmation}} : {headers};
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
      const published = data.shared_deep;
      const preview = data.deep_preview;
      const describe = info => [
        info.stages.ghidra && "Ghidra · функций " + info.functions + ", с кодом " + info.code,
        info.stages.sandbox && "Песочница · событий " + info.events,
        Object.values(info.stages).some(s => s !== "completed") && "Есть неполные этапы"
      ].filter(Boolean).join("  /  ");
      box.append(element("h3", "Что получат другие по SHA-256"));
      const card = element("article");
      card.append(element("strong", "Быстрый отчёт сервера уже доступен всем с ключом."));
      if (published) {
        card.append(element("p", describe(published)), element("p", "Опубликовал ключ #" + published.author +
          " · " + published.created + " UTC. Вердикт сервера сохранён отдельно."));
        if (source.shared_deep?.info.checksum !== published.checksum) {
          card.append(button("Открыть опубликованный отчёт", () => {
            byId("hash-input").value = source.sha256;
            byId("hash-search").requestSubmit();
          }));
        }
      } else {
        card.append(element("p", "Углублённый отчёт ещё не опубликован."));
      }
      box.append(card);
      if (!("shared_deep" in data)) {
        box.append(element("p", "Этот сервер поддерживает только краткие сводки. Для обмена полными разборами обновите API."));
      } else if (data.deep_error) {
        box.append(element("p", data.deep_error));
      } else if (!data.permissions.includes("publish")) {
        box.append(element("p", "Публиковать разбор может владелец ключа Trusted. Читать опубликованные данные можно с вашей ролью."));
      } else if (preview && preview.checksum !== published?.checksum) {
        const offer = element("article", undefined, "publish-preview");
        offer.append(element("strong", "На этом компьютере · " + formatSize(preview.size)),
          element("p", describe(preview)),
          element("p", "Вместе с разбором будут переданы находки, доказательства и локальная оценка. Код, строки, пути и события могут содержать конфиденциальные данные."));
        offer.append(button(published ? "Обновить углублённый отчёт" : "Опубликовать углублённый отчёт", async () => {
          if (!confirm("Передать данные разбора всем пользователям с ключом? Опубликованный разбор этого SHA-256 будет заменён. Сам файл не отправляется.")) return;
          const result = await request("", preview.checksum, true);
          if (active()) await load(result.saved ? "Опубликовано. Другие пользователи получат разбор при следующем поиске." : "Этот отчёт уже опубликован.");
        }));
        box.append(offer);
      } else if (preview) {
        box.append(element("p", "Этот углублённый отчёт уже опубликован."));
      } else if (!published) {
        box.append(element("p", "Сначала запустите «Углублённый анализ» на компьютере с Ghidra. Для журнала событий включите песочницу до запуска. Затем нажмите «Поделиться отчётом»."));
      }
      const summaries = element("details");
      summaries.append(element("summary", data.additions.length ? "Краткие сводки · " + data.additions.length : "Опубликовать только счётчики и имена правил"),
        element("p", "Здесь только счётчики и названия правил. Граф и события передаются через публикацию углублённого отчёта."));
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
        summaries.append(card);
        summaries.open = !preview && !published;
      }
      for (const entry of data.additions) {
        const card = element("article");
        const label = entry.run_id === current.run_id ? "Текущая версия" : "Прошлая версия";
        card.append(element("strong", summary(entry)), element("p", label + " · " + entry.run_id.slice(0, 8) +
          " · ключ #" + entry.author + " · " + entry.created + " UTC"));
        summaries.append(card);
      }
      if (hasNewSummary || data.additions.length) box.append(summaries);
      box.append(element("h3", "История быстрых проверок"), element("p", "Архив содержит версии серверного анализа без клиентских дополнений."));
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
