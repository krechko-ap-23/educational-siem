"use strict";

(() => {
    const allowed = new Set(["0", "15", "30", "60", "180"]);

    function intervalValue(value, fallback = 0) {
        return allowed.has(String(value))
            ? Number(value)
            : fallback;
    }

    function refreshDecision(now, deadline, seconds, paused) {
        if (seconds === 0) {
            return {
                deadline: now,
                remaining: 0,
                reload: false
            };
        }

        if (paused) {
            return {
                deadline: now + seconds * 1000,
                remaining: seconds,
                reload: false
            };
        }

        return {
            deadline,
            remaining: Math.max(
                0, Math.ceil((deadline - now) / 1000)
            ),
            reload: now >= deadline
        };
    }

    if (typeof document === "undefined") {
        if (typeof module !== "undefined") {
            module.exports = {
                intervalValue,
                refreshDecision
            };
        }
        return;
    }

    const root = document.querySelector("[data-auto-refresh]");
    if (!root) return;

    const select = root.querySelector("[data-refresh-interval]");
    const status = root.querySelector("[data-refresh-status]");
    const manual = root.querySelector("[data-refresh-now]");

    const key = "siem.refresh." + root.dataset.autoRefresh;
    const fallback = intervalValue(root.dataset.refreshDefault);

    let seconds = fallback;

    try {
        seconds = intervalValue(
            sessionStorage.getItem(key), fallback
        );
    } catch (_) {}

    select.value = String(seconds);

    function fingerprint(form) {
        return JSON.stringify(
            Array.from(new FormData(form).entries())
        );
    }

    const filters = Array.from(document.forms)
        .filter(form => form.method.toLowerCase() === "get")
        .map(form => ({
            form,
            initial: fingerprint(form)
        }));

    function dirty() {
        return filters.some(item =>
            fingerprint(item.form) !== item.initial
        );
    }

    function pauseReason() {
        if (document.hidden) {
            return "Вкладка неактивна";
        }

        if (dirty()) {
            return "Фильтры изменены, примените их";
        }

        const active = document.activeElement;

        if (
            active &&
            !root.contains(active) &&
            active.matches(
                "input, select, textarea, [contenteditable=true]"
            )
        ) {
            return "Редактирование фильтров";
        }

        if (window.getSelection()?.isCollapsed === false) {
            return "Выделение текста";
        }

        return "";
    }

    let deadline = Date.now() + seconds * 1000;
    let reloading = false;

    function reload() {
        if (reloading) return;
        reloading = true;
        window.location.reload();
    }

    function tick() {
        if (reloading) return;

        manual.disabled = dirty();

        const reason = pauseReason();

        const decision = refreshDecision(
            Date.now(), deadline, seconds, Boolean(reason)
        );

        deadline = decision.deadline;

        if (!seconds) {
            status.textContent = "Автообновление отключено";
        } else if (reason) {
            status.textContent = "Пауза: " + reason;
        } else {
            status.textContent =
                "Следующее обновление через " +
                (decision.remaining >= 60
                    ? Math.floor(decision.remaining / 60) + " мин. " +
                      (decision.remaining % 60) + " сек."
                    : decision.remaining + " сек.");
        }

        if (decision.reload) reload();
    }

    function reset() {
        deadline = Date.now() + seconds * 1000;
        tick();
    }

    select.addEventListener("change", () => {
        seconds = intervalValue(select.value);

        try {
            sessionStorage.setItem(key, String(seconds));
        } catch (_) {}

        reset();
    });

    manual.addEventListener("click", () => {
        if (!dirty()) reload();
    });

    document.addEventListener("visibilitychange", reset);

    window.addEventListener("pageshow", () => {
        reloading = false;
        reset();
    });

    root.hidden = false;
    reset();

    window.setInterval(tick, 1000);
})();
