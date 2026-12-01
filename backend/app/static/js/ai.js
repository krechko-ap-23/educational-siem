"use strict";

(() => {
    const panel = document.getElementById("ai-analysis");

    if (!panel) return;

    const button = document.getElementById("ai-explain-btn");
    const status = document.getElementById("ai-status");
    const result = document.getElementById("ai-result");

    function element(tag, text, className) {
        const node = document.createElement(tag);

        if (text !== undefined && text !== null) {
            node.textContent = String(text);
        }

        if (className) {
            node.className = className;
        }

        return node;
    }

    function section(title, className = "") {
        const node = element(
            "section",
            null,
            "ai-section " + className
        );

        node.append(element("h3", title));
        result.append(node);

        return node;
    }

    function renderList(parent, items) {
        const list = element("ul");

        for (const item of items || []) {
            list.append(element("li", item));
        }

        parent.append(list);
    }

    function metric(parent, label, value) {
        const card = element("div", null, "ai-metric");

        card.append(
            element("span", label),
            element("strong", value)
        );

        parent.append(card);
    }

    function render(data) {
        result.replaceChildren();
        result.hidden = false;

        const evidence = data.evidence || [];
        const coverage = data.coverage || {};
        const facts = data.facts || [];

        const metrics = element(
            "div",
            null,
            "ai-metrics"
        );

        metric(
            metrics,
            "Доступные доказательства",
            `${coverage.available_events ?? 0}/` +
            `${coverage.referenced_events ?? 0}`
        );

        metric(
            metrics,
            "Извлечённые факты",
            facts.length
        );

        metric(
            metrics,
            "Структурная валидация",
            data.validation
                ? data.validation.valid
                    ? "Пройдена"
                    : "Не пройдена"
                : "Не выполнялась"
        );

        metric(
            metrics,
            "Время обработки Ollama",
            Number.isFinite(data.metrics?.total_seconds)
                ? data.metrics.total_seconds.toFixed(2) + " с"
                : "—"
        );

        result.append(metrics);

        const verified = section(
            "Сведения из записей SIEM",
            "ai-facts"
        );

        for (const fact of facts) {
            const row = element(
                "div",
                null,
                "ai-fact"
            );

            row.append(
                element(
                    "strong",
                    fact.id + " · " + fact.text
                ),
                element(
                    "small",
                    "Доказательства: " +
                    fact.evidence.join(", ")
                )
            );

            verified.append(row);
        }

        const interpretation = data.interpretation;

        if (interpretation && data.status === "completed") {
            const hypotheses = section(
                "Гипотезы языковой модели",
                "ai-hypotheses"
            );

            hypotheses.append(
                element(
                    "p",
                    "Не являются установленными фактами.",
                    "ai-warning"
                )
            );

            for (const hypothesis of interpretation.hypotheses) {
                const row = element(
                    "div",
                    null,
                    "ai-hypothesis"
                );

                row.append(
                    element("p", hypothesis.text),
                    element(
                        "small",
                        "Ссылки на факты: " +
                        hypothesis.fact_refs.join(", ")
                    )
                );

                hypotheses.append(row);
            }

            renderList(
                section("Рекомендации модели", "ai-recommendations"),
                interpretation.recommendations
            );

            renderList(
                section("Ограничения анализа", "ai-limitations"),
                interpretation.limitations
            );
        }

        if (data.validation?.errors?.length) {
            renderList(
                section("Ошибки валидации", "ai-validation ai-warning"),
                data.validation.errors
            );
        }

        
        if (data.quality) {
            const quality = section(
                "Эвристическая оценка качества"
            );

            if (data.quality.warning_count === 0) {
                quality.append(
                    element(
                        "p",
                        "Формальных повторов не обнаружено.",
                        "ai-success"
                    )
                );
            } else {
                renderList(
                    quality,
                    data.quality.warnings.map(
                        item => item.message
                    )
                );
            }

            quality.append(
                element(
                    "small",
                    "Проверка не гарантирует смысловую достоверность ответа."
                )
            );
        }

        const incomplete =
            coverage.missing_events > 0 ||
            coverage.invalid_references > 0 ||
            coverage.truncated_events > 0;

        if (incomplete) {
            result.append(
                element(
                    "p",
                    "Внимание: набор доказательств неполный.",
                    "ai-warning"
                )
            );
        }

        const details = element(
            "details",
            null,
            "ai-section"
        );

        details.append(
            element("summary", "Связанные доказательства")
        );

        for (const event of evidence) {
            const row = element(
                "div",
                null,
                "ai-fact"
            );

            row.append(
                element(
                    "strong",
                    event.ref + " · " + event.source
                ),
                element("small", event.occurred_at)
            );

            if (
                /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
                    .test(event.event_uuid)
            ) {
                const link = element(
                    "a",
                    "Открыть исходное событие"
                );

                link.href = "/ui/events/" + event.event_uuid;
                row.append(link);
            }

            details.append(row);
        }

        result.append(details);

        if (data.model) {
            result.append(
                element(
                    "small",
                    "Модель: " + data.model
                )
            );
        }
    }

    button.addEventListener("click", async () => {
        button.disabled = true;
        button.setAttribute("aria-busy", "true");
        button.textContent = "Выполняется анализ…";

        result.hidden = true;
        result.replaceChildren();

        status.className = "ai-pending";
        status.textContent =
            "Извлекаем доказательства и обращаемся к локальной модели…";

        try {
            const response = await fetch(
                "/ui/alerts/" +
                encodeURIComponent(panel.dataset.alertId) +
                "/explain",
                {
                    method: "POST",
                    credentials: "same-origin",
                    cache: "no-store",
                    headers: {
                        "X-CSRF-Token":
                            panel.dataset.csrfToken
                    }
                }
            );

            if (!response.ok) {
                const errors = {
                    401: "Сессия истекла. Войдите повторно.",
                    403: "Запрос отклонён системой защиты.",
                    404: "Инцидент не найден.",
                    422: "Не удалось сформировать контекст анализа.",
                    429: "Модель занята. Попробуйте позже.",
                    503: "Сервис временно недоступен."
                };

                throw new Error(
                    errors[response.status] ||
                    `Ошибка анализа: HTTP ${response.status}`
                );
            }

            const data = await response.json();

            render(data);

            const messages = {
                completed:
                    "Анализ завершён. Структурная проверка пройдена.",
                rejected:
                    "Ответ модели отклонён валидатором.",
                model_unavailable:
                    "Модель недоступна. Показаны сведения из SIEM.",
                insufficient_evidence:
                    "Недостаточно доказательств для анализа."
            };

            status.textContent =
                messages[data.status] || "Неизвестный результат.";

            status.className =
                data.status === "completed"
                    ? "ai-success"
                    : "ai-warning";

        } catch (error) {
            result.hidden = true;
            status.textContent = error.message;
            status.className = "ai-warning";
        } finally {
            button.disabled = false;
            button.removeAttribute("aria-busy");
            button.textContent = "Повторить анализ";
        }
    });
})();
