import json
import urllib.request
import urllib.error

from app.ai.config import (
    OLLAMA_URL,
    OLLAMA_MODEL,
    OLLAMA_TIMEOUT,
    OLLAMA_CONTEXT,
    OLLAMA_MAX_TOKENS,
)


class OllamaError(RuntimeError):
    pass


def request_json(path, body=None):
    data = (
        None
        if body is None
        else json.dumps(body).encode("utf-8")
    )

    request = urllib.request.Request(
        OLLAMA_URL + path,
        data=data,
        headers={
            "Content-Type": "application/json",
        },
        method="GET" if body is None else "POST",
    )

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({})
    )

    try:
        with opener.open(
            request,
            timeout=OLLAMA_TIMEOUT,
        ) as response:
            return json.load(response)

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError,
    ) as error:
        raise OllamaError(
            "Ollama request failed"
        ) from error


def health():
    result = request_json("/api/tags")

    models = [
        item["name"]
        for item in result.get("models", [])
    ]

    return {
        "available": True,
        "model": OLLAMA_MODEL,
        "model_available": OLLAMA_MODEL in models,
    }


def generate(
    system,
    prompt,
    response_format="json",
):
    body = {
        "model": OLLAMA_MODEL,
        "system": system,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0,
            "num_ctx": OLLAMA_CONTEXT,
            "num_predict": OLLAMA_MAX_TOKENS,
            "seed": 42,
        },
    }

    if response_format is not None:
        body["format"] = response_format

    result = request_json(
        "/api/generate",
        body,
    )

    if result.get("done") is not True:
        raise OllamaError(
            "Generation not completed"
        )

    return {
        "response": result.get("response", ""),
        "model": result.get("model"),
        "finish_reason": result.get("done_reason"),
        "metrics": {
            "total_seconds":
                result.get("total_duration", 0) / 1e9,
            "load_seconds":
                result.get("load_duration", 0) / 1e9,
            "generation_seconds":
                result.get("eval_duration", 0) / 1e9,
            "prompt_tokens":
                result.get("prompt_eval_count", 0),
            "generated_tokens":
                result.get("eval_count", 0),
        },
    }
