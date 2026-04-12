"""
llm.py - Optional LLM analysis interface for high-risk diffs.

Design:
  - Only invoked when risk score >= LLM_SCORE_THRESHOLD (default: 5)
  - No hard dependency on any LLM SDK; adapt to any backend
  - Ships with a placeholder that can be swapped for real implementations

Pluggable backends (set LLM_BACKEND env var or config):
  - "openai"    → uses openai SDK (must be installed separately)
  - "anthropic" → uses anthropic SDK (must be installed separately)
  - "ollama"    → local Ollama REST API
  - "none"      → disabled (default)
"""

import os
import json
import logging
import urllib.request
import urllib.error
from typing import Optional, Dict, Any

logger = logging.getLogger(__name__)

LLM_SCORE_THRESHOLD = 5  # Only run LLM if score >= this

# ---------------------------------------------------------------------------
# Prompt template
# ---------------------------------------------------------------------------

ANALYSIS_PROMPT = """\
You are a software supply chain security expert.

Analyze the following code diff from a dependency update and determine if it \
contains malicious or suspicious behavior.

Package: {name} ({ecosystem})
Version change: {old} → {new}
Risk score (heuristic): {score}
Triggered rules: {rules}

Diff (added lines only):
```
{diff_excerpt}
```

Respond in JSON:
{{
  "verdict": "SAFE | SUSPICIOUS | MALICIOUS",
  "confidence": "LOW | MEDIUM | HIGH",
  "reason": "<one-sentence explanation>",
  "recommendation": "ALLOW | REVIEW | BLOCK"
}}
"""

# ---------------------------------------------------------------------------
# Backend implementations
# ---------------------------------------------------------------------------

def _analyze_openai(prompt: str, model: str = "gpt-4o-mini") -> Optional[Dict]:
    """Call OpenAI Chat API."""
    try:
        import openai  # type: ignore
        client = openai.OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))
        response = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            response_format={"type": "json_object"},
            temperature=0,
        )
        return json.loads(response.choices[0].message.content)
    except ImportError:
        logger.error("openai SDK not installed. Run: pip install openai")
        return None
    except Exception as exc:
        logger.error("OpenAI analysis failed: %s", exc)
        return None


def _analyze_anthropic(prompt: str, model: str = "claude-haiku-4-5-20251001") -> Optional[Dict]:
    """Call Anthropic Messages API."""
    try:
        import anthropic  # type: ignore
        client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))
        message = client.messages.create(
            model=model,
            max_tokens=512,
            messages=[{"role": "user", "content": prompt}],
        )
        text = message.content[0].text
        # Extract JSON from response
        start = text.find("{")
        end = text.rfind("}") + 1
        return json.loads(text[start:end]) if start != -1 else None
    except ImportError:
        logger.error("anthropic SDK not installed. Run: pip install anthropic")
        return None
    except Exception as exc:
        logger.error("Anthropic analysis failed: %s", exc)
        return None


def _analyze_ollama(prompt: str, model: str = "llama3") -> Optional[Dict]:
    """Call local Ollama REST API."""
    url = os.environ.get("OLLAMA_URL", "http://localhost:11434") + "/api/generate"
    payload = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "format": "json",
    }).encode()

    try:
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read())
            return json.loads(data.get("response", "{}"))
    except (urllib.error.URLError, json.JSONDecodeError) as exc:
        logger.error("Ollama analysis failed: %s", exc)
        return None


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

def analyze_with_llm(
    name: str,
    old_version: str,
    new_version: str,
    ecosystem: str,
    score: int,
    rules: list,
    diff_excerpt: str,
    backend: Optional[str] = None,
    model: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Analyze a suspicious diff with an LLM.

    Only invoked when score >= LLM_SCORE_THRESHOLD.
    Returns a dict with verdict/confidence/reason/recommendation, or None.

    Args:
        name, old_version, new_version, ecosystem: Package metadata.
        score:        Heuristic risk score.
        rules:        List of matched rule descriptions.
        diff_excerpt: Short excerpt of added diff lines.
        backend:      LLM backend to use ('openai', 'anthropic', 'ollama', 'none').
        model:        Model name override.
    """
    if score < LLM_SCORE_THRESHOLD:
        logger.debug("LLM skipped for %s (score %d < threshold %d)", name, score, LLM_SCORE_THRESHOLD)
        return None

    effective_backend = (
        backend
        or os.environ.get("SUPPLY_GUARD_LLM_BACKEND", "none")
    ).lower()

    if effective_backend == "none":
        logger.debug("LLM backend is 'none'; skipping LLM analysis for %s", name)
        return None

    prompt = ANALYSIS_PROMPT.format(
        name=name,
        ecosystem=ecosystem,
        old=old_version,
        new=new_version,
        score=score,
        rules=", ".join(rules) if rules else "none",
        diff_excerpt=diff_excerpt[:1500],
    )

    logger.info("Sending %s@%s diff to LLM backend: %s", name, new_version, effective_backend)

    if effective_backend == "openai":
        return _analyze_openai(prompt, model=model or "gpt-4o-mini")
    elif effective_backend == "anthropic":
        return _analyze_anthropic(prompt, model=model or "claude-haiku-4-5-20251001")
    elif effective_backend == "ollama":
        return _analyze_ollama(prompt, model=model or "llama3")
    else:
        logger.warning("Unknown LLM backend: %s", effective_backend)
        return None
