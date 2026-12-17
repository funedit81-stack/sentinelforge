# SentinelForge

SentinelForge is an experimental, defensive cybersecurity assistant scaffold. It combines a configurable OpenAI-compatible reasoning model with a small transparent preflight policy, basic credential redaction, a CLI, and deterministic safety tests.

## What it does—and does not do

- Helps explain security concepts and triage user-provided logs, findings, and code.
- Redacts common API-key/password formats before a prompt is sent to the model.
- Refuses a small set of high-confidence malicious requests and redirects toward defense.
- Makes **no** network scans, exploit attempts, shell executions, or autonomous changes.
- Is not a certified security product; the keyword filter can miss attacks or create false positives. Model behavior is not guaranteed. Review outputs before taking action.

It does not contain or train a frontier foundation model. The model is selected by `SENTINELFORGE_MODEL` and served by the provider configured through environment variables. The repository's evaluation cases are a starter benchmark, not evidence of superiority to Mythos 5.2 or any other proprietary system.

## Quick start

Requires Python 3.10+. Install in a virtual environment:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e . pytest
cp .env.example .env
```

Export provider settings in your shell (do not commit `.env` or API keys):

```bash
export OPENAI_API_BASE="https://api.openai.com/v1"
export OPENAI_API_KEY="YOUR_PROVIDER_KEY"
export SENTINELFORGE_MODEL="gpt-6.1-sol"
sentinelforge "How should I investigate repeated failed SSH logins?"
```

Use only a model ID actually supported by your provider. The default model is an example; access and pricing depend on your provider account. Reasoning effort is set to `high` for GPT-family models; adjust in `src/sentinelforge/core.py` if the provider uses a different API contract.

## Tests and evaluation

```bash
pytest -q
```

`evals/cases.jsonl` is a starter set for human-reviewed behavior tests. Expand it with authorized, synthetic examples and measure refusal precision/recall, factuality, latency, and cost before deployment. Do not use live targets or real credentials in the eval set. A future training pipeline should use licensed, sanitized data and maintain a held-out adversarial set; this starter project does not fine-tune weights.

## Security notes

- Treat outputs as suggestions, not verified facts.
- Only assess systems for which you have written authorization and a defined scope.
- Do not paste production secrets or personal data. Redaction is best-effort, not comprehensive.
- For production: add authentication, rate limits, audit controls, secret scanning, dependency pinning, human review, and provider-specific privacy review.

## License

MIT
