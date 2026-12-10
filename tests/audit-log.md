# Test and failure audit log

Format: ID | date | area | symptom | root cause | severity | fix | status

| ID | Date | Area | Symptom | Root cause | Sev | Fix | Status |
|---|---|---|---|---|---|---|---|
| A-001 | 2026-12-11 | Meko spike | `datapack_list` returned `conversation_id_required` | Meko Cloud nests nearly every tool under a conversation trace | Med | Every run calls `conversation_create` first and passes `conversation_id` | Fixed |
| A-002 | 2026-12-11 | Meko spike | Test memory landed in the default datapack instead of `tripwire-signals` | Spike parsed `name`/`id`; the real fields are `datapack_name`/`datapack_id`, so `datapack_id` was None and Meko used the default pack | Med | Parse the real fields; pipeline will pass explicit datapack ids from config | Open (pipeline) |
| A-003 | 2026-12-11 | Design | device-agent saw login-agent's private memory | `agent_id` attributes traces but does not filter search | High (design) | Baseline (Run A) uses in-process per-agent memory, no Meko retrieval | Fixed in plan |
| A-004 | 2026-12-11 | Tooling | pytest: `pyproject.toml: Invalid statement (line 1, col 1)` | PowerShell 5.1 `Out-File -Encoding utf8` writes a BOM; tomllib rejects it | Med | Stripped BOM; write files with the Write tool, not Out-File | Fixed |
| A-005 | 2026-12-11 | Config | Gemini: `API_KEY_INVALID` | `.env` GEMINI_API_KEY is 519 chars (expected about 39, `AIza...`): extra text pasted | Med | `llm.py` treats keys over 100 chars as absent and falls back to Claude Haiku; user to re-copy key | Waiting on user |
