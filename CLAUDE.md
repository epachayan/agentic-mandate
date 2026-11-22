@AGENTS.md

## Claude Code specifics
- For anything beyond a small fix, start in plan mode, agree the plan, then execute.
- AGENTS.md, CONTRIBUTING.md and the docs it names carry the context; prefer reading files over
  relying on memory of earlier sessions. Take the next task from docs/roadmap.md.
- Commit at the end of each step after the gates pass. Do not push unless told.
- Use subagents for read-only exploration across the services; keep edits in the main session.
