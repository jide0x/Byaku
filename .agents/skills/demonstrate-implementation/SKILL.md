---
name: demonstrate-implementation
description: Demonstrate implemented code by running it on real or synthetic inputs and showing actual command output. Use when the user asks "show me it works", "prove it", "run a demo", or wants to see a feature demonstrated rather than only described.
---

# Demonstrate Implementation

Prove the feature works by running the real code. Show the command and the actual output; never fabricate results.

## Process

1. **Find the entry point.** Inspect the code, README, tests, or pyproject to find the correct command/module. Use the project's environment (for example `.venv/bin/python` or `.venv/bin/pytest`) rather than the system Python when a virtualenv exists.
2. **Run the existing tests first** when practical. Report the real result. If tests fail, stop and show the failure instead of hiding it.
3. **Run a focused demo.** Prefer the same API or CLI users will call. Use small synthetic data that covers:
   - the main happy path
   - at least one important edge case or safety rule (for example denied, malformed, unmapped, or sensitive input)
   - one case that shows a notable mismatch or decision in the implementation
4. **Keep the workspace clean.** Use temporary files for fixtures; avoid modifying tracked files or calling paid/network services unless the user asked. Do not require real credentials when synthetic data works.
5. **Show real output.** Include the exact command and the output actually printed (trim only irrelevant logs). If a command fails or cannot run, say so plainly and show the error.
6. **Explain what each case proves.** Keep the explanation short and tie each case to a feature or safety rule.

## Rules

- Never claim something ran if it did not run.
- Never invent output or edit output to look better.
- Prefer small, readable examples over huge logs.
- If the demo needs setup or a missing dependency, explain the blocker and show what could be verified instead.
- End with a short summary of what the demo confirmed and what it did not cover.
