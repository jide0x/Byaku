---
name: explain-simply
description: Explain completed or existing work in clear, simple terms, with plain-language explanations, concrete examples, and honest limits. Use when the user asks "explain what you did", "how does this work", "explain it simply", or wants a concise walkthrough of code or behavior without jargon.
---

# Explain Simply

Explain the work so a reader who knows basic programming, but not this codebase, can understand it. Ground every statement in the actual files and behavior.

## Before writing

1. Read the relevant files or diff. Do not explain from memory if the code may have changed.
2. Identify the one-sentence purpose, the important moving parts, and what is not implemented yet.
3. Check for safety rules, limits, or assumptions the reader must know.

## Response shape

Use short sections and plain language:

1. **What it does** — one or two sentences.
2. **What changed** — the files or behaviors added/modified.
3. **How it works** — a short numbered or bulleted flow, with an analogy if helpful.
4. **Why it works this way** — key design choices and safety guards.
5. **Concrete example** — a tiny input and output, or a code snippet if needed.
6. **What it does not do** — limits, gaps, and unverified claims.

## Rules

- Prefer simple words over jargon. If a technical term is necessary, define it once in plain language.
- Do not dump large code blocks unless the user asks for code. Show only the line or snippet that makes the point.
- Separate what is implemented from what is planned or missing.
- Use real file paths and real behavior; never invent features or results.
- Keep it concise. Cut repetition and filler.
- End with one sentence summarizing the core idea.
