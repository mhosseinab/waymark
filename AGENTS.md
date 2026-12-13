# Codex Local Guidance

## Coding Quality

All ordinary coding should follow clean-code principles by default: clear names, small cohesive functions, direct control flow, typed or validated boundaries, actionable error handling, minimal duplication, and changes scoped to the task.

Use the `clean-code-guidelines` skill when the user explicitly asks to refactor, simplify, review maintainability, reduce technical debt, or focus on code quality as the main task.

## Current Third-Party Docs

Use Context7 for current documentation before answering or coding against any third-party library, framework, SDK, API, CLI, or cloud/infra tool, even well-known ones. Treat training data as stale for these surfaces; use the `context7-verification` skill for the detailed workflow.

## Multi-Agent Work

When a task has clearly independent subtasks that would benefit from parallel agents, ALWAYS ask for explicit permission to activate multi-agent delegation. Treat this as the default offer for beneficial cases: keep the question concise, explain what would be split across agents, and continue locally unless permission is granted.

Do not ask for multi-agent activation for small, tightly coupled, or immediately blocking work where delegation would add coordination overhead.

## Git Branch Naming

- Name new branches by purpose: `feature/`, `fix/`, `hotfix/`, `refactor/`, `chore/`, `docs/`, `test/`, or `ci/`.
- Reserve `hotfix/` for urgent production fixes.
- Use lowercase kebab-case and a short, descriptive name.
- Include the issue number when available: `feature/123-device-management`, `fix/456-profile-switch`.
- Follow an established repository convention when one exists. Add a harness prefix only when required, for example `codex/feature/123-device-management`.
- Avoid generic names, personal names, dates, and opaque step numbers.
- Keep each branch focused on one coherent change.
- Do not rename published branches without coordinating their open pull requests.

## Delivery Budget

- Name the requested acceptance criterion before extra investigation; defer unrelated polish and hypothetical concerns.
- Nonblocking issues: at most two targeted attempts or ten minutes, then record evidence/next action once and move on. Do not reset the budget by switching tools or agents.
- Real correctness/security/data-loss/required release gates: isolate the first failing check and surface the exact blocker; never bypass it or loop. Continue independent authorized work.
- Delegate bounded outcomes, reuse valid unchanged-code evidence, and avoid repeated full suites, broad searches and speculative analysis. At ten minutes without a meaningful diff/test result, stop and re-split. Keep checkpoints short.

## Pattern and Scope Discipline

- Identify the task type before you design the solution.
- Inspect the nearest established implementation before you add a new pattern.
- Follow the repository’s dominant pattern unless a requirement makes it unsuitable.
- State the concrete reason for each material deviation from that pattern.
- Implement the smallest change that satisfies the acceptance criteria.
- Treat explicit exclusions, time limits, and requested operations as scope boundaries.
- Do not implement every valid production concern.
- Record useful but non-required concerns as limitations or future improvements.
- Do not turn a documented limitation into a new subsystem unless the task requires it.
- Prefer repository conventions over a more elaborate custom design.
- Avoid new infrastructure, configuration, credentials, persistence, or abstractions unless they are necessary for the requested behavior.
- Before accepting a scope addition, assess its effect on complexity, maintenance, testing, documentation, and delivery time.
- Tell the user when an addition weakens the original scope or evaluation story.
- Recommend a separate follow-up when an improvement is valuable but not required.
- When the user confirms an extension, keep it isolated where practical so the original minimal deliverable remains available.
- Use tests to prove required behavior. Do not use test volume as a substitute for scope discipline.
- Spend the final work period closing required evidence gaps instead of adding optional features.
- Stop when the required behavior, repository checks, and delivery artifact are complete.
- Demonstrate senior judgment through deliberate choices and clear tradeoffs. Do not equate more code with greater seniority.

---

# Waymark contributor notes

Waymark is a Rust desktop activity monitor for Windows, macOS, and Linux.

- Keep native OS APIs behind platform modules. Shared UI and HTTP inspection code must compile on all three platforms.
- Preserve upstream attribution in NOTICE.md; no license was supplied by the imported Trace revision.
- Never alter firewall rules, enable audits, install a service, or request elevation automatically.
- Report source failures and permission limits explicitly. A failed sample is not an empty sample.
- A sampled TCP endpoint is not a DNS result, HTTP request, byte counter, or proof of connection direction.
- On Unix, a regular file descriptor observation is not proof of a read/write syscall.
- Use bounded command output/time and argument arrays. Do not interpolate process/file names into a shell script.
- Keep monitoring memory and UI history bounded. Do not collect command-line arguments merely to label a process.
- Keep the Cargo.lock file and run cargo commands with --locked.
- Validate meaningful changes with cargo fmt --all -- --check, cargo test --locked, and cargo clippy --locked --all-targets -- -D warnings.
- Cross-target cargo check is useful, but native runtime/installer validation requires that operating system. Keep docs accurate about what ran.
- Windows release packaging is in packaging/build.ps1. Linux/macOS packaging is in packaging/package.py.
