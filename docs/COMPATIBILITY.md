# Compatibility Matrix

Statuses are earned by testing, not claimed. `SUPPORTED AND TESTED` means a test
in `tests/` exercises it and passes; `SUPPORTED BUT NOT TESTED` means the
capability is implemented and its format is verified, but the platform itself was
not available on the packaging machine.

## Summary

| Capability | OpenCode | Claude Code | GitHub Copilot |
| --- | --- | --- | --- |
| Agent definitions | SUPPORTED AND TESTED | SUPPORTED BUT NOT TESTED | PARTIALLY SUPPORTED |
| Orchestrator + 7 specialists | SUPPORTED AND TESTED | SUPPORTED BUT NOT TESTED | NOT SUPPORTED |
| Subagent delegation | SUPPORTED AND TESTED | SUPPORTED BUT NOT TESTED | NOT SUPPORTED |
| Skill loading | SUPPORTED AND TESTED | SUPPORTED BUT NOT TESTED | NOT SUPPORTED |
| Per-tool permissions | SUPPORTED AND TESTED | PARTIALLY SUPPORTED | NOT SUPPORTED |
| Pattern-level deny rules | SUPPORTED AND TESTED | PARTIALLY SUPPORTED | NOT SUPPORTED |
| Global instructions | SUPPORTED AND TESTED | SUPPORTED BUT NOT TESTED | SUPPORTED BUT NOT TESTED |
| MCP integration | SUPPORTED AND TESTED | SUPPORTED BUT NOT TESTED | NOT SUPPORTED |
| Scope gate (shared script) | SUPPORTED AND TESTED | SUPPORTED AND TESTED | SUPPORTED BUT NOT TESTED |
| Workflow phases and gates | SUPPORTED AND TESTED | SUPPORTED AND TESTED | PARTIALLY SUPPORTED |
| Hooks | NOT SUPPORTED | SUPPORTED BUT NOT TESTED | NOT SUPPORTED |
| Enforced isolation | NOT SUPPORTED | NOT SUPPORTED | NOT SUPPORTED |

## OpenCode — SUPPORTED AND TESTED

Verified on OpenCode 2.4.5 (Linux/WSL2):

- `opencode debug agents` lists all 8 agents with `mode`, `steps` and the full
  permission list resolved from frontmatter.
- Ten skills resolve from `~/.config/opencode/skills/`.
- MCP server `hexstrike-ai` loads from `opencode.jsonc`.

Adapter provides: `agents/*.md` (native format), skills, `AGENTS.md` managed
block, and an example config. Existing `opencode.jsonc` is never rewritten.

Note: a permission layer is a guardrail inside the agent runtime, not an OS
sandbox. It constrains what the agent is willing to do, not what the process
*could* do.

## Claude Code — SUPPORTED BUT NOT TESTED

Implemented and format-verified; the `claude` CLI was not installed on the
packaging machine, so runtime behaviour is untested.

Translation is mechanical and checked by `tests/adapters/test_adapters.sh`:

| OpenCode | Claude Code |
| --- | --- |
| `mode: subagent` | a subagent in `~/.claude/agents/` |
| `permissions: read` | `tools: Read, Glob, Grep` |
| `permissions: edit` | `tools: Write, Edit` |
| `permissions: shell` | `tools: Bash` |
| `permissions: subagent` | `tools: Task` |
| `permissions: skill` | `tools: Skill` |
| `permissions: browser` | `tools: WebFetch, WebSearch` |
| denied for `*` | tool omitted from the list |

**Limitations, stated plainly:**

- **Pattern-level deny rules cannot be expressed** in Claude Code subagent
  frontmatter. Rules like "never run `rm -rf *`" or "no access to `**/.env`" are
  written into a `## Permission constraints` appendix of the generated agent.
  That is a prompt-level instruction, weaker than OpenCode's enforced rule. If
  you need enforcement, add a `PreToolUse` hook.
- **`steps` has no equivalent.** Unbounded by default.
- **Skills** are materialised as `~/.claude/skills/<name>/SKILL.md`. Existing
  skill directories are kept, so a renamed or edited skill is never clobbered.
- Generated agents are excluded from nothing and included in nothing
  automatically: review them, since the conversion is a best-effort mapping.

## GitHub Copilot — PARTIALLY SUPPORTED

Copilot has no agent definitions, no subagent delegation, no skill loading and no
per-tool permissions. Only repository instructions are available.

Adapter provides `<workspace>/.github/copilot-instructions.md`, which states the
authorization model, the scope-gate command, the workflow reference and the hard
limits.

**What you lose:** the phase gates are guidance, not enforcement. Nothing stops
Copilot from suggesting an out-of-scope request; you are the check. Treat Copilot
as a documentation assistant in this project, not as the operator.

## Shared guarantees across all three

- The same scope gate script is referenced by every adapter, so no terminal can
  silently run under different scope rules.
- The same workflow document governs phase order and gates.
- Evidence hygiene and report standards come from the same files.
- Reports are drafts everywhere; no adapter can submit one.

## Installation mode support

The lifecycle scripts do not treat the three platforms differently when it comes
to workspace ownership. Mode behaviour is shared:

| Behaviour | OpenCode | Claude Code | GitHub Copilot |
| --- | --- | --- | --- |
| Global files installed under `--no-workspace` | yes | yes | n/a (no global files) |
| Workspace files installed under `--no-workspace` | none | none (no `CLAUDE.md` block, no `.mcp.json`) | none (no `.github/`) |
| Workspace files installed in workspace mode | none | `CLAUDE.md`, `.mcp.json` | `.github/copilot-instructions.md` |

So `--no-workspace` is not "install nothing into the workspace for OpenCode and
still write the others": it is workspace-neutral for every adapter. Copilot is
entirely workspace-scoped, so in no-workspace mode its instructions are skipped
and reported as a `WARN`; this is documented rather than hidden.

## Testing status by platform

| Platform | Tests run | Result |
| --- | --- | --- |
| OpenCode | agent discovery via `opencode debug agents`, skill resolution, MCP config load | PASS |
| Claude Code | adapter conformance (frontmatter, tool mapping, deny translation, skill materialisation) | PASS (format only) |
| GitHub Copilot | adapter conformance (instruction presence, scope-gate reference, limitations disclosed) | PASS (format only) |

`tests/adapters/test_adapters.sh` produces the platform rows above. It asserts
format and consistency, which is all that can be asserted without the terminals
installed. Lifecycle behaviour in both modes is covered by
`tests/lifecycle/test_lifecycle.sh` and `tests/lifecycle/test_workspace_isolation.sh`,
which do not depend on any terminal being installed.
