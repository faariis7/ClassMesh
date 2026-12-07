# ClassMesh agent entry point

Read .agents/skills/classmesh-engineering/SKILL.md and CONSTRAINTS.md before changing anything. For UI work, also follow the project design skill. Project-specific constraints take precedence over generic agent skills.

## Resume from live evidence
- Start from the current GitHub main HEAD, open PRs, docs/WORK_PLAN.md, docs/IMPLEMENTATION_STATUS.md, docs/AGENT_HANDOFF.md and relevant tracking issue. Never trust an older handoff over the live repository.
- Use Graphify first for symbol ownership, dependencies, blast radius and test mapping. Check that the indexed commit matches the code being changed; fall back to direct source inspection for non-indexed files.
- Do not overwrite other agents' working trees. Use a separate feature branch/worktree and one bounded scope per PR.

## Azure Windows lab — remote SSH access
- An owner-managed Azure Windows VM is available for ClassMesh development and native Windows tests. Prefer SSH over browser-based administration for command-line work. On the configured Mac, use the local SSH alias `classmesh-azure` (`~/.ssh/config`, TCP 22, key authentication). Preflight with `ssh -o BatchMode=yes -o ConnectTimeout=10 classmesh-azure hostname` before starting a batch.
- Codex Desktop can select the existing `classmesh-azure` connection under Settings → Connections → SSH; Codex CLI was installed on the lab and the owner confirmed the connection on 2026-12-07. ChatGPT agents with authorized Mac terminal access (e.g. Remote Desktop Commander) can use the same SSH alias independently. Do not assume either connection is available in every agent environment.
- For PowerShell commands, use `ssh classmesh-azure 'powershell.exe -NoProfile -NonInteractive -Command "Get-Service sshd"'` (read-only example). Confirm the intended checkout, exact commit, test scope and authorization before running tests or changing the VM. Coordinate concurrent agents using separate workspaces and unique disposable fixtures; do not restart the VM or shared services during another agent's run.
- If SSH times out, check VM power state, current endpoint in the local SSH config, Azure NSG source restriction (owner's current public IP), Windows firewall and the automatic `sshd` service. The owner's source IP can change; request an authorized narrow rule update if needed. Never open SSH to the internet, bypass host-key verification, or commit connection credentials, private keys, tokens or live endpoint details.
- SSH is suitable for builds, CLI tests, service/installer diagnostics and log collection, but it does not itself provide an interactive Windows desktop. Use an authorized interactive session for GUI, capture or other session-dependent tests. Azure VM evidence is virtual Windows evidence only; it does not replace exact-head CI, physical two-PC/GPU/classroom qualification or existing security gates. Record commit, environment, commands, outcomes and cleanup in the relevant evidence document.

## Safe execution
- Plan explicit acceptance conditions, run failing tests first for behavior changes, implement minimally, then test and review independently.
- Keep Rust portable, native Windows and hardware/physical evidence separate. Never claim GPU, Session 0 or two-PC behavior from Linux CI alone.
- Preserve protocol/security boundaries, Windows Service trust, enrollment, authenticated command authorization and the existing feature gates.
- Run rustfmt, Clippy and workspace tests; require the applicable Windows and hosted CI plus security review before proposing merge.
- No changes to production enrollment, secrets, deployment or privileged Windows service installation as part of a tooling-only task.

## Reporting
Report changed paths, exact commands and results, remaining risks, GitHub PR/commit and any blocked physical tests. Do not silence checks or weaken gates to get green.

## Shared Agent Skills V2 — optional selective reference

For a task needing reusable engineering or design guidance, use the private `faariis7/agent-skills` repository (current `main`) **only if GitHub access is available**:

1. First obey **this repository's** `AGENTS.md`, code architecture, task docs, release policy and user instructions.
2. Read `faariis7/agent-skills/START_HERE.md` and select project `classmesh`. Use its catalog/playbooks to choose **one primary** `SKILL.md`, plus at most the supporting skills the task genuinely requires.
3. Read selected skills as **reference instructions**; remote repository access does not install skills, grant terminal/browser tools, authorize code/secret sharing, or override this project's review, tests, security and deployment gates.
4. If the private library cannot be read, continue safely using this project's own instructions and report that shared routing was not consulted. Do not block normal work or guess what the shared skills say.

Use local source evidence and current GitHub main/PR state; never replace existing local work or automatically deploy because an external skill suggests it.
