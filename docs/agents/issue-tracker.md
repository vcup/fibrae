# Issue tracker: GitHub

本仓库的 issue 与 spec 都记录在 GitHub Issues 中。所有操作使用 `gh` CLI。

## Conventions

- **Create an issue**: `gh issue create --title "..." --body "..."`。多行正文使用 heredoc。
- **Read an issue**: `gh issue view <number> --json number,title,body,labels,comments`。
- **List issues**: `gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'`，按需加 `--label` 和 `--state`。
- **Make an issue a sub-issue of a parent**: `gh issue create --parent <parent> ...`，或之后执行 `gh issue edit <parent> --add-sub-issue <child>`（`gh` 2.94+）。旧版 `gh`：`gh api --method POST repos/<owner>/<repo>/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>`（使用数据库 id，见 **Blocking**）。不支持 sub-issues 时，在子 issue 正文顶部写 `Part of #<parent>`。
- **Blocking**: GitHub 原生的 issue dependency 是规范且 UI 可见的表示。用 `gh issue create --blocked-by <n>,<n> ...` 或 `gh issue edit <child> --add-blocked-by <blocker>`（`gh` 2.94+）添加边。旧版 `gh`：`gh api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`，其中 `<blocker-db-id>` 是 blocker 的数字数据库 id（`gh api repos/<owner>/<repo>/issues/<n> --jq .id`，不是 `#number` 或 `node_id`）。依赖不可用时，在子 issue 正文顶部写 `Blocked by: #<n>, #<n>`。所有 blocker 都关闭后，ticket 才算 unblocked。
- **Count open blockers**: `gh api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by`（只统计未关闭的 blocker；0 表示可开始）。`gh issue view <n> --json blockedBy` 也会列出已关闭的 blocker，需要过滤：`--jq '[.blockedBy.nodes[] | select(.state == "OPEN")] | length'`。
- **Comment on an issue**: `gh issue comment <number> --body "..."`。
- **Apply / remove labels**: `gh issue edit <number> --add-label "..."` / `--remove-label "..."`。
- **Close**: 先用 `gh issue comment <number> --body "..."` 发布说明，再执行 `gh issue close <number>`。对已关闭的 issue，`gh issue close --comment` 会丢弃 comment 但仍以 0 退出。

在仓库克隆内运行 `gh` 时会自动从 `git remote -v` 推断仓库。

只把 issue 提交到用户自己的仓库。除非用户拥有 `mattpocock/skills`，否则不要提交到那里。在 fork 中 `gh` 可能默认指向上游父仓库，因此会话中第一次 `gh issue create` 前，用 `gh repo view --json nameWithOwner` 检查目标；如果不是用户自己的仓库，先向用户确认。

## Pull requests as a triage surface

**PRs as a request surface: no.** _（如果本仓库把外部 PR 当作功能请求，将其改为 `yes`；`/triage` 会读取这个标志。）_

设为 `yes` 时，PR 与 issue 使用相同的标签和状态，只是用 `gh pr` 的等价命令：

- **Read a PR**: `gh pr view <number>`，然后 `gh pr view <number> --comments`（非 TTY 下 `--comments` 只打印评论，不打印正文），`gh pr diff <number>` 查看 diff。
- **List external PRs for triage**: `gh api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`。
- **Comment / label / close**: `gh pr comment`、`gh pr edit --add-label`/`--remove-label`、`gh pr close`。

GitHub 的 issue 与 PR 共用编号空间，所以裸 `#42` 可能是任意一种：用 `gh pr view 42` 解析，失败再回退到 `gh issue view 42`。

## When a skill says "publish to the issue tracker"

创建一个 GitHub issue。

## When a skill says "fetch the relevant ticket"

按上面的 **Read an issue** 读取。

## Wayfinding operations

由 `/wayfinder` 使用。**map** 是一个 issue，**child** issue 是 ticket。

- **Map**: 一个带 `wayfinder:map` 标签的 issue，正文包含 Notes / Decisions-so-far / Fog。`gh issue create --label wayfinder:map`。
- **Child ticket**: 作为 GitHub sub-issue 链接到 map（见 **Make an issue a sub-issue of a parent**）。不支持 sub-issues 时，在 map 正文的任务列表中加入 child，并在 child 正文顶部写 `Part of #<map>`。标签：`wayfinder:<type>`（`research`/`prototype`/`grilling`/`task`）。认领后分配给负责的开发者。
- **Blocking**: 见 **Blocking**。
- **Frontier query**: 列出 map 下没有 assignee、没有 open blocker 的 open sub-issues，按 map 顺序，第一个获胜：`gh api --paginate repos/{owner}/{repo}/issues/<map>/sub_issues --jq '.[] | select(.state == "open" and (.assignees | length) == 0 and .issue_dependencies_summary.blocked_by == 0) | "#\(.number) \(.title)"'`。没有 sub-issues 时，从 map 的任务列表读取 child，并排除有 assignee 或在 `Blocked by` 行中有 open issue 的项。
- **Claim**: `gh issue edit <n> --add-assignee @me`，这是会话中的第一次写入。
- **Resolve**: `gh issue comment <n> --body "<answer>"`，然后 `gh issue close <n>`，再在 map 的 `## Decisions so far` 标题下添加 context pointer（gist + link）。
