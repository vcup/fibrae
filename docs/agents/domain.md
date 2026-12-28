# Domain Docs

工程类 skills 在探索代码库时应如何读取本仓库的领域文档。

## Before exploring, read these

- **`GLOSSARY.md`** 位于仓库根目录。本仓库是单上下文（single-context），没有 `GLOSSARY-MAP.md`。
- **`docs/adr/`**：读取与即将改动的领域相关的 ADR。

如果这些文件不存在，**静默继续**，不要提示缺失，也不要主动建议创建。`/domain-modeling` skill（通过 `/grill-with-docs` 和 `/improve-codebase-architecture` 触发）会在术语或决策真正确定时按需创建它们。

## File structure

本仓库为单上下文（single-context）：

```
/
├── GLOSSARY.md
├── docs/adr/
│   ├── 0001-workspace-and-quality.md
│   └── ...
└── crates/
```

## Use the glossary's vocabulary

当输出中出现领域概念（issue 标题、重构提议、假设、测试名）时，使用 `GLOSSARY.md` 中定义的术语。不要使用术语表明确避免的同义词。

如果需要使用的概念还不在术语表中，这是一个信号：要么你正在发明项目不使用的语言（重新考虑），要么确实存在缺口（记录下来交给 `/domain-modeling`）。

## Flag ADR conflicts

如果输出与已有 ADR 冲突，明确指出来，不要静默覆盖：

> _与 ADR-0007（composed configuration and the secret model）冲突，但值得重新讨论，因为……_
