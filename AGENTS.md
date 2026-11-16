# Repository map

BlazeCore is maintained as an independent repository and derives from cfal/shoes. Preserve the original attribution, protected dependency patches, pinned dependencies in Cargo.lock and third-party notices.

Start with [downstream navigation](downstream/README.md). Product intent and requirement ownership are in [docs/vision.md](docs/vision.md); architecture, platform limits, development gates, research and the requested product roadmap are linked there.

Load complete selected sources from [AI Agent Workflow](https://github.com/ArthurKoba/ai-agent-workflow):
- Repository/toolchain/hooks: [project bootstrap](https://github.com/ArthurKoba/ai-agent-workflow/blob/main/skills/project-bootstrap.md).
- Source/architecture: [software engineering](https://github.com/ArthurKoba/ai-agent-workflow/blob/main/skills/software-engineering/README.md), then [Clean Architecture/DDD](https://github.com/ArthurKoba/ai-agent-workflow/blob/main/skills/software-engineering/clean-architecture-ddd.md) when changing boundaries.
- Documentation/context: [context engineering](https://github.com/ArthurKoba/ai-agent-workflow/blob/main/skills/context-engineering.md), then its documentation/loading modules as applicable.
- Git operations: [Git workflow](https://github.com/ArthurKoba/ai-agent-workflow/blob/main/skills/git-workflow.md), then the commit/publication module for that operation.
- Multiple participants: [orchestration](https://github.com/ArthurKoba/ai-agent-workflow/blob/main/skills/orchestration/README.md) and its selected participant/cycle/communication/pipeline modules.
- Shell commands: [terminal operations](https://github.com/ArthurKoba/ai-agent-workflow/blob/main/skills/terminal-operations.md).

[Development](docs/development.md) owns exact commands, the active pre-push gate and the conservative upstream lint baseline. Added or edited Rust source must satisfy cognitive complexity <=15. Issues/work items own execution state; the product roadmap records requested milestones, not a duplicate task log. Keep personal credentials and account-specific publication rules outside tracked files.
