# Changelog

## [4.9.0](https://github.com/FReak4L/cilipy/compare/cilipy-v4.8.0...cilipy-v4.9.0) (2026-12-07)


### Features

* add self-hosted Rust CodeRabbit review skill and CLI stack ([5b672b5](https://github.com/FReak4L/cilipy/commit/5b672b5741e2981a589129dd5ab12073cd513968))
* add self-hosted Rust CodeRabbit review skill and CLI stack ([76f44a0](https://github.com/FReak4L/cilipy/commit/76f44a04bb59bf50189eca9888bd742082cc71d5))
* upgrade selfhosted-coderabbit to Evergreen v2 (Opengrep, OSV, Oxlint, Ruff, Reviewdog, cgroup v2) ([ecf3a71](https://github.com/FReak4L/cilipy/commit/ecf3a71fb171d88a2f8ec39343ae71b27a7c6b15))
* upgrade selfhosted-coderabbit to Evergreen v2 (Opengrep, OSV, Oxlint, Ruff, Reviewdog, cgroup v2) ([90626c6](https://github.com/FReak4L/cilipy/commit/90626c6e446caa1f450fc4f811536fb852c3d47f))


### Bug Fixes

* address CodeRabbit review on RevealOnScroll hydration and atomic binary activation ([26d7a70](https://github.com/FReak4L/cilipy/commit/26d7a70df8ac3ab91d80619df1b41b52e42a4b70))
* disambiguate operator rollback hold from interrupted binary activation ([b58ad49](https://github.com/FReak4L/cilipy/commit/b58ad49eb6a2771659e6183a9a3a316369b00f57))
* harden ast-grep 0.51 schema compatibility and surface scan errors ([f7fd111](https://github.com/FReak4L/cilipy/commit/f7fd111cbe31f8a4f4b0c3a79ea30bcbec11e53e))
* harden ast-grep 0.51 schema compatibility and surface scan errors ([e1c4df9](https://github.com/FReak4L/cilipy/commit/e1c4df9b31eaac03019ba6e0ed65c5a5041bf0da))
* patch serde_json CVEs, async self-update, XSS/zip-slip hardening, and CI/lint issues ([5d35d89](https://github.com/FReak4L/cilipy/commit/5d35d8970bd71fbcf2ebae18baa9a14b4598db5e))
* patch serde_json CVEs, async self-update, XSS/zip-slip hardening, and CI/lint issues ([a994c17](https://github.com/FReak4L/cilipy/commit/a994c17198c1d52d70a884230fc1dccf8d8a7978))
* preserve rollback symlink during repair and respect operator rollback ([dcac239](https://github.com/FReak4L/cilipy/commit/dcac239063127a440a6c95e27394b9ab4370dadb))
* re-check rollback hold immediately before binary publication and symlink activation ([45383d8](https://github.com/FReak4L/cilipy/commit/45383d80ac894be8553e835aeb9be520fc687f23))

## [4.8.0](https://github.com/FReak4L/cilipy/compare/cilipy-v4.7.0...cilipy-v4.8.0) (2026-12-06)


### Features

* **mcp:** add Photocraft headless MCP integration and tests ([217b655](https://github.com/FReak4L/cilipy/commit/217b655a3f611088c33f6928b78745d10eecf514))
* **mcp:** add Photocraft headless MCP integration and tests ([bc962c1](https://github.com/FReak4L/cilipy/commit/bc962c18ec5c305037099a1b7893778b37851ae8))


### Bug Fixes

* **mcp:** address CodeRabbit review findings (GPG VALIDSIG, symlink/chown sync, bounded smoke tests, CI perms) ([7e6c207](https://github.com/FReak4L/cilipy/commit/7e6c2073f52617b91a6d8378bb8b223483c4e7f9))
* **outbox:** propagate persistence error on public done() and add flush_pending() ([b5d74ae](https://github.com/FReak4L/cilipy/commit/b5d74aee0842bcd994301392abc886d72ff6e722))
* **security,perf:** pre-release v4.8.0 bugfixes and performance hardening ([3ec3618](https://github.com/FReak4L/cilipy/commit/3ec3618d8e77d7cc0bf1b427365a111582c6044e))
* **security,perf:** pre-release v4.8.0 bugfixes and performance hardening ([21545ee](https://github.com/FReak4L/cilipy/commit/21545ee88983b2b039ce01d07c31edfd98a43098))
* **security,perf:** resolve all CodeRabbit PR [#109](https://github.com/FReak4L/cilipy/issues/109) findings (lock ordering, disarm, shell-words, cache race) ([6715d9b](https://github.com/FReak4L/cilipy/commit/6715d9bef788783be14146fa7f5f1daf3de5fbf2))
* **security,perf:** resolve all CodeRabbit Round 2 findings (outbox instance_id, persist-before-publish, grouped flags, drain guard) ([8425a26](https://github.com/FReak4L/cilipy/commit/8425a26cbe498619bc06a4f5d8b14dc82e8e74ae))
* **security,perf:** resolve all CodeRabbit Round 3 findings (outbox dirty-retry, command_guard globs/abbrevs, refreshed account) ([362b7eb](https://github.com/FReak4L/cilipy/commit/362b7eb7817390c2e04c930d4bfd2946a3d57c2b))

## [4.7.0](https://github.com/FReak4L/cilipy/compare/cilipy-v4.6.1...cilipy-v4.7.0) (2026-12-04)


### Features

* add digital-commerce-master 300-topic multi-tier skill ([a079e20](https://github.com/FReak4L/cilipy/commit/a079e202e4547ce6010e2e19f6cae758ca4d8d28))
* add digital-commerce-master 300-topic multi-tier skill ([76b98ac](https://github.com/FReak4L/cilipy/commit/76b98ac8f1c66b7f5f1fb649d83517ed8bdb6de8))
* **cognitive:** upgrade IQ/EQ reasoning, cognitive mapping, and behavioral steering v2 ([#102](https://github.com/FReak4L/cilipy/issues/102)) ([d120d5a](https://github.com/FReak4L/cilipy/commit/d120d5a4778e39aec352ab1a38a4e0f02057ae5c))
* **md-coding-workmgmt:** flexible CommonMark/YAML parsers, atomic multi_edit, plumbing git checkpoints, and lean skill pack ([#104](https://github.com/FReak4L/cilipy/issues/104)) ([5fe1f56](https://github.com/FReak4L/cilipy/commit/5fe1f5675e61b61600a2d9fe41ebbf69cb7ebd86))
* **optimizer:** server-side zero-bloat ContextVault + lossless observation masking + KV-cache prefix optimizer ([#105](https://github.com/FReak4L/cilipy/issues/105)) ([2b10749](https://github.com/FReak4L/cilipy/commit/2b10749e4057b5db2c06ca2605a724e536eb825d))
* **skillhub:** v2 BM25F/fuzzy search, progressive disclosure, CWE-1427 airlock, and anti-loop hardening ([#103](https://github.com/FReak4L/cilipy/issues/103)) ([a73124f](https://github.com/FReak4L/cilipy/commit/a73124f23aa1b12014353a8b5a2baffcbbefeb5b))


### Bug Fixes

* resolve CodeRabbit, CodeQL DOM-XSS, and cross-spawn audit findings ([ce1a1eb](https://github.com/FReak4L/cilipy/commit/ce1a1ebc4c0efb5cc81a6100bb316023f31200e2))
* resolve remaining 10 CodeRabbit review findings on PR [#94](https://github.com/FReak4L/cilipy/issues/94) ([276a6b9](https://github.com/FReak4L/cilipy/commit/276a6b98afe6a1cf32c0a7fca94c55b19e222d18))
* **security:** address all 5 CodeRabbit review findings on Wave 1 ([c1f1d75](https://github.com/FReak4L/cilipy/commit/c1f1d758c9e283c5d99a93fe95485e3ea9c62db4))
* **security:** address all 6 CodeRabbit findings on Wave 3 (PR [#98](https://github.com/FReak4L/cilipy/issues/98)) ([d6bbc89](https://github.com/FReak4L/cilipy/commit/d6bbc896c01ea3d42894797fbe23d4e9e72e9988))
* **security:** address all 8 CodeRabbit findings on Wave 2 ([d6af819](https://github.com/FReak4L/cilipy/commit/d6af819d008d126128441e9fe44f684cb4dbd057))
* **security:** address PR [#99](https://github.com/FReak4L/cilipy/issues/99) Round 2 CodeRabbit findings ([6003b12](https://github.com/FReak4L/cilipy/commit/6003b12b0694c9908e282f36d0ad6b954da96635))
* **security:** address PR [#99](https://github.com/FReak4L/cilipy/issues/99) Round 3 CodeRabbit findings ([9c63256](https://github.com/FReak4L/cilipy/commit/9c63256058636b502d24bad7a564c961435d62f9))
* **security:** address PR [#99](https://github.com/FReak4L/cilipy/issues/99) Round 4 CodeRabbit findings ([a53d6c0](https://github.com/FReak4L/cilipy/commit/a53d6c0a18a3cacba0a587660c56022835291dd9))
* **security:** address PR [#99](https://github.com/FReak4L/cilipy/issues/99) Round 5 stability polish ([b2f65ab](https://github.com/FReak4L/cilipy/commit/b2f65ab3ae9bfaec8ed0f414ff31d82b677136c2))
* **security:** anchor relative paths in resolve_prospective_path ([54dfc54](https://github.com/FReak4L/cilipy/commit/54dfc54906ab3c90b7ebcf9fddc4b0f0c1443082))
* **security:** enforce AiModelRun cap on delegated tools, dry-run root preview, and uncensored verify privileges ([c3897b6](https://github.com/FReak4L/cilipy/commit/c3897b6956d434706be0eab61c8fa1c4dc46f9e9))
* **security:** enforce verify sandbox, gateway privileges, and safe skill roots ([e36215b](https://github.com/FReak4L/cilipy/commit/e36215b78f399f3ac3da3748d0b23b7b6c894192))
* **security:** enforce verify sandbox, gateway privileges, and safe skill roots ([87218eb](https://github.com/FReak4L/cilipy/commit/87218eb9ba1d4962e3fd69ec722f8d1a78d97235))
* **security:** harden proxy IP trust, MCP resource RBAC, zip bombs, workflows, and widget ownership ([7ed5eb5](https://github.com/FReak4L/cilipy/commit/7ed5eb5a28a515e1184cca8c07350b7d296dd494))
* **security:** harden proxy IP trust, MCP resource RBAC, zip bombs, workflows, and widget ownership ([1c3778d](https://github.com/FReak4L/cilipy/commit/1c3778d1ab9078caa9b73ce27c0c56f0d2e362e0))
* **security:** harden PTY ACL, airlock, SSRF, OAuth redirects, and bwrap fail-closed ([f013c0a](https://github.com/FReak4L/cilipy/commit/f013c0a35cb3b5dc071a10c8b433336977d5455a))
* **security:** harden PTY ACL, airlock, SSRF, OAuth redirects, and bwrap fail-closed ([46511ba](https://github.com/FReak4L/cilipy/commit/46511ba4fbd35fae7ac541299d098e934f7e1ab1))
* **security:** harden Wave 4 MCP gateway, browser, proxy, and crawler boundaries ([#100](https://github.com/FReak4L/cilipy/issues/100)) ([b0ed97e](https://github.com/FReak4L/cilipy/commit/b0ed97e82de95c321b8e59817a3c636ab7d07977))
* **security:** pre-release CWE-862/CWE-22/CWE-1427 hardening & PII scrub ([#106](https://github.com/FReak4L/cilipy/issues/106)) ([d90c7f9](https://github.com/FReak4L/cilipy/commit/d90c7f96eb00ebfc0bc08678f2bebe74c6ef8285))
* **security:** reserve all zip entries including directories in shared recursive budget ([2d4e577](https://github.com/FReak4L/cilipy/commit/2d4e577621bad39cf5eae1db144b4bf2aec10b88))
* **security:** Wave 5 ecosystem, CI/CD supply-chain, OAuth/HITL, and SSRF hardening ([#101](https://github.com/FReak4L/cilipy/issues/101)) ([6827b85](https://github.com/FReak4L/cilipy/commit/6827b8525447aad949f6e5a0a47c5b6087eec9dd))

## [4.6.1](https://github.com/FReak4L/cilipy/compare/cilipy-v4.6.0...cilipy-v4.6.1) (2026-11-27)


### Bug Fixes

* harden gitleaks secret rules, remove unused crate dep & automate release CI/CD ([8addcc3](https://github.com/FReak4L/cilipy/commit/8addcc31849df5db7a67d2c51d62f596de6c96ea))
* harden gitleaks secret rules, remove unused crate dep & automate release CI/CD ([9546392](https://github.com/FReak4L/cilipy/commit/9546392ba1bd9b8770bab17e4375b895a2049d0f))

## [4.6.0](https://github.com/FReak4L/cilipy/compare/cilipy-v4.5.0...cilipy-v4.6.0) (2026-11-27)


### Features

* fix multi-owner concurrency/ACL/security, add priority+burst scheduler & native quota cockpit ([8c24cdd](https://github.com/FReak4L/cilipy/commit/8c24cdd40d67c856ad751667d31192f7d70bd510))
* fix multi-owner concurrency/ACL/security, add priority+burst scheduler & native quota cockpit ([c283688](https://github.com/FReak4L/cilipy/commit/c283688eeab18f0ca721a125f8e3eabdbde3985e))

## [4.5.0](https://github.com/FReak4L/cilipy/compare/cilipy-v4.4.1...cilipy-v4.5.0) (2026-11-26)


### Features

* automate Gemini account onboarding, secret-safe deletion, live probing & proxy binding ([a10dc61](https://github.com/FReak4L/cilipy/commit/a10dc61019522f247fe339cb8910cd0db59c68c5))
* automate Gemini account onboarding, secret-safe deletion, live probing & proxy binding ([aad6179](https://github.com/FReak4L/cilipy/commit/aad6179b5311c639a7ba280add959c0c155a365c))

## [4.4.1](https://github.com/FReak4L/cilipy/compare/cilipy-v4.4.0...cilipy-v4.4.1) (2026-11-26)


### Bug Fixes

* unify Premium button icons and emoji palette in Web Model & Gemini Manager ([64d5bb2](https://github.com/FReak4L/cilipy/commit/64d5bb2f383c60ad53fad453e4a1edbe7c9489d3))
* unify Premium button icons and emoji palette in Web Model & Gemini Manager ([0c74ddf](https://github.com/FReak4L/cilipy/commit/0c74ddfa772ea8ab131e2044d5ce3a0a7a3dacd6))

## [4.4.0](https://github.com/FReak4L/cilipy/compare/cilipy-v4.3.0...cilipy-v4.4.0) (2026-11-26)


### Features

* add Web Model Hub, resilient Gemini Manager & OpenHands agent support ([fe9b137](https://github.com/FReak4L/cilipy/commit/fe9b137ecc5fb00c8277b99ee24e086692d4e693))
* add Web Model Hub, resilient Gemini Manager & OpenHands agent support ([5dfb467](https://github.com/FReak4L/cilipy/commit/5dfb467ba1b4d8d4fad6e1e05110ce24301facc5))

## [4.3.0](https://github.com/FReak4L/cilipy/compare/cilipy-v4.2.0...cilipy-v4.3.0) (2026-11-26)


### Features

* adopt AI-native XML+pseudocode prompts, CodeAct tool ladder helpers, and conditional cognitive lenses ([56c7dff](https://github.com/FReak4L/cilipy/commit/56c7dff17c852b83395b1e5d734240f1dfa41f96))
* adopt AI-native XML+pseudocode prompts, CodeAct tool ladder helpers, and conditional cognitive lenses ([90eda55](https://github.com/FReak4L/cilipy/commit/90eda555103c6393a832617fe714700e87fbcdd2))

## [4.2.0](https://github.com/FReak4L/cilipy/compare/cilipy-v4.1.1...cilipy-v4.2.0) (2026-11-26)


### Features

* fix turn routing, KV-cache compaction hysteresis, search-v3 recall/bandit persistence, and emergency rules ([8a9060f](https://github.com/FReak4L/cilipy/commit/8a9060f621cd4d82d8eae4f711fb2d818105edf4))
* fix turn routing, KV-cache compaction hysteresis, search-v3 recall/bandit persistence, and emergency rules ([6b9c0b6](https://github.com/FReak4L/cilipy/commit/6b9c0b64c5290ac60fae27967acd448a3b480e65))

## [4.1.1](https://github.com/FReak4L/cilipy/compare/cilipy-v4.1.0...cilipy-v4.1.1) (2026-11-26)


### Bug Fixes

* resolve CodeQL URL alerts, RustSec url advisory, parallel MCP race, and CI audit ([7a1c108](https://github.com/FReak4L/cilipy/commit/7a1c10810a7acf2410386b74ab1cdaa53074ecc1))
* resolve CodeQL URL alerts, RustSec url advisory, parallel MCP race, and CI audit ([eaaa929](https://github.com/FReak4L/cilipy/commit/eaaa92933142734242c13fc4b1adb5d0de50413a))

## [4.1.0](https://github.com/FReak4L/cilipy/compare/cilipy-v4.0.0...cilipy-v4.1.0) (2026-11-26)


### Features

* **bot:** add 7-crate Rust Telegram bridge and MCP gateway ([8cfcbb8](https://github.com/FReak4L/cilipy/commit/8cfcbb8f9ed5a5e5b24259f6c5fa4bc04b2966a8))
* **bot:** add 7-crate Rust Telegram bridge and MCP gateway ([a09c156](https://github.com/FReak4L/cilipy/commit/a09c156de6a7e35c415b0af3f19fa945a1e2c3b4))
* **deploy:** add systemd templates, env examples, GitOps updater, and GitHub PR sync ([c841131](https://github.com/FReak4L/cilipy/commit/c8411316a90c5c43e74402687752d1e7d4f2a25b))
* **deploy:** add systemd templates, env examples, GitOps updater, and GitHub PR sync ([f09d124](https://github.com/FReak4L/cilipy/commit/f09d1247c6185688ba848d8334a819669699bdc6))
* **mcp:** add federated Search v3, SkillHub catalog MCP, and ai-memory guard ([f77dd63](https://github.com/FReak4L/cilipy/commit/f77dd637cfbcbfe5fd23c310f824cecfbb716e8a))
* **mcp:** add federated Search v3, SkillHub catalog MCP, and ai-memory guard ([56f469f](https://github.com/FReak4L/cilipy/commit/56f469f0583c90bf115fc66f06be2ef2ad3dc35e))
* **skills:** add 24 modular agent skills including skillhub and premium emoji ([ba64554](https://github.com/FReak4L/cilipy/commit/ba645549c3e044b7ef4108fcff4b5a045c47bdac))
* **skills:** add 24 modular agent skills including skillhub and premium emoji ([dd77648](https://github.com/FReak4L/cilipy/commit/dd776483e6fd88ab63d69f26220606889885cdaa))
* **tools:** add 11-MCP config template, browser config, and utility scripts ([4c93c76](https://github.com/FReak4L/cilipy/commit/4c93c76e80dbfca6cc172d34718edcc2ea5b6227))
* **tools:** add 11-MCP config template, browser config, and utility scripts ([144a840](https://github.com/FReak4L/cilipy/commit/144a840c9b380e9173234ce5050d48616f2bd151))


### Bug Fixes

* **ci:** add node types for TS7 compatibility and guard sha2 0.11 in dependabot ([32060c8](https://github.com/FReak4L/cilipy/commit/32060c88e93925940522cee93f2d61c31480305d))
* **ci:** add node types for TS7 compatibility and guard sha2 0.11 in dependabot ([774c703](https://github.com/FReak4L/cilipy/commit/774c703193c3ec4f0599a808e350d15e61497dbd))
* **search-v3:** bundle portable query fixtures for CI ([d336f98](https://github.com/FReak4L/cilipy/commit/d336f98b0c88c445a0a3c65442c4818bd2065346))
* **search-v3:** bundle portable query fixtures for CI ([38a4e84](https://github.com/FReak4L/cilipy/commit/38a4e844edf47b47e520bb68307f5fa973c62b3c))
