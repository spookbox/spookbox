# Changelog

## 0.1.0 (2026-12-18)


### Features

* **cli,deploy:** implement spookbox CLI, hardened Docker image, and SecNumCloud KVM deployment ([84e163c](https://github.com/spookbox/spookbox/commit/84e163c8236ddee7491b44ae76f3e0567155cb07))
* **cli,deploy:** implement spookbox CLI, hardened Docker image, and SecNumCloud KVM deployment ([aa1730d](https://github.com/spookbox/spookbox/commit/aa1730dfaf9e5f1eec39b80a544b8b78f385e963))
* **core:** implement spookbox-protocol (WASM) and spookbox-core engine ([3c37f88](https://github.com/spookbox/spookbox/commit/3c37f88ce36b3cbb57b21031f66ffbbab0fb0840))
* **core:** implement spookbox-protocol (WASM) and spookbox-core engine ([1ac9d3d](https://github.com/spookbox/spookbox/commit/1ac9d3d6228f3cfcb37a455989d05cac9ef2699b))
* implement axum gateway and restty web workspace ([ab85e78](https://github.com/spookbox/spookbox/commit/ab85e7865fe4cf9eb362b9727ba77bf37f79f5d5))
* implement axum gateway and restty web workspace ([9cd99c6](https://github.com/spookbox/spookbox/commit/9cd99c6bddcce0f2e8fb228f1cd945dccf175d52)), closes [#8](https://github.com/spookbox/spookbox/issues/8)


### Bug Fixes

* bound guest archive reads and drain terminal output on late FlowAck ([8c2313f](https://github.com/spookbox/spookbox/commit/8c2313f84e86c8d5d76f393d6623d005160e84f7))
* **ci:** read RELEASE_PLEASE_APP_CLIENT_ID from Actions vars ([551655b](https://github.com/spookbox/spookbox/commit/551655b649628ec39e74a868cd95fed1c485ed73))
* **cli,core,templates:** defer sealed PTY start until upload, cancel stdin cleanly, and align shell image ([7f9827a](https://github.com/spookbox/spookbox/commit/7f9827ae1e6ff40713964dc0834049eeff99dd16))
* **core:** address Codex review findings on git checkout, hub drain/exit/remove, and workspace diffs ([7fe965c](https://github.com/spookbox/spookbox/commit/7fe965c184cb6e6e07bad3da719bbf77e1c760e7))
* **core:** enforce component-wise O_NOFOLLOW, structural apply replacements, and terminal replay ([145595d](https://github.com/spookbox/spookbox/commit/145595d4da9f9b2df0a14e4738995c0946e52fd3))
* **core:** revalidate host content and mode at Safe-mode apply mutation boundary ([d119f33](https://github.com/spookbox/spookbox/commit/d119f33b9bef265d26d1773cbacde8a79648b527))
* **docker,gateway:** use stable distroless Debian 13 runtime and graceful WS close drain ([5028d42](https://github.com/spookbox/spookbox/commit/5028d425f0da8430e5433bbe6cc7153741a93809))
* **docker,gateway:** use stable distroless Debian 13 runtime and graceful WS close drain ([5b4c85d](https://github.com/spookbox/spookbox/commit/5b4c85d9c5607f695bc59c7a61ea8eaed34050b2))
* **gateway:** emit sanitized server-side tracing errors for backend and I/O failures ([c669fc9](https://github.com/spookbox/spookbox/commit/c669fc99b9b9ce03747ba0c9e796e0e03755703f))
* **gateway:** emit sanitized server-side tracing errors for backend and I/O failures ([90d669e](https://github.com/spookbox/spookbox/commit/90d669e3fe54a1fc2ddca6ed538697587b7d3455))
* **release:** update workspace versions in Cargo.lock via release-please ([0588a69](https://github.com/spookbox/spookbox/commit/0588a6968bf98cb1fe7d4d0dd0d590ac5da035f2))
* replace stale guest workspace contents on snapshot upload ([5e54f02](https://github.com/spookbox/spookbox/commit/5e54f02846efb75ae48a2e5a63a27cedc6b41dfc))
* serialize per-session workspace snapshots and baseline updates ([4b62386](https://github.com/spookbox/spookbox/commit/4b6238615c0c5355b59805a9a07ee83affa7c278))
