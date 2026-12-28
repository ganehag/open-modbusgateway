# Repository Guidelines

## Project Structure & Module Organization
- `src/` hosts the daemon (`main.c`), request filters, MQTT client, and config parser modules; mirror that layout for new code.
- `test/` holds CUnit suites such as `test_config.c` and compiles directly against `src/`; add fresh cases here.
- `openwrt/` contains the OpenWrt package recipe; update it when introducing build options or new files.
- `docs/images/` stores README visuals.

## Build, Test, and Development Commands
- `./configure --prefix=/usr` primes Autotools and checks for `libmodbus` and `libmosquitto`.
- `make` compiles the gateway binary in `src/`; rerun after any C source change.
- `sudo make install` (optional) installs binaries and configs into the chosen prefix for manual testing.
- `make clean` removes compiled artifacts from `src/`; run before packaging or switching toolchains.
- `make -C test run` builds and executes the CUnit suites, reporting regressions.
- `clang-format -i src/*.c src/*.h test/*.c` applies the shared formatting rules before submission.

## Coding Style & Naming Conventions
- Follow `.clang-format` (LLVM base, 4 spaces, return types on new lines); run the command above or configure your editor.
- Use lower_snake_case for functions (`handle_signal`) and globals, UPPER_SNAKE_CASE for macros, and keep file-level statics `static`.
- Add brief `//` comments only when logic is non-obvious (e.g., concurrency or protocol edge cases).

## Testing Guidelines
- Mirror the pattern in `test/*.c`; name tests `test_<topic>` and group assertions with clear setup/teardown.
- Run `make -C test run` before opening a PR and keep executions deterministic.
- Add regression coverage for every bugfix touching parsing, filtering, or networking paths.

## Commit & Pull Request Guidelines
- Craft imperative, issue-aware commit subjects similar to `Fix compile warnings` or `Fixes issue #5`, including references (`#123`) when applicable.
- Keep commits focused (one logical change) and include rationale plus testing evidence in the body.
- Pull requests should summarise changes, list test commands run, and attach evidence for behavioural updates.
- Link related issues and flag breaking changes or deployment steps so maintainers can update OpenWrt packaging in tandem.

## Security & Configuration Tips
- Store sample configs in `src/openmmg.conf.example`; never commit real credentials or certificates—only use the placeholders under `src/cert/`.
- When introducing new MQTT or Modbus settings, document defaults in the sample config and README to keep gateway deployments reproducible.
- Maintain `config serial_gateway` entries when adding RTU endpoints so MQTT payload IDs always map to declared serial settings.
