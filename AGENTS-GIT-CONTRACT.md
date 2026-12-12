# ArcSmiths Git & Delivery Contract (Humans + AI Agents)

Every human developer and AI agent working in any `ArcSmiths` repository MUST follow these non-negotiable rules:

1. **No Dirty Deploys, Ever.** Never deploy to Cloudflare Pages, OCI, or Supabase from a dirty working tree or an unmerged branch. Production deploys MUST come from a clean commit on `master` (or `main`).
2. **Finish What You Start.** A task is NOT complete until all genuine code, migration, config, and doc changes are:
   - Verified (typecheck, unit tests, build),
   - Committed cleanly (no `__pycache__`, `.wrangler`, `.bak`, or local scratch dumps),
   - Pushed to `origin` (directly to `master` on unprotected repos, or via a green PR on protected repos).
3. **Zero Orphan Worktrees & Zero Stale Branches.**
   - Long-lived branches are strictly `master` (or `main`) and, on `arcbay` only, `staging`.
   - Every PR branch auto-deletes on merge (`delete_branch_on_merge: true`).
   - If you create a temporary `git worktree` or scratch directory, you MUST remove it before ending your session.
4. **Single Source of Truth for Arcbay Client Sites.**
   - All Arcbay-powered client websites live under `ArcSmiths/arcbay/sites/<slug>` and are registered in `sites/registry.json`.
   - Shared storefront scripts (`picker.js`, `website-source-v1.js`, `config.js`) live in `packages/arcbay-web-sdk/` - edit them there and run `node packages/arcbay-web-sdk/src/sync-to-sites.mjs`, never copy-paste one-off edits across client sites.
5. **Run the Workspace Doctor.** Before wrapping up multi-repo work, run `arcsmiths-doctor` (`python3 ~/Develop/arcbay/scripts/arcsmiths-doctor.py`) and confirm every repo reports `CLEAN` and `0/0`.


## Mobile store releases

- Call `reusable-flutter-release.yml` or `reusable-godot-release.yml` from the app repository. Pass the app slug, Apple app ID, iOS bundle ID and Android package, and pin both the workflow reference and required `toolkit-ref` to the full 40-character commit SHA. The jobs use one version plan, refuse stale default-branch commits on non-dry runs, archive from a clean copy and publish signed IPA and AAB artifacts before store submission.
- Run with `dry-run: true` to build and verify without uploading to either store. iOS defaults to `macos-runner: '"macos-26"'` with `min-ios-sdk-major: 26` and still needs the ASC API key, Apple team ID, Apple Distribution certificate and its password to fetch the existing App Store provisioning profile and sign. Use `ios-profile-name` when more than one active profile matches, `ios-build-settings` for app-specific `xcodebuild` overrides (such as APNs environment/entitlement flags), and `ios-required-info-plist` for required `Info.plist` key checks. Android needs the upload keystore and its properties. A missing Play service account still produces a verified Android artifact. Store app records and required listing metadata must already exist.
- The Flutter workflow expects the standard Runner workspace and release layout. Pass shared package paths and Dart defines as newline-separated values. Set `run-build-runner: true` when `build_runner` outputs (`*.g.dart`, `*.freezed.dart`) are gitignored, `enable-swift-package-manager: true` when a plugin ships as a Swift package, and optional `pre-build-command` / `env-file-vars` / `ENV_FILE_SECRETS` when the app generates config from `.env`.
- The Godot workflow defaults to `godot-version: '4.6.3'` and supports `export-presets-template` (when `export_presets.cfg` is gitignored), `pre-ios-export-command`, `ios-export-command` (supporting `$EXPORT_OUTPUT`), and `post-ios-export-command` (supporting `$EXPORT_INFO_PLIST`). It expects iOS and Android export presets compatible with Play's SDK and 16 KB alignment requirements.
- Use this iOS submission workflow for apps whose builds do not use non-exempt encryption. Waiting Apple review can be replaced when the app version is the only item in the submission. While Apple is reviewing or processing a version, the new build remains available in TestFlight. With `submit-to-production: false`, iOS uploads to TestFlight and Android publishes the CI artifact.
- Use `reusable-mobile-media-and-docs.yml` to capture media and build store screenshots. The screenshot manifest has an optional `theme` object (`top`, `bottom`, `headline`, `subtitle`, `bezel`), an optional relative `font` path, and a `screenshots` array. Each entry supplies `target` (`6.9`, `6.5`, `ipad13`, or `play`), `source`, `headline` and optional `subtitle`. Paths are relative to the manifest. A `capture:` prefix selects a file written by the capture command under `RELEASE_MEDIA_DIR`. Capture scripts can put videos there too. Commands accept shell-style quoting for arguments and can point to checked-in scripts.
- The media workflow reuses captures when its selected repository inputs and capture configuration match. List all capture dependencies in `media-input-paths`, one relative path per line, or leave it empty to key on the checked-out tree. With Gemini configured, framed screenshots must pass visual QA before the workflow publishes them. The optional docs command can write generated docs to its `RELEASE_MEDIA_DIR` artifact path.
