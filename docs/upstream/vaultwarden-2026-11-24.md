# Vaultwarden 上游变更摘要（2026-11-24）

- 上游仓库：[dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)
- 对比区间：`6f7a7f7034` → `dbd7829ed1`（[查看完整 compare](https://github.com/dani-garcia/vaultwarden/compare/6f7a7f70347e0cdde9d3506342ff04b22a9c78ce...dbd7829ed140ae3458abc97dedec9a4421ddff42)）
- 提交数：5；变更文件数：35
- 生成时间：2026-11-30 11:29 UTC

> 本 PR 仅为变更摘要，不包含代码改动。请评估后只移植适用于本 Cloudflare Worker（D1 + Durable Objects）实现的协议/API/安全相关改动，并保留 KDF、Send、2FA、白名单及部署逻辑。

## 提交列表

- [`384fe6b4`](https://github.com/dani-garcia/vaultwarden/commit/384fe6b4423e34cd62028fa1ebd1c54f69f3507e) Add the Autotype GA policy (policy 23) (#7994)
- [`07c6b00d`](https://github.com/dani-garcia/vaultwarden/commit/07c6b00da778ff6903a9a40c0f24f77daf93bea4) Support IPC on Web UI for sync (un)lock (#8000)
- [`b12874bd`](https://github.com/dani-garcia/vaultwarden/commit/b12874bd83b7fc4c96611bfb8f6976313904a598) Align several API responses and request checks with upstream (#8001)
- [`b91cab3c`](https://github.com/dani-garcia/vaultwarden/commit/b91cab3c24a75f3dc01dffa93790bb34197f1680) Update web vault to v2026.11.0, Playwright tests and dependencies (#8002)
- [`dbd7829e`](https://github.com/dani-garcia/vaultwarden/commit/dbd7829ed140ae3458abc97dedec9a4421ddff42) Misc updates and fixes (#8006)

## 变更文件（前 200 个）

- modified `.env.template` (+10/-1)
- modified `.github/workflows/build.yml` (+3/-0)
- modified `.github/workflows/sdk-live-tests.yml` (+2/-0)
- modified `Cargo.lock` (+125/-72)
- modified `Cargo.toml` (+4/-4)
- modified `THREAT_MODEL.md` (+1/-0)
- modified `docker/DockerSettings.yaml` (+2/-2)
- modified `docker/Dockerfile.alpine` (+6/-6)
- modified `docker/Dockerfile.debian` (+6/-6)
- modified `playwright/README.md` (+1/-1)
- modified `playwright/compose/playwright/Dockerfile` (+2/-4)
- modified `playwright/docker-compose.yml` (+6/-6)
- modified `playwright/global-utils.ts` (+5/-3)
- modified `playwright/package-lock.json` (+704/-694)
- modified `playwright/package.json` (+5/-5)
- modified `playwright/playwright.config.ts` (+3/-2)
- modified `playwright/tests/collection.spec.ts` (+1/-1)
- modified `playwright/tests/cyphers.spec.ts` (+19/-2)
- modified `playwright/tests/organization.smtp.spec.ts` (+10/-2)
- modified `playwright/tests/secrets.spec.ts` (+2/-2)
- modified `playwright/tests/send.spec.ts` (+2/-2)
- modified `playwright/tests/setups/orgs.ts` (+15/-4)
- modified `playwright/tests/sso_organization.spec.ts` (+2/-2)
- modified `src/api/admin.rs` (+2/-2)
- modified `src/api/core/accounts.rs` (+14/-80)
- modified `src/api/core/ciphers.rs` (+22/-19)
- modified `src/api/core/organizations.rs` (+32/-5)
- modified `src/api/core/two_factor/webauthn.rs` (+14/-4)
- modified `src/config.rs` (+8/-2)
- modified `src/db/models/auth_request.rs` (+20/-1)
- modified `src/db/models/collection.rs` (+1/-5)
- modified `src/db/models/org_policy.rs` (+2/-1)
- modified `src/db/models/organization.rs` (+5/-1)
- modified `src/sso_client.rs` (+2/-3)
- modified `src/util.rs` (+5/-3)

## 可能影响协议/客户端兼容性的文件

- `src/api/admin.rs`
- `src/api/core/accounts.rs`
- `src/api/core/ciphers.rs`
- `src/api/core/organizations.rs`
- `src/api/core/two_factor/webauthn.rs`
- `src/db/models/auth_request.rs`
- `src/db/models/collection.rs`
- `src/db/models/org_policy.rs`
- `src/db/models/organization.rs`

## 建议动作

- [ ] 对照上面的文件评估是否影响 Bitwarden 协议/客户端兼容性
- [ ] 需要时新增 D1 增量 migration（`migrations/`）
- [ ] 验证 `cargo fmt -- --check`、`cargo check` 和 WASM worker 构建
- [ ] 如需跟进，另开独立 PR 只移植兼容改动，不直接合并上游
