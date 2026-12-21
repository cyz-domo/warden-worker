# Vaultwarden 上游变更摘要（2026-12-20）

- 上游仓库：[dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)
- 对比区间：`d181d2a2c5` → `d0eb00028f`（[查看完整 compare](https://github.com/dani-garcia/vaultwarden/compare/d181d2a2c5dcf0cb705194266463c32cd6fd56ee...d0eb00028fce1b399513b56442b0fcbb8b090b8d)）
- 提交数：6；变更文件数：27
- 生成时间：2026-12-21 08:47 UTC

> 本 PR 仅为变更摘要，不包含代码改动。请评估后只移植适用于本 Cloudflare Worker（D1 + Durable Objects）实现的协议/API/安全相关改动，并保留 KDF、Send、2FA、白名单及部署逻辑。

## 提交列表

- [`fdf3f9d3`](https://github.com/dani-garcia/vaultwarden/commit/fdf3f9d3ecb366e550b68f906ead907452529a84) Refine threat model's scope based on usage (#8105)
- [`a15e3bf0`](https://github.com/dani-garcia/vaultwarden/commit/a15e3bf0e37f0c67b91f62a1770320375a4ae0af) Switch rustls to aws-lc-rs, ring deprecated (#8038)
- [`f92e253b`](https://github.com/dani-garcia/vaultwarden/commit/f92e253b8530dd7cc94081007ba5d12f6ddff593) Skip the user's collection lookup for the organization vault (#8108)
- [`ee52b1e0`](https://github.com/dani-garcia/vaultwarden/commit/ee52b1e02dc24f9331ab9cfca8f56d7cb4b01731) Fix passkey CSS for the new Passkeys tab (#8096)
- [`d9c15a57`](https://github.com/dani-garcia/vaultwarden/commit/d9c15a57f626348db121e48341e2a4c6b56b5547) Update web to v2026.11.5 add other small tweaks (#8112)
- [`d0eb0002`](https://github.com/dani-garcia/vaultwarden/commit/d0eb00028fce1b399513b56442b0fcbb8b090b8d) Build mimalloc for 16 KiB pages on arm64 Alpine images (#8118)

## 变更文件（前 200 个）

- modified `.env.template` (+9/-6)
- modified `Cargo.lock` (+441/-409)
- modified `Cargo.toml` (+13/-13)
- modified `SECURITY.md` (+2/-2)
- modified `THREAT_MODEL.md` (+13/-2)
- modified `docker/DockerSettings.yaml` (+6/-6)
- modified `docker/Dockerfile.alpine` (+14/-10)
- modified `docker/Dockerfile.debian` (+10/-8)
- modified `docker/Dockerfile.j2` (+7/-1)
- modified `rust-toolchain.toml` (+1/-1)
- modified `src/api/core/ciphers.rs` (+16/-9)
- modified `src/api/core/mod.rs` (+1/-5)
- modified `src/api/core/organizations.rs` (+23/-17)
- modified `src/api/core/two_factor/duo_oidc.rs` (+1/-1)
- modified `src/api/core/two_factor/webauthn.rs` (+33/-11)
- modified `src/api/core/webauthn_login.rs` (+2/-4)
- modified `src/api/test_seeder.rs` (+48/-19)
- modified `src/auth.rs` (+9/-9)
- modified `src/config.rs` (+33/-29)
- modified `src/crypto.rs` (+48/-2)
- modified `src/db/models/two_factor.rs` (+1/-1)
- modified `src/error.rs` (+6/-2)
- modified `src/main.rs` (+2/-10)
- modified `src/sso_client.rs` (+4/-3)
- modified `src/static/templates/scss/vaultwarden.scss.hbs` (+4/-3)
- added `tools/sdk-live-tests/live-attachments.patch` (+65/-0)
- modified `tools/sdk-live-tests/run.sh` (+20/-3)

## 可能影响协议/客户端兼容性的文件

- `src/api/core/ciphers.rs`
- `src/api/core/mod.rs`
- `src/api/core/organizations.rs`
- `src/api/core/two_factor/duo_oidc.rs`
- `src/api/core/two_factor/webauthn.rs`
- `src/api/core/webauthn_login.rs`
- `src/api/test_seeder.rs`
- `src/db/models/two_factor.rs`

## 建议动作

- [ ] 对照上面的文件评估是否影响 Bitwarden 协议/客户端兼容性
- [ ] 需要时新增 D1 增量 migration（`migrations/`）
- [ ] 验证 `cargo fmt -- --check`、`cargo check` 和 WASM worker 构建
- [ ] 如需跟进，另开独立 PR 只移植兼容改动，不直接合并上游
