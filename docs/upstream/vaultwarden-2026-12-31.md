# Vaultwarden 上游月度变更摘要（2026-12-31）

- 上游仓库：[dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)
- 对比区间：`d0eb00028f` → `8c567d9595`（[查看完整 compare](https://github.com/dani-garcia/vaultwarden/compare/d0eb00028fce1b399513b56442b0fcbb8b090b8d...8c567d959512e6bd6aa7a90a06a1bba93afd5e40)）
- 提交总数：20；变更文件总数：37；核心相关提交：17
- 生成时间：2027-01-01 09:42 UTC

> 本 PR 由无 blob 裸克隆生成（不受 GitHub Compare API 250 commits / 300 files 限制），仅列出与协议/API/安全/DB 相关的精简变更，供 AI 与人工审计。

## 核心相关提交（协议 / API / 安全 / DB）

- [`dbc917bb`](https://github.com/dani-garcia/vaultwarden/commit/dbc917bb0d04fc86c3c9daca3e24d48db6ded26f) Accept an RSA key file with whitespace at the end (#8171)
- [`df2e2155`](https://github.com/dani-garcia/vaultwarden/commit/df2e215517cc25554ba7216666296352aa741f6a) Count characters, not bytes, in the name length limit (#8177)
- [`17e0e818`](https://github.com/dani-garcia/vaultwarden/commit/17e0e81874cb321aa4ee9481767e902cf69d1c19) Align Custom Roles with Bitwarden (#8158)
- [`161f64cc`](https://github.com/dani-garcia/vaultwarden/commit/161f64ccc06cca989324371da41cfadb0cae4f84) Fix email 2FA for SSO logins in apps that send no device id (#8165)
- [`967a1c78`](https://github.com/dani-garcia/vaultwarden/commit/967a1c785fe1afd841329199d1ac460645185caf) Delete sso_users, archives, and sends_otp rows with their parent (#8151)
- [`588f6113`](https://github.com/dani-garcia/vaultwarden/commit/588f6113176341cce978315e8d722000adcfb672) Register push device also when the token is unchanged (#8126)
- [`113e7add`](https://github.com/dani-garcia/vaultwarden/commit/113e7addf507d7b538059d5ee29d05ef26b7f139) Require a password when creating a password protected Send (#8144)
- [`c5f6d7df`](https://github.com/dani-garcia/vaultwarden/commit/c5f6d7dfdd0cf637f6dd701dfd7d65f167e8a1e1) Log an event for every cipher moved to an organization in bulk (#8139)
- [`7ae434d6`](https://github.com/dani-garcia/vaultwarden/commit/7ae434d6074635d81b29569f448088cd7f2037de) fix(db): begin SQLite transactions with BEGIN IMMEDIATE (#8143)
- [`f4adff10`](https://github.com/dani-garcia/vaultwarden/commit/f4adff105d9feb44d3fed2aa0540d2ee6ff53cc1) Update OpenDAL 0.60 (#8113)
- [`bbfe49cc`](https://github.com/dani-garcia/vaultwarden/commit/bbfe49ccf14be226aaf977c6d16a5e15110ac337) Import a personal vault in one transaction (#8138)
- [`1239d87a`](https://github.com/dani-garcia/vaultwarden/commit/1239d87ae84b2b0c90e9de03cd73a6e9712fecef) Allow revoking an owner who isn't confirmed yet (#8130)
- [`773d6fc4`](https://github.com/dani-garcia/vaultwarden/commit/773d6fc437f7207285bf25cf3c561b7dcdb9e3b4) Rank favicons by the best size listed in the sizes attribute (#8111)
- [`31b1abac`](https://github.com/dani-garcia/vaultwarden/commit/31b1abac62650f651d077b09d03e12dcf390c86e) Count IPv6 clients by /64 in the rate limits (#8156)
- [`7a10c27a`](https://github.com/dani-garcia/vaultwarden/commit/7a10c27a9591567906f90071b7bf0f6370a3a64f) Fix missing quote in image Content-Security-Policy (#8145)
- [`9adc28d2`](https://github.com/dani-garcia/vaultwarden/commit/9adc28d274a4791fe87823d2eaf80b6dd2219b53) Close four gaps in the Playwright 2FA, Send and emergency access tests (#8140)
- [`e0d4dfc9`](https://github.com/dani-garcia/vaultwarden/commit/e0d4dfc94189cbb430d1877a65de6d4450ca4a58) Crate updates and enable SBOM (#8141)

> 已折叠其余 3 条维护/翻译/依赖更新或非核心提交，详见上方 compare 链接。

## 可能影响兼容性的变更文件

- M `src/api/core/accounts.rs`
- M `src/api/core/ciphers.rs`
- M `src/api/core/organizations.rs`
- M `src/api/core/sends.rs`
- M `src/api/core/two_factor/email.rs`
- M `src/api/icons.rs`
- M `src/api/identity.rs`
- M `src/api/push.rs`
- M `src/auth.rs`
- M `src/auth/two_factor.rs`
- M `src/crypto.rs`
- M `src/db/models/cipher.rs`

## AI 审计与处理清单

- [ ] **功能 / 安全修复**：检查是否有适用于 Cloudflare Worker 实现的安全漏洞、认证/2FA/WebAuthn、限流或逻辑缺陷修复
- [ ] **协议 / 客户端兼容适配**：检查是否有影响新版 Bitwarden 客户端（KDF、Send、Cipher、Sync、Device）的接口或字段变更
- [ ] **是否需要新增功能**：评估是否有值得移植且适合 D1 + Durable Objects 架构的新特性
- [ ] **Schema 变更**：如涉及表结构变动，请在 `sql/migrations/` 新增增量 D1 migration
- [ ] **无适用改动时**：若经评估上述变更均不适用于本仓库，请直接在对应 Issue 记录审计结论并关闭，无需开启空 PR
