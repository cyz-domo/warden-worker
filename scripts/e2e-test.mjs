#!/usr/bin/env node
import { pbkdf2Sync } from "node:crypto";

const rawBaseUrl = process.env.BASE_URL?.trim();
const email = process.env.E2E_TEST_EMAIL?.trim();
const password = process.env.E2E_TEST_PASSWORD;

if (!rawBaseUrl || !email || !password) {
  console.error(
    "Missing required environment variables: BASE_URL, E2E_TEST_EMAIL, E2E_TEST_PASSWORD"
  );
  process.exit(1);
}

const baseUrl = rawBaseUrl.replace(/\/+$/, "");
const normalizedEmail = email.toLowerCase();
const deviceIdentifier = "00000000-0000-4000-8000-00000000e2e1";

let passed = 0;
let failed = 0;
const failures = [];

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`PASS  ${name}`);
  } catch (error) {
    failed += 1;
    const message = error instanceof Error ? error.message : String(error);
    failures.push({ name, message });
    console.error(`FAIL  ${name}: ${message}`);
  }
}

async function request(path, options = {}) {
  const url = path.startsWith("http") ? path : `${baseUrl}${path}`;
  const response = await fetch(url, options);
  const text = await response.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { response, status: response.status, text, json };
}

function authHeaders(token, extra = {}) {
  return {
    Authorization: `Bearer ${token}`,
    ...extra,
  };
}

function deriveMasterPasswordHash(rawPassword, saltEmail, iterations) {
  const masterKey = pbkdf2Sync(
    Buffer.from(rawPassword, "utf8"),
    Buffer.from(saltEmail, "utf8"),
    iterations,
    32,
    "sha256"
  );
  return pbkdf2Sync(
    masterKey,
    Buffer.from(rawPassword, "utf8"),
    1,
    32,
    "sha256"
  ).toString("base64");
}

function extractCookieValue(response, name) {
  const setCookies =
    typeof response.headers.getSetCookie === "function"
      ? response.headers.getSetCookie()
      : (response.headers.get("set-cookie") || "").split(/,(?=[^;]+=)/);
  for (const raw of setCookies) {
    const firstPart = raw.split(";")[0]?.trim() || "";
    const eqIndex = firstPart.indexOf("=");
    if (eqIndex > 0 && firstPart.slice(0, eqIndex).trim() === name) {
      return firstPart.slice(eqIndex + 1).trim();
    }
  }
  return null;
}

function base64UrlEncode(value) {
  return Buffer.from(value, "utf8").toString("base64url");
}

async function main() {
  console.log(`Running E2E checks against ${baseUrl}`);

  const created = {
    folderId: null,
    cipherId: null,
    textSendId: null,
    fileSendId: null,
  };
  let originalProfile = null;
  let profileModified = false;

  let accessToken = null;
  let refreshToken = null;
  let accessCookie = null;
  let kdfIterations = 600000;
  let masterPasswordHash = null;

  try {
    // 1. Public health & config
    await test("public: GET /api/alive", async () => {
      const { status, text } = await request("/api/alive");
      assert(status === 200 && text.trim().length > 0, `expected 200 non-empty, got ${status}`);
    });

    await test("public: GET /api/version", async () => {
      const { status, json } = await request("/api/version");
      assert(status === 200 && typeof json === "string" && json.length > 0, `got ${status} ${JSON.stringify(json)}`);
    });

    await test("public: GET /api/config", async () => {
      const { status, json } = await request("/api/config");
      assert(
        status === 200 && json?.object === "config" && Boolean(json?.environment?.identity),
        `unexpected config response: ${status}`
      );
    });

    await test("public: GET /admin unauthenticated -> 401", async () => {
      const { status } = await request("/admin");
      assert(status === 401, `expected 401, got ${status}`);
    });

    await test("public: GET /identity/accounts/webauthn/assertion-options", async () => {
      const { status, json } = await request("/identity/accounts/webauthn/assertion-options");
      assert(
        status === 200 && Boolean(json?.options?.challenge) && Boolean(json?.token),
        `unexpected assertion-options response: ${status}`
      );
    });

    // 2. Prelogin & KDF normalization
    const paddedEmail = `  ${normalizedEmail.toUpperCase()}  `;

    await test("prelogin: POST /identity/accounts/prelogin (trim + case-insensitive)", async () => {
      const { status, json } = await request("/identity/accounts/prelogin", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: paddedEmail }),
      });
      assert(status === 200, `expected 200, got ${status}`);
      assert(json?.kdf === 0, `expected kdf=0, got ${json?.kdf}`);
      assert(
        typeof json?.kdfIterations === "number" && json.kdfIterations > 0,
        `invalid kdfIterations: ${json?.kdfIterations}`
      );
      kdfIterations = json.kdfIterations;
    });

    await test("prelogin: POST /identity/accounts/prelogin/password", async () => {
      const { status, json } = await request("/identity/accounts/prelogin/password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: paddedEmail }),
      });
      assert(status === 200, `expected 200, got ${status}`);
      assert(
        json?.kdfSettings?.kdfType === 0,
        `expected kdfSettings.kdfType=0, got ${json?.kdfSettings?.kdfType}`
      );
    });

    masterPasswordHash = deriveMasterPasswordHash(password, normalizedEmail, kdfIterations);

    // 3. Auth: wrong password, login, refresh token
    await test("auth: wrong password rejected -> 400 invalid_grant", async () => {
      const wrongHash = deriveMasterPasswordHash(
        `${password}-wrong`,
        normalizedEmail,
        kdfIterations
      );
      const body = new URLSearchParams({
        grant_type: "password",
        username: normalizedEmail,
        password: wrongHash,
        deviceIdentifier,
        deviceName: "warden-e2e",
        deviceType: "9",
      });
      const { status, json } = await request("/identity/connect/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      });
      assert(
        status === 400 && json?.error === "invalid_grant",
        `expected 400 invalid_grant, got ${status} ${JSON.stringify(json)}`
      );
    });

    await test("auth: password login succeeds", async () => {
      const body = new URLSearchParams({
        grant_type: "password",
        username: normalizedEmail,
        password: masterPasswordHash,
        scope: "api offline_access",
        client_id: "web",
        deviceIdentifier,
        deviceName: "warden-e2e",
        deviceType: "9",
      });
      const { response, status, json } = await request("/identity/connect/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      });
      assert(
        status === 200 && Boolean(json?.access_token) && Boolean(json?.refresh_token),
        `expected 200 with tokens, got ${status} ${JSON.stringify({ error: json?.error, message: json?.message, twoFactorProviders: json?.TwoFactorProviders })}`
      );
      accessToken = json.access_token;
      refreshToken = json.refresh_token;
      accessCookie = extractCookieValue(response, "bw_access_token") || accessToken;
    });

    if (!accessToken) {
      throw new Error("Aborting remaining authenticated tests because login failed.");
    }

    await test("auth: refresh_token grant succeeds", async () => {
      const body = new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: refreshToken,
      });
      const { status, json } = await request("/identity/connect/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      });
      assert(
        status === 200 && Boolean(json?.access_token),
        `expected 200 with access_token, got ${status}`
      );
      accessToken = json.access_token;
      if (json.refresh_token) {
        refreshToken = json.refresh_token;
      }
    });

    // 4. Profile & Sync
    await test("profile: GET /api/accounts/profile", async () => {
      const { status, json } = await request("/api/accounts/profile", {
        headers: authHeaders(accessToken),
      });
      assert(
        status === 200 && json?.email?.toLowerCase() === normalizedEmail,
        `expected profile for ${normalizedEmail}, got ${status}`
      );
    });

    await test("sync: GET /api/sync", async () => {
      const { status, json } = await request("/api/sync", {
        headers: authHeaders(accessToken),
      });
      assert(
        status === 200 &&
          json?.object === "sync" &&
          Array.isArray(json?.folders) &&
          Array.isArray(json?.ciphers) &&
          Array.isArray(json?.sends),
        `unexpected sync payload: ${status}`
      );
    });

    // 5. Folders CRUD
    await test("folders: create -> sync visible -> update -> delete", async () => {
      const createRes = await request("/api/folders", {
        method: "POST",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({ name: "2.e2e-folder-name" }),
      });
      assert(
        createRes.status === 200 && Boolean(createRes.json?.id),
        `create failed: ${createRes.status} ${createRes.text}`
      );
      created.folderId = createRes.json.id;

      const syncRes = await request("/api/sync", {
        headers: authHeaders(accessToken),
      });
      assert(
        syncRes.status === 200 &&
          syncRes.json?.folders?.some((folder) => folder.id === created.folderId),
        "created folder missing from /api/sync"
      );

      const updateRes = await request(`/api/folders/${created.folderId}`, {
        method: "PUT",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({ name: "2.e2e-folder-updated" }),
      });
      assert(
        updateRes.status === 200 && updateRes.json?.name === "2.e2e-folder-updated",
        `update failed: ${updateRes.status} ${updateRes.text}`
      );

      const deleteRes = await request(`/api/folders/${created.folderId}`, {
        method: "DELETE",
        headers: authHeaders(accessToken),
      });
      assert(deleteRes.status === 200, `delete failed: ${deleteRes.status}`);
      created.folderId = null;
    });

    // 6. Ciphers full lifecycle
    await test("ciphers: create -> get -> update -> partial -> archive/unarchive -> soft delete/restore -> hard delete", async () => {
      const createRes = await request("/api/ciphers/create", {
        method: "POST",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({
          Cipher: {
            type: 1,
            name: "2.e2e-cipher",
            notes: "2.e2e-notes",
            favorite: false,
            login: { username: "2.user", password: "2.pass" },
          },
          CollectionIds: [],
        }),
      });
      assert(
        createRes.status === 200 && Boolean(createRes.json?.id),
        `create failed: ${createRes.status} ${createRes.text}`
      );
      created.cipherId = createRes.json.id;

      const getRes = await request(`/api/ciphers/${created.cipherId}`, {
        headers: authHeaders(accessToken),
      });
      assert(
        getRes.status === 200 && getRes.json?.id === created.cipherId,
        `get failed: ${getRes.status}`
      );

      const updateRes = await request(`/api/ciphers/${created.cipherId}`, {
        method: "PUT",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({
          type: 1,
          name: "2.e2e-cipher-updated",
          notes: "2.e2e-notes-updated",
          favorite: true,
          login: { username: "2.user", password: "2.pass" },
        }),
      });
      assert(
        updateRes.status === 200 && updateRes.json?.favorite === true,
        `update failed: ${updateRes.status} ${updateRes.text}`
      );

      const partialRes = await request(`/api/ciphers/${created.cipherId}/partial`, {
        method: "PUT",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({ favorite: false }),
      });
      assert(
        partialRes.status === 200 && partialRes.json?.favorite === false,
        `partial failed: ${partialRes.status} ${partialRes.text}`
      );

      const archiveRes = await request(`/api/ciphers/${created.cipherId}/archive`, {
        method: "PUT",
        headers: authHeaders(accessToken),
      });
      assert(
        archiveRes.status === 200 && Boolean(archiveRes.json?.archivedDate),
        `archive failed: ${archiveRes.status} ${archiveRes.text}`
      );

      const unarchiveRes = await request(`/api/ciphers/${created.cipherId}/unarchive`, {
        method: "PUT",
        headers: authHeaders(accessToken),
      });
      assert(
        unarchiveRes.status === 200 && !unarchiveRes.json?.archivedDate,
        `unarchive failed: ${unarchiveRes.status} ${unarchiveRes.text}`
      );

      const batchArchiveRes = await request("/api/ciphers/archive", {
        method: "PUT",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({ ids: [created.cipherId] }),
      });
      assert(
        batchArchiveRes.status === 200,
        `batch archive failed: ${batchArchiveRes.status} ${batchArchiveRes.text}`
      );

      const batchUnarchiveRes = await request("/api/ciphers/unarchive", {
        method: "PUT",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({ ids: [created.cipherId] }),
      });
      assert(
        batchUnarchiveRes.status === 200,
        `batch unarchive failed: ${batchUnarchiveRes.status} ${batchUnarchiveRes.text}`
      );

      const softDelRes = await request(`/api/ciphers/${created.cipherId}/delete`, {
        method: "PUT",
        headers: authHeaders(accessToken),
      });
      assert(
        softDelRes.status === 200 && Boolean(softDelRes.json?.deletedDate),
        `soft delete failed: ${softDelRes.status} ${softDelRes.text}`
      );

      const restoreRes = await request(`/api/ciphers/${created.cipherId}/restore`, {
        method: "PUT",
        headers: authHeaders(accessToken),
      });
      assert(
        restoreRes.status === 200 && !restoreRes.json?.deletedDate,
        `restore failed: ${restoreRes.status} ${restoreRes.text}`
      );

      const hardDelRes = await request(`/api/ciphers/${created.cipherId}`, {
        method: "DELETE",
        headers: authHeaders(accessToken),
      });
      assert(hardDelRes.status === 200, `hard delete failed: ${hardDelRes.status}`);

      const goneRes = await request(`/api/ciphers/${created.cipherId}`, {
        headers: authHeaders(accessToken),
      });
      assert(goneRes.status === 404, `expected 404 after hard delete, got ${goneRes.status}`);
      created.cipherId = null;
    });

    // 7. Text Send with password & send_access token
    await test("sends(text): create with password -> enforce password -> send_access token -> delete", async () => {
      const sendPassword = "e2e-send-pass";
      const deletionDate = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
      const createRes = await request("/api/sends", {
        method: "POST",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({
          type: 0,
          name: "2.e2e-text-send",
          key: "2.e2e-key",
          password: sendPassword,
          deletionDate,
          disabled: false,
          text: { text: "2.hello", hidden: false },
        }),
      });
      assert(
        createRes.status === 200 && Boolean(createRes.json?.id) && Boolean(createRes.json?.accessId),
        `create text send failed: ${createRes.status} ${createRes.text}`
      );
      assert(
        createRes.json?.authType === 1,
        `expected authType=1 for password text send, got ${createRes.json?.authType}`
      );
      assert(
        typeof createRes.json?.hideEmail === "boolean",
        `expected boolean hideEmail, got ${typeof createRes.json?.hideEmail}`
      );
      assert(
        createRes.json?.emails === null,
        `expected emails=null, got ${JSON.stringify(createRes.json?.emails)}`
      );
      assert(
        typeof createRes.json?.text?.hidden === "boolean",
        `expected boolean text.hidden, got ${typeof createRes.json?.text?.hidden}`
      );
      created.textSendId = createRes.json.id;
      const accessId = createRes.json.accessId;

      const noPassRes = await request(`/api/sends/access/${accessId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      assert(noPassRes.status === 401, `expected 401 without password, got ${noPassRes.status}`);

      const badPassRes = await request(`/api/sends/access/${accessId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: "wrong-password" }),
      });
      assert(badPassRes.status === 400, `expected 400 with wrong password, got ${badPassRes.status}`);

      const okPassRes = await request(`/api/sends/access/${accessId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: sendPassword }),
      });
      assert(
        okPassRes.status === 200 &&
          okPassRes.json?.object === "send-access" &&
          okPassRes.json?.text?.text === "2.hello",
        `expected 200 send-access with text, got ${okPassRes.status} ${okPassRes.text}`
      );

      const ownerSendRes = await request(`/api/sends/${created.textSendId}`, {
        headers: authHeaders(accessToken),
      });
      assert(
        ownerSendRes.status === 200 && ownerSendRes.json?.accessCount >= 1,
        `expected owner GET send accessCount>=1, got ${ownerSendRes.status} ${ownerSendRes.text}`
      );

      const tokenRes = await request("/identity/connect/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "send_access",
          sendId: accessId,
          passwordHashB64: sendPassword,
        }),
      });
      assert(
        tokenRes.status === 200 && Boolean(tokenRes.json?.access_token),
        `send_access token failed: ${tokenRes.status} ${tokenRes.text}`
      );

      const accessWithTokenRes = await request("/api/sends/access", {
        method: "POST",
        headers: authHeaders(tokenRes.json.access_token),
      });
      assert(
        accessWithTokenRes.status === 200,
        `POST /api/sends/access with token failed: ${accessWithTokenRes.status} ${accessWithTokenRes.text}`
      );

      const updateRes = await request(`/api/sends/${created.textSendId}`, {
        method: "PUT",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({
          type: 0,
          authType: 1,
          name: "2.e2e-text-send-updated",
          key: "2.e2e-key",
          deletionDate,
          disabled: false,
          text: { text: "2.hello-updated", hidden: true },
        }),
      });
      assert(
        updateRes.status === 200 &&
          updateRes.json?.authType === 1 &&
          updateRes.json?.text?.text === "2.hello-updated" &&
          updateRes.json?.text?.hidden === true,
        `update text send failed: ${updateRes.status} ${updateRes.text}`
      );

      const removePassRes = await request(`/api/sends/${created.textSendId}/remove-password`, {
        method: "PUT",
        headers: authHeaders(accessToken),
      });
      assert(
        removePassRes.status === 200 &&
          removePassRes.json?.authType === 2 &&
          removePassRes.json?.password === null,
        `remove password failed: ${removePassRes.status} ${removePassRes.text}`
      );

      const openAccessRes = await request(`/api/sends/access/${accessId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      assert(
        openAccessRes.status === 200 &&
          openAccessRes.json?.text?.text === "2.hello-updated",
        `expected 200 without password after removal, got ${openAccessRes.status} ${openAccessRes.text}`
      );

      const deleteRes = await request(`/api/sends/${created.textSendId}`, {
        method: "DELETE",
        headers: authHeaders(accessToken),
      });
      assert(deleteRes.status === 200, `delete text send failed: ${deleteRes.status}`);
      created.textSendId = null;
    });

    // 8. File Send (with password: create -> upload -> enforce password -> download -> byte check -> delete)
    await test("sends(file): create with password -> upload -> enforce password -> byte-exact download -> delete", async () => {
      const filePassword = "e2e-file-pass";
      const payload = Buffer.from(`warden-e2e-file-payload-${Date.now()}`, "utf8");
      const deletionDate = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

      const createRes = await request("/api/sends/file/v2", {
        method: "POST",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({
          type: 1,
          name: "2.e2e-file-send",
          key: "2.e2e-key",
          password: filePassword,
          deletionDate,
          disabled: false,
          fileLength: payload.length,
          file: { fileName: "2.e2e.txt" },
        }),
      });
      assert(
        createRes.status === 200 &&
          Boolean(createRes.json?.url) &&
          Boolean(createRes.json?.sendResponse?.id) &&
          Boolean(createRes.json?.sendResponse?.file?.id),
        `create file send failed: ${createRes.status} ${createRes.text}`
      );
      assert(
        createRes.json?.sendResponse?.authType === 1,
        `expected authType=1 for password file send, got ${createRes.json?.sendResponse?.authType}`
      );
      assert(
        typeof createRes.json?.sendResponse?.hideEmail === "boolean",
        `expected boolean hideEmail on file send, got ${typeof createRes.json?.sendResponse?.hideEmail}`
      );
      created.fileSendId = createRes.json.sendResponse.id;
      const fileId = createRes.json.sendResponse.file.id;
      const uploadUrl = createRes.json.url;

      const form = new FormData();
      form.append("data", new Blob([payload]), "2.e2e.txt");
      const uploadRes = await request(uploadUrl, {
        method: "POST",
        headers: authHeaders(accessToken),
        body: form,
      });
      assert(
        uploadRes.status === 200,
        `file upload failed: ${uploadRes.status} ${uploadRes.text}`
      );

      const noPassRes = await request(`/api/sends/${created.fileSendId}/access/file/${fileId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      assert(
        noPassRes.status === 401,
        `expected 401 without file send password, got ${noPassRes.status}`
      );

      const badPassRes = await request(`/api/sends/${created.fileSendId}/access/file/${fileId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: "wrong-file-password" }),
      });
      assert(
        badPassRes.status === 400,
        `expected 400 with wrong file send password, got ${badPassRes.status}`
      );

      const accessRes = await request(`/api/sends/${created.fileSendId}/access/file/${fileId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: filePassword }),
      });
      assert(
        accessRes.status === 200 && Boolean(accessRes.json?.url),
        `file access failed: ${accessRes.status} ${accessRes.text}`
      );

      const downloadResponse = await fetch(`${baseUrl}${accessRes.json.url}`);
      assert(
        downloadResponse.status === 200,
        `file download failed: ${downloadResponse.status}`
      );
      const downloaded = Buffer.from(await downloadResponse.arrayBuffer());
      assert(
        downloaded.equals(payload),
        `downloaded bytes mismatch: expected ${payload.length} bytes, got ${downloaded.length} bytes`
      );

      const deleteRes = await request(`/api/sends/${created.fileSendId}`, {
        method: "DELETE",
        headers: authHeaders(accessToken),
      });
      assert(deleteRes.status === 200, `delete file send failed: ${deleteRes.status}`);
      created.fileSendId = null;
    });

    // 9. Profile & avatar null clear (D1 Option::None regression check)
    await test("profile: clear avatarColor and name with null, then restore", async () => {
      const currentRes = await request("/api/accounts/profile", {
        headers: authHeaders(accessToken),
      });
      assert(currentRes.status === 200, `profile fetch failed: ${currentRes.status}`);
      originalProfile = {
        name: currentRes.json?.name ?? null,
        avatarColor: currentRes.json?.avatarColor ?? null,
      };
      profileModified = true;

      const clearAvatarRes = await request("/api/accounts/avatar", {
        method: "PUT",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({ avatarColor: null }),
      });
      assert(
        clearAvatarRes.status === 200 && clearAvatarRes.json?.avatarColor == null,
        `clear avatar failed: ${clearAvatarRes.status} ${clearAvatarRes.text}`
      );

      const clearNameRes = await request("/api/accounts/profile", {
        method: "PUT",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({ name: null }),
      });
      assert(
        clearNameRes.status === 200 && clearNameRes.json?.name == null,
        `clear name failed: ${clearNameRes.status} ${clearNameRes.text}`
      );

      const restoreAvatarRes = await request("/api/accounts/avatar", {
        method: "PUT",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({ avatarColor: originalProfile.avatarColor }),
      });
      assert(
        restoreAvatarRes.status === 200,
        `restore avatar failed: ${restoreAvatarRes.status} ${restoreAvatarRes.text}`
      );

      const restoreNameRes = await request("/api/accounts/profile", {
        method: "PUT",
        headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
        body: JSON.stringify({ name: originalProfile.name }),
      });
      assert(
        restoreNameRes.status === 200,
        `restore name failed: ${restoreNameRes.status} ${restoreNameRes.text}`
      );
      profileModified = false;
    });

    // 10. Devices, 2FA, WebAuthn status endpoints
    await test("devices: GET /api/devices includes E2E device", async () => {
      const { status, json } = await request("/api/devices", {
        headers: authHeaders(accessToken),
      });
      const list = Array.isArray(json?.data) ? json.data : [];
      assert(
        status === 200 &&
          list.some((device) => (device.identifier || device.deviceIdentifier) === deviceIdentifier),
        `E2E device missing from /api/devices (status=${status})`
      );
    });

    await test("devices: GET /api/devices/knowndevice returns true", async () => {
      const { status, json } = await request("/api/devices/knowndevice", {
        headers: {
          "X-Request-Email": base64UrlEncode(normalizedEmail),
          "X-Device-Identifier": deviceIdentifier,
        },
      });
      assert(status === 200 && json === true, `expected 200 true, got ${status} ${JSON.stringify(json)}`);
    });

    await test("two-factor: GET /api/two-factor", async () => {
      const { status } = await request("/api/two-factor", {
        headers: authHeaders(accessToken),
      });
      assert(status === 200, `expected 200, got ${status}`);
    });

    await test("webauthn: GET /api/webauthn", async () => {
      const { status } = await request("/api/webauthn", {
        headers: authHeaders(accessToken),
      });
      assert(status === 200, `expected 200, got ${status}`);
    });

    // 10. Security hardening regressions
    await test("security: non-admin GET /api/admin/summary -> 401", async () => {
      const { status } = await request("/api/admin/summary", {
        headers: authHeaders(accessToken),
      });
      assert(status === 401, `expected 401, got ${status}`);
    });

    await test("security: Cookie CSRF (Sec-Fetch-Site: cross-site) -> 401", async () => {
      const { status } = await request("/api/folders", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: `bw_access_token=${accessCookie}`,
          "Sec-Fetch-Site": "cross-site",
        },
        body: JSON.stringify({ name: "2.e2e-should-block" }),
      });
      assert(status === 401, `expected 401, got ${status}`);
    });

    await test("security: Cookie CSRF (Origin mismatch) -> 401", async () => {
      const { status } = await request("/api/folders", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: `bw_access_token=${accessCookie}`,
          Origin: "https://evil.example",
        },
        body: JSON.stringify({ name: "2.e2e-should-block" }),
      });
      assert(status === 401, `expected 401, got ${status}`);
    });
  } finally {
    if (accessToken) {
      if (profileModified && originalProfile) {
        try {
          await request("/api/accounts/avatar", {
            method: "PUT",
            headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
            body: JSON.stringify({ avatarColor: originalProfile.avatarColor }),
          });
          await request("/api/accounts/profile", {
            method: "PUT",
            headers: authHeaders(accessToken, { "Content-Type": "application/json" }),
            body: JSON.stringify({ name: originalProfile.name }),
          });
          console.log("CLEANUP  restored profile name/avatarColor");
        } catch (error) {
          console.error(`CLEANUP_ERR  profile restore: ${error}`);
        }
      }
      const cleanup = [
        ["folder", created.folderId, `/api/folders/${created.folderId}`],
        ["cipher", created.cipherId, `/api/ciphers/${created.cipherId}`],
        ["text send", created.textSendId, `/api/sends/${created.textSendId}`],
        ["file send", created.fileSendId, `/api/sends/${created.fileSendId}`],
      ];
      for (const [label, id, path] of cleanup) {
        if (!id) continue;
        try {
          const { status } = await request(path, {
            method: "DELETE",
            headers: authHeaders(accessToken),
          });
          console.log(`CLEANUP  ${label} ${id} -> HTTP ${status}`);
        } catch (error) {
          console.error(`CLEANUP_ERR  ${label} ${id}: ${error}`);
        }
      }
    }
  }

  console.log(`\nSummary: ${passed} passed, ${failed} failed`);
  if (failed > 0) {
    process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(`FATAL: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
