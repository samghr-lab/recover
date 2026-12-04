/* Chromium tests of the Coach login / logout / session-revocation screens.
   Real browser, REAL public/coach files, REAL function code; storage and AI are fakes. They do not prove anything about the Netlify deployment.
   Run only these:   node --test tests/coach-browser.test.mjs
   Need:             Playwright + Chromium (see INSTALL_HELP below). Missing Chromium FAILS the run, it is never skipped silently;
   Skip on purpose:  VD_SKIP_BROWSER=1  (the skip is printed). Failures write a screenshot + API-call log to <tmpdir>/vd-browser-failures. */
import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { loadChromium, startApp, newDevice, uiLogin, seedUser, token, apiStatus, dumpFailure, INSTALL_HELP } from "./helpers/coach-browser.mjs";

const SKIP = process.env.VD_SKIP_BROWSER === "1";
if (SKIP) console.log("[coach-browser] SKIPPED ON PURPOSE (VD_SKIP_BROWSER=1). " + INSTALL_HELP);

let browser;
before(async () => {
  if (SKIP) return;
  let chromium;
  try { chromium = await loadChromium(); } catch (e) { throw new Error("[coach-browser] " + e.message); }
  try { browser = await chromium.launch(); } catch (e) { throw new Error("[coach-browser] Chromium could not start: " + String(e.message).split("\n")[0] + "\n" + INSTALL_HELP); }
});
after(async () => { if (browser) await browser.close(); });

/** One scenario = one fresh app (empty storage), fresh devices; any failure is dumped with screenshots; uncaught page errors fail the test. */
function scenario(name, fn) {
  test(name, { skip: SKIP && "VD_SKIP_BROWSER=1 (deliberate)" }, async () => {
    const app = await startApp(); const notes = []; const devices = [];
    const device = async () => { const d = await newDevice(browser, app, notes); devices.push(d); return d; };
    try {
      await fn({ app, device, notes });
      const errs = notes.filter((n) => n.startsWith("pageerror:"));
      assert.deepEqual(errs, [], "uncaught errors in the page");
    } catch (e) {
      e.message += "\n\n--- DIAGNOSTICS ---\n" + await dumpFailure(name, devices, app, notes, e);
      throw e;
    } finally { for (const d of devices) await d.ctx.close().catch(() => {}); await app.close(); }
  });
}
const visible = (page, sel) => page.locator(sel).isVisible();

scenario("1. register through the UI, then log in: both log-out buttons appear", async ({ device }) => {
  const { page } = await device();
  await page.fill("#f-name", "Test User"); await page.fill("#f-email", "t@x.com"); await page.fill("#f-pass", "correct horse battery");
  await page.click("#auth-submit"); await page.waitForTimeout(700);
  if (!(await visible(page, "#logout"))) await uiLogin(page);
  assert.ok(await visible(page, "#logout"), "Log out visible"); assert.ok(await visible(page, "#logout-all"), "Log out on all devices visible");
});
scenario("2. login stores a v2 token that lasts 7 days", async ({ app, device }) => {
  await seedUser(app); const { page } = await device(); await uiLogin(page);
  const t = await token(page); assert.ok(t, "token stored");
  const p = JSON.parse(Buffer.from(t.split(".")[0], "base64url").toString());
  assert.equal(p.v, 2); assert.match(p.sv, /^[0-9a-f]+$/);
  const days = (p.exp - Date.now()) / 86400e3; assert.ok(days > 6.9 && days <= 7.001, "days=" + days);
});
scenario("3. a second device can log in to the same account", async ({ app, device }) => {
  await seedUser(app); const d1 = await device(); await uiLogin(d1.page); const d2 = await device(); await uiLogin(d2.page);
  assert.ok(await visible(d2.page, "#logout")); assert.equal(await apiStatus(d1.page, "progress"), 200); assert.equal(await apiStatus(d2.page, "progress"), 200);
});
scenario("4. plain 'Log out' clears this device's token", async ({ app, device }) => {
  await seedUser(app); const { page } = await device(); await uiLogin(page);
  await page.click("#logout"); await page.waitForTimeout(300);
  assert.equal(await token(page), null); assert.ok(await visible(page, "#auth"), "sign-in form shown");
});
scenario("5. plain 'Log out' does NOT end the other device's session (documented behaviour)", async ({ app, device }) => {
  await seedUser(app); const d1 = await device(); await uiLogin(d1.page); const d2 = await device(); await uiLogin(d2.page);
  await d1.page.click("#logout"); await d1.page.waitForTimeout(300);
  assert.equal(await apiStatus(d2.page, "progress"), 200);
});
scenario("6. 'Log out on all devices' logs this device out and shows the sign-in form", async ({ app, device }) => {
  await seedUser(app); const { page } = await device(); await uiLogin(page);
  await page.click("#logout-all"); await page.waitForTimeout(700);
  assert.equal(await token(page), null); assert.ok(await visible(page, "#auth"));
});
scenario("7. 'Log out on all devices' makes the server reject the OTHER device's token (401)", async ({ app, device }) => {
  await seedUser(app); const d1 = await device(); await uiLogin(d1.page); const d2 = await device(); await uiLogin(d2.page);
  assert.equal(await apiStatus(d2.page, "progress"), 200);
  await d1.page.click("#logout-all"); await d1.page.waitForTimeout(700);
  assert.equal(await apiStatus(d2.page, "progress"), 401);
});
scenario("8. the other device is shown as signed out after a reload (stale token not trusted)", async ({ app, device }) => {
  await seedUser(app); const d1 = await device(); await uiLogin(d1.page); const d2 = await device(); await uiLogin(d2.page);
  await d1.page.click("#logout-all"); await d1.page.waitForTimeout(700);
  await d2.page.reload(); await d2.page.waitForTimeout(800);
  assert.equal(await visible(d2.page, "#logout"), false); assert.ok(await visible(d2.page, "#auth"));
});
scenario("9. the owner can revoke a user with the x-admin-key header (and not with ?key=)", async ({ app }) => {
  await seedUser(app);
  const body = JSON.stringify({ action: "revoke_user", email: "t@x.com" });
  const hdr = { "content-type": "application/json" };
  assert.equal((await fetch(app.base + "/api/sessions", { method: "POST", headers: hdr, body })).status, 401, "no key");
  assert.equal((await fetch(app.base + "/api/sessions?key=" + app.adminKey, { method: "POST", headers: hdr, body })).status, 400, "key in the URL");
  assert.equal((await fetch(app.base + "/api/sessions", { method: "POST", headers: { ...hdr, "x-admin-key": app.adminKey }, body })).status, 200, "header");
});
scenario("10. after an owner revoke, the user's next action returns to sign-in with 'Your session has ended'", async ({ app, device }) => {
  await seedUser(app); const { page } = await device(); await uiLogin(page);
  const r = await fetch(app.base + "/api/sessions", { method: "POST", headers: { "content-type": "application/json", "x-admin-key": app.adminKey }, body: JSON.stringify({ action: "revoke_user", email: "t@x.com" }) });
  assert.equal(r.status, 200);
  await page.click('[data-tab="progress"]'); await page.waitForTimeout(800);
  assert.ok(await visible(page, "#auth"), "back on the sign-in form");
  assert.match((await page.locator("#auth-error").textContent()) || "", /session has ended/i);
  assert.equal(await token(page), null);
});
scenario("11. if the server cannot end the other sessions, the user is told (no false success)", async ({ app, device }) => {
  await seedUser(app); const { page } = await device(); await uiLogin(page);
  app.inject.sessions = { status: 503, body: '{"error":"storage down"}' };
  await page.click("#logout-all"); await page.waitForTimeout(700);
  assert.match((await page.locator("#auth-error").textContent()) || "", /could not end your other sessions/i);
  assert.equal(await token(page), null, "this device is still logged out locally");
});
