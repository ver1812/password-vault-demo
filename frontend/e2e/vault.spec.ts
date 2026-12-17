import { expect, test, type Page } from "@playwright/test";
import { randomBytes } from "node:crypto";

const accountPassword = "Fictional account password / test 2026";
const originalPassphrase = "An original fictional vault passphrase";
const newPassphrase = "Another fictional vault passphrase";
const sample = {
  label: "Fictional lighthouse",
  url: "https://example.test/",
  username: "test-lighthouse",
  password: "A sample value with Unicode ☀",
  notes: "Fictional credential, safe for the demo",
};

async function account(page: Page) {
  await page.goto("/");
  await page.getByRole("button", { name: "Create account", exact: true }).click();
  await page.getByLabel("Username", { exact: true }).fill("test-" + randomBytes(6).toString("hex"));
  await page.getByLabel("Account password", { exact: true }).fill(accountPassword);
  await page.getByRole("button", { name: "Create account", exact: true }).click();
}

async function newCode(page: Page) {
  await page.getByRole("button", { name: "Generate recovery code" }).click();
  const output = page.locator("output").filter({ hasText: /[A-Za-z0-9_-]{35,}/ });
  await expect(output).toBeVisible();
  const code = (await output.innerText()).trim();
  await page.getByLabel("Confirm recovery code").fill(code);
  return code;
}

async function unlock(page: Page, passphrase: string) {
  await page.getByLabel("Vault passphrase", { exact: true }).fill(passphrase);
  await page.getByRole("button", { name: "Unlock vault" }).click();
}

test("encrypted entries survive reload and user-held recovery", async ({ page }) => {
  await page.clock.install();
  const requestBodies: string[] = [];
  page.on("request", (request) => {
    if (/\/api\/(vault|entries)\//.test(request.url()) && request.postData()) {
      requestBodies.push(request.postData()!);
    }
  });

  await account(page);
  await page.getByLabel("Vault passphrase", { exact: true }).fill(originalPassphrase);
  const oldCode = await newCode(page);
  await page.getByRole("button", { name: "Create vault", exact: true }).click();
  await page.getByRole("button", { name: "New login" }).click();
  await page.getByLabel("Label", { exact: true }).fill(sample.label);
  await page.getByLabel("Site URL", { exact: true }).fill(sample.url);
  await page.getByLabel("Username", { exact: true }).fill(sample.username);
  const password = page.getByLabel("Password", { exact: true });
  await password.fill(sample.password);
  const generator = page.getByRole("dialog");
  const openGenerator = page.getByRole("button", { name: "Generate password" });
  const writes = requestBodies.length;
  await openGenerator.click();
  const preview = generator.locator("code");
  const first = await preview.innerText();
  expect(first.length).toBe(24);
  await generator.getByText("Regenerate").click();
  expect((await preview.innerText()) === first).toBe(false);
  await page.evaluate(() => {
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: undefined });
  });
  await generator.getByText("Copy password").click();
  await expect(generator.getByRole("status")).toContainText("Clipboard unavailable");
  await page.evaluate(() => {
    Reflect.deleteProperty(navigator, "clipboard");
    Object.defineProperty(crypto, "getRandomValues", { configurable: true, value: () => { throw new Error("unavailable"); } });
  });
  await generator.getByText("Regenerate").click();
  await expect(generator.getByRole("status")).toContainText("Secure generation failed");
  await expect(generator.getByText("Use password")).toBeDisabled();
  await expect(preview).toBeEmpty();
  await page.evaluate(() => { Reflect.deleteProperty(crypto, "getRandomValues"); });
  await generator.getByText("Cancel").click();
  expect((await password.inputValue()) === sample.password).toBe(true);
  await openGenerator.click();
  await generator.getByRole("slider").press("End");
  await generator.getByLabel(/Exclude similar/).check();
  sample.password = await preview.innerText();
  expect(sample.password.length).toBe(128);
  expect(/[0Oo1Il|]/.test(sample.password)).toBe(false);
  await generator.getByText("Use password").click();
  expect((await password.inputValue()) === sample.password).toBe(true);
  expect(requestBodies.length).toBe(writes);
  await page.getByLabel("Notes", { exact: true }).fill(sample.notes);
  await page.getByRole("button", { name: "Save login" }).click();
  await expect(page.getByRole("button", { name: sample.label })).toBeVisible();

  await page.reload();
  await expect(page.getByRole("button", { name: sample.label })).toHaveCount(0);
  await unlock(page, originalPassphrase);
  await page.getByLabel("Search logins").fill(sample.username);
  await page.getByRole("button", { name: sample.label }).click();
  await page.getByRole("button", { name: "Reveal password" }).click();
  await expect(page.getByText(sample.password, { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Lock vault" }).click();
  await expect(page.getByText(sample.password, { exact: true })).toHaveCount(0);

  await page.getByRole("button", { name: "Use recovery code" }).click();
  await page.getByLabel("Recovery code", { exact: true }).fill(oldCode);
  await page.getByLabel("New vault passphrase", { exact: true }).fill(newPassphrase);
  const replacementCode = await newCode(page);
  expect(replacementCode === oldCode).toBe(false);
  let committedResponseWasLost = false;
  await page.route("**/api/vault/", async (route) => {
    if (route.request().method() !== "PATCH") return route.continue();
    const response = await route.fetch();
    committedResponseWasLost = response.ok();
    await route.abort();
  });
  await page.getByRole("button", { name: "Finish recovery" }).click();
  await expect(page.getByRole("button", { name: sample.label })).toBeVisible();
  expect(committedResponseWasLost).toBe(true);
  await page.unroute("**/api/vault/");

  const storedResponse = await page.request.get("/api/entries/");
  expect(storedResponse.ok()).toBe(true);
  const stored = await storedResponse.text();
  for (const secret of [...Object.values(sample), oldCode, replacementCode, originalPassphrase, newPassphrase]) {
    expect(stored.includes(secret) || requestBodies.some((body) => body.includes(secret))).toBe(false);
  }
  expect(requestBodies.length).toBeGreaterThanOrEqual(3);

  await page.setViewportSize({ width: 390, height: 844 });
  await page.reload();
  await unlock(page, originalPassphrase);
  await expect(page.getByRole("alert")).toBeVisible();
  await unlock(page, newPassphrase);
  await expect(page.getByRole("button", { name: sample.label })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

  await page.getByRole("button", { name: "Edit login" }).click();
  await openGenerator.click();
  await generator.getByRole("slider").press("End");
  expect(await generator.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await page.clock.fastForward(5 * 60 * 1000 + 1);
  await expect(page.getByRole("button", { name: "Unlock vault" })).toBeVisible();
  await expect(page.getByRole("button", { name: sample.label })).toHaveCount(0);

  await expect(generator).toHaveCount(0);
  let releaseResponse!: () => void;
  const heldResponse = new Promise<void>((done) => { releaseResponse = done; });
  let markStarted!: () => void;
  const requestStarted = new Promise<void>((done) => { markStarted = done; });
  await page.route("**/api/entries/", async (route) => {
    const response = await route.fetch();
    markStarted();
    await heldResponse;
    await route.fulfill({ response }).catch(() => undefined);
  });
  await unlock(page, newPassphrase);
  try {
    await requestStarted;
    await page.getByRole("button", { name: "Lock vault" }).click();
  } finally {
    releaseResponse();
  }
  await page.unrouteAll({ behavior: "wait" });
  await expect(page.getByRole("button", { name: "Unlock vault" })).toBeVisible();
  await expect(page.getByRole("button", { name: sample.label })).toHaveCount(0);

  // Alter only a synthetic entry in the browser's intercepted test response.
  await page.route("**/api/entries/", async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    const original = body.entries[0].ciphertext;
    body.entries[0].ciphertext = (original.startsWith("A") ? "B" : "A") + original.slice(1);
    await route.fulfill({ response, json: body });
  });
  await page.reload();
  await unlock(page, newPassphrase);
  await expect(page.getByText(/could not (open|decrypt|verify)|fail authentication|unverified|unreadable|damaged|corrupt/i).first()).toBeVisible();
  await expect(page.getByRole("button", { name: sample.label })).toHaveCount(0);
});
