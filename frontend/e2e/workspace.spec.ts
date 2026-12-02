import { expect, test, type Page } from "@playwright/test";
import fs from "node:fs";

const fixtures = fs
  .readFileSync("../datasets/demo.jsonl", "utf8")
  .trim()
  .split("\n");
const threads = "/api/v1/assistant/threads";

async function signIn(page: Page) {
  await page.goto("/console");
  await page.getByLabel("Username", { exact: true }).fill("admin");
  await page
    .getByLabel("Password", { exact: true })
    .fill("e2e-review-fixture-not-a-live-secret");
  await page.getByRole("button", { name: "Sign in to workspace" }).click();
  await expect(
    page.getByRole("heading", { name: "Security overview" }),
  ).toBeVisible();
  const session = await page.request.get("/api/v1/auth/me");
  return { "X-CSRF-Token": (await session.json()).csrf as string };
}

async function seedIncident(page: Page, number: number) {
  const marker = "workspace-network-" + number;
  const alerts = fixtures.map((line) => JSON.parse(line));
  alerts[0].id = marker;
  alerts[0].data.src_addr = "192.168.20." + number;
  alerts[0].data.dst_addr = "192.168.10." + number;
  alerts[1].id = "workspace-host-" + number;
  alerts[1].agent.ip = alerts[0].data.dst_addr;
  alerts[1].agent.name = "workspace-host-" + number;
  for (const data of alerts) {
    const response = await page.request.post("/ingest", {
      headers: { Authorization: "Bearer e2e-ingest-fixture-not-a-live-secret" },
      data,
    });
    expect(response.status()).toBe(202);
  }
  let id = "";
  await expect
    .poll(async () => {
      const response = await page.request.get("/api/v1/incidents");
      const item = (await response.json()).items.find(
        (row: { incident: { raw_ids: string[] }; can_approve: boolean }) =>
          row.can_approve && row.incident.raw_ids.includes(marker),
      );
      id = item?.id ?? "";
      return id;
    })
    .not.toBe("");
  return id;
}

async function prepare(
  page: Page,
  cid: string,
  headers: Record<string, string>,
) {
  const thread = await page.request.post(threads, {
    headers,
    data: { incident_id: cid },
  });
  expect(thread.status()).toBe(201);
  const tid = (await thread.json()).id as string;
  const result = await page.request.post(threads + "/" + tid + "/actions", {
    headers,
    data: {},
  });
  expect(result.status()).toBe(200);
  return { tid, iid: (await result.json()).id as string };
}

test("incident lifecycle is durable, copyable, and independent of the Assistant", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  const headers = await signIn(page);
  const cid = await seedIncident(page, 77);
  const { iid, tid } = await prepare(page, cid, headers);
  await page.goto("/console/incidents/" + cid);
  const management = page.getByRole("region", {
    name: "Response & Lease Management",
  });
  await expect(
    page.getByRole("region", { name: "AI Assistant", exact: true }),
  ).toHaveCount(0);
  await expect(
    management.getByText("Response Intent ID", { exact: true }),
  ).toBeVisible();
  await expect(management.getByText(iid, { exact: true })).toBeVisible();
  await expect(management.getByText("Not allocated yet")).toHaveCount(2);
  await management
    .getByRole("button", { name: "Copy Intent ID", exact: true })
    .click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(iid);
  await management
    .getByRole("button", { name: "Copy Telegram Command", exact: true })
    .click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
    "/select " + iid,
  );
  await page.reload();
  await expect(management.getByText(iid, { exact: true })).toBeVisible();

  // Fake a worker observation for the browser. The pytest fixture drives the real projection.
  const lid = "f".repeat(32);
  await page.route(
    "**/api/v1/incidents/" + cid + "/responses?*",
    async (route) => {
      const response = await route.fetch();
      const data = await response.json();
      const now = Math.floor(Date.now() / 1000);
      const item = data.items.find(
        (row: { intent_id: string }) => row.intent_id === iid,
      );
      await route.fulfill({
        response,
        json: {
          ...data,
          items: [
            {
              ...item,
              mode: "pfsense",
              status: "runtime_block_verified",
              action_id: 147,
              destination_scope: "172.22.50.10",
              approval_channel: "telegram",
              approved_by: "admin",
              lease: {
                id: lid,
                created_at: now - 6,
                activated_at: now - 3,
                expires_at: now + 60,
                runtime_verified_at: now - 3,
                desired_state: "present",
                observed_state: "present",
              },
            },
          ],
        },
      });
    },
  );
  await page.reload();
  await expect(management.getByText(lid, { exact: true })).toBeVisible();
  await expect(management.getByTestId("lease-countdown")).toBeVisible();
  await page.reload();
  await expect(management.getByText(lid, { exact: true })).toBeVisible();
  await page.unrouteAll({ behavior: "wait" });

  const archived = await page.request.patch(threads + "/" + tid, {
    headers,
    data: { archived: true },
  });
  expect(archived.status()).toBe(200);
  await page.reload();
  await expect(
    management.getByRole("heading", { name: "Historical responses" }),
  ).toBeVisible();
  await management.locator("summary").filter({ hasText: iid }).click();
  await expect(
    management.getByText("Response Intent ID", { exact: true }),
  ).toBeVisible();
  await expect(
    management.getByRole("button", { name: "Copy Telegram Command" }),
  ).toHaveCount(0);
});

test("docked workspace resizes, expands, keeps drafts and history, and fits mobile", async ({
  page,
}) => {
  const headers = await signIn(page);
  const first = await seedIncident(page, 78);
  const other = await seedIncident(page, 79);
  const { tid, iid } = await prepare(page, first, headers);
  await page.goto("/console/incidents/" + first);
  const open = page.getByRole("button", { name: "AI Assistant", exact: true });
  await open.click();
  const assistant = page.getByRole("region", {
    name: "AI Assistant",
    exact: true,
  });
  const main = page.getByRole("main");
  for (const size of [
    { width: 1366, height: 768 },
    { width: 1920, height: 1080 },
  ]) {
    await page.setViewportSize(size);
    await expect(
      main.getByRole("heading", { name: "Response & Lease Management" }),
    ).toBeVisible();
    const left = (await main.boundingBox())!;
    const right = (await assistant.boundingBox())!;
    expect(left.x + left.width).toBeLessThan(right.x);
    expect(Math.abs(left.y - right.y)).toBeLessThan(2);
    expect(right.width / (right.x + right.width - left.x)).toBeCloseTo(0.48, 1);
  }
  const divider = page.getByRole("separator", { name: "Resize Assistant" });
  const widthBefore = (await assistant.boundingBox())!.width;
  const bounds = (await divider.boundingBox())!;
  await page.mouse.move(bounds.x + bounds.width / 2, bounds.y + 100);
  await page.mouse.down();
  await page.mouse.move(bounds.x - 130, bounds.y + 100);
  await page.mouse.up();
  expect((await assistant.boundingBox())!.width).toBeGreaterThan(
    widthBefore + 70,
  );
  await expect(divider).not.toHaveAttribute("aria-valuenow", "48");
  const savedWidth = await divider.getAttribute("aria-valuenow");
  await assistant.getByRole("button", { name: "Expand Assistant" }).click();
  await expect(main).toBeHidden();
  expect((await assistant.boundingBox())!.width).toBe(1920);
  await assistant.getByRole("button", { name: "Restore split view" }).click();
  await expect(divider).toHaveAttribute("aria-valuenow", savedWidth!);
  await expect(main).toBeVisible();
  await expect(assistant.getByText(iid, { exact: true })).toBeVisible();

  const composer = assistant.getByLabel("Ask the assistant");
  await composer.fill("Remember SOC-MEMORY-2911-X7");
  await assistant.getByRole("button", { name: "Send", exact: true }).click();
  await expect(
    assistant.getByText("Remember SOC-MEMORY-2911-X7", { exact: true }),
  ).toBeVisible();
  await composer.fill("Unsaved line one\nSecond line");
  await page.getByRole("link", { name: "Incidents", exact: true }).click();
  await page
    .getByRole("link", { name: "INC-" + other.slice(0, 12), exact: true })
    .click();
  await expect(assistant.getByText(other, { exact: true })).toBeVisible();
  await expect(composer).toHaveValue("Unsaved line one\nSecond line");
  await expect(
    assistant.getByText("Remember SOC-MEMORY-2911-X7", { exact: true }),
  ).toBeVisible();
  const historical = assistant
    .locator("summary")
    .filter({ hasText: "Historical responses" });
  await historical.click();
  await assistant.locator("summary").filter({ hasText: first }).click();
  await expect(assistant.getByText(iid, { exact: true })).toBeVisible();
  await expect(
    assistant.getByRole("button", { name: "Select for chat" }),
  ).toHaveCount(0);
  await expect(
    assistant.getByRole("button", { name: "Copy Telegram Command" }),
  ).toHaveCount(0);

  await page.reload();
  await open.click();
  await expect(divider).toHaveAttribute("aria-valuenow", savedWidth!);
  await expect(composer).toHaveValue("Unsaved line one\nSecond line");
  await expect(assistant.getByLabel("Conversation history")).toHaveValue(tid);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(main).toBeHidden();
  expect((await assistant.boundingBox())!.width).toBe(390);
  expect(
    await assistant.evaluate(
      (pane) =>
        document.documentElement.scrollWidth <= innerWidth &&
        pane.querySelector(".assistant-body")!.scrollWidth <=
          pane.querySelector(".assistant-body")!.clientWidth,
    ),
  ).toBe(true);
  await assistant.getByRole("button", { name: "Return to incident" }).click();
  await expect(main).toBeVisible();
});

test("search reaches beyond the loaded page and restores filters after navigation", async ({
  page,
}) => {
  const headers = await signIn(page);
  const cid = await seedIncident(page, 80);
  const oldest = await prepare(page, cid, headers);
  for (let i = 0; i < 26; i++) await prepare(page, cid, headers);
  await page.getByRole("link", { name: "Response review" }).click();
  const results = page.getByRole("region", { name: "Response results" });
  const search = page.getByRole("searchbox", { name: "Search responses" });
  await expect(results.locator(".response-result")).toHaveCount(25);
  await results.getByRole("button", { name: "Next page" }).click();
  await expect(
    results.getByRole("button", { name: "Previous page" }),
  ).toBeEnabled();
  await search.fill(oldest.iid);
  await expect(results.locator(".response-result")).toHaveCount(1);
  await expect(
    results.getByRole("button", { name: "Previous page" }),
  ).toBeDisabled();
  await page.getByLabel("Status", { exact: true }).selectOption("prepared");
  await page
    .getByLabel("Response mode", { exact: true })
    .selectOption("dry-run");
  await page
    .getByLabel("Approval policy", { exact: true })
    .selectOption("standard");
  await expect(results.getByText("1 records", { exact: true })).toBeVisible();
  await page
    .getByLabel("Approval channel", { exact: true })
    .selectOption("telegram");
  await expect(
    results.getByText("No responses match your search and filters."),
  ).toBeVisible();
  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await page.getByRole("link", { name: "Response review" }).click();
  await expect(search).toHaveValue(oldest.iid);
  await expect(
    page.getByLabel("Approval channel", { exact: true }),
  ).toHaveValue("telegram");
  await expect(
    results.getByText("No responses match your search and filters."),
  ).toBeVisible();
});
