import { test, expect } from "@playwright/test";
import { duration } from "../src/responseLabels";

test.afterEach(async ({ page }) => {
  await page.unrouteAll({ behavior: "ignoreErrors" });
});

test("lease duration uses readable units", () => {
  expect([60, 90, 3600, 86400].map((s) => duration(s))).toEqual([
    "1 minute",
    "1 minute 30 seconds",
    "1 hour",
    "24 hours",
  ]);
  expect(duration(90, "vi")).toBe("1 phút 30 giây");
});

test("response timing, authoritative countdown and cross-channel refresh", async ({
  page,
}) => {
  await page.goto("/console");
  await page.getByLabel("Username", { exact: true }).fill("admin");
  await page
    .getByLabel("Password", { exact: true })
    .fill("e2e-review-fixture-not-a-live-secret");
  await page.getByRole("button", { name: "Sign in to workspace" }).click();
  await page.getByRole("button", { name: "AI Assistant", exact: true }).click();
  const deadline = Math.floor(Date.now() / 1000) + 900;
  let status = "prepared";
  let active = false;
  const observations: object[] = [];
  await page.route("**/api/v1/assistant/threads/*", async (route) => {
    if (route.request().method() !== "GET") return route.continue();
    const response = await route.fetch({ maxRetries: 2 });
    const body = await response.json();
    await route.fulfill({
      response,
      json: {
        ...body,
        actions: [
          {
            id: "a".repeat(32),
            case_id: "fixture-incident",
            run_id: "b".repeat(32),
            target: "10.100.27.10",
            mode: "pfsense",
            status,
            current: true,
            destination_scope: "172.22.50.10",
            created: deadline - 900,
            expires: deadline,
            ttl: 60,
            approval_policy: "manual_analyst",
            original_judge_verdict: "review",
            justification: "Analyst reviewed lab evidence",
            evidence_ids: ["n1"],
            evidence_gaps: [],
            traffic_observations: observations,
            ...(active
              ? {
                  lease: {
                    id: "a".repeat(32),
                    created_at: deadline - 900,
                    activated_at: deadline - 899,
                    expires_at: deadline - 840,
                    runtime_verified_at: deadline - 899,
                    admitted_at: null,
                    desired_state: "present",
                    observed_state: "present",
                    last_error: null,
                  },
                }
              : {}),
          },
        ],
      },
    });
  });
  await page.getByRole("button", { name: "New Chat", exact: true }).click();
  await expect(
    page.getByText("Configured lease duration: 1 minute"),
  ).toBeVisible();
  await expect(page.getByTestId("lease-countdown")).toHaveCount(0);
  await expect(
    page.getByText("Approval deadline", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("Authoritative lease expiration", { exact: true }),
  ).toBeVisible();
  // Simulate confirmation from Telegram; the normal backend polling refresh updates the Web card.
  status = "runtime_block_verified";
  active = true;
  await expect(
    page.getByRole("status").filter({ hasText: "Runtime block verified" }),
  ).toBeVisible({ timeout: 10000 });
  await expect(page.getByTestId("lease-countdown")).toBeVisible();
  await page.screenshot({
    path: "test-results/response-lifecycle.png",
    fullPage: true,
  });
  status = "runtime_unblock_verified";
  active = false;
  await expect(
    page.getByRole("status").filter({ hasText: "Runtime removal verified" }),
  ).toBeVisible({ timeout: 10000 });
  await expect(page.getByTestId("lease-countdown")).toHaveCount(0);
  await page.reload();
  await page.getByRole("button", { name: "AI Assistant", exact: true }).click();
  await expect(
    page.getByText("Configured lease duration: 1 minute"),
  ).toBeVisible();
});
