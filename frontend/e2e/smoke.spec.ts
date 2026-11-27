import { expect, test } from "@playwright/test";

test("renders hello-world shell (NFR-12)", async ({ page }) => {
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: /Threat Modeling Platform/i }),
  ).toBeVisible();
});

test("supports keyboard navigation on /design table and command palette (NFR-9)", async ({
  page,
}) => {
  await page.goto("/design");
  await expect(
    page.getByRole("heading", { name: /Design system & component gallery/i }),
  ).toBeVisible();

  await page.getByTestId("table-row-0").focus();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Space");
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("inspector-panel")).toContainText("auth/routes.py");

  await page.keyboard.press("Control+k");
  await expect(page.getByRole("dialog", { name: /Command palette/i })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: /Command palette/i })).toBeHidden();
});
