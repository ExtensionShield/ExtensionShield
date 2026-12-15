import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

describe("staging setup", () => {
  it("documents the Drupal queue worker and the cron backup", () => {
    const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
    const drupalService = readme.split("## Hosted Drupal (staging, then production)")[1]?.split("## Editors")[0] ?? "";
    expect(drupalService).toMatch(/always-on worker in the Drupal service\. Every 15–30 seconds it runs\s+`drush queue:run extension_shield_pilot_publish`/);
    expect(drupalService).toContain("`drush cron` every five minutes as the backup");
  });

  it("shows an empty preview hostname setting with a one-line explanation", () => {
    const example = readFileSync(new URL("../.env.example", import.meta.url), "utf8");
    expect(example).toMatch(/^# [^\n]*preview hostname[^\n]*\nPREVIEW_HOST=$/m);
  });
});
