import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

describe("staging setup", () => {
  it("documents the Drupal queue worker and the cron backup", () => {
    const guide = readFileSync(new URL("../docs/drupal.md", import.meta.url), "utf8");
    const hosted = guide.split("## The hosted Drupal")[1] ?? "";
    expect(hosted).toContain("`drush queue:run extension_shield_pilot_publish` every 20 seconds");
    expect(hosted).toContain("`drush cron` every five minutes as the backup");
  });

  it("shows an empty preview hostname setting with a one-line explanation", () => {
    const example = readFileSync(new URL("../.env.example", import.meta.url), "utf8");
    expect(example).toMatch(/^# [^\n]*preview hostname[^\n]*\nPREVIEW_HOST=$/m);
  });
});
