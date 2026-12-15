import { describe, expect, it } from "vitest";
import type { PermissionRow } from "@/report/model/evidenceDetails";
import { plainReach } from "@/report/reach";

const row = (name: string, type: "API" | "Host", risk: PermissionRow["risk"], why = "Requested browser capability declared by the extension."): PermissionRow =>
  ({ id: `${type}:${name}`, name, type, risk, why, source: "manifest.json" });

describe("plainReach", () => {
  it("names broad host access once, as every website, whatever patterns ask for it", () => {
    const out = plainReach([row("http://*/*", "Host", "High"), row("https://*/*", "Host", "High"), row("<all_urls>", "Host", "High")]);
    expect(out.map((x) => x.name)).toEqual(["Every website you open"]);
  });

  it("turns a host pattern into the site it covers", () => {
    expect(plainReach([row("*://*.twitch.tv/*", "Host", "Medium")])[0]?.name).toBe("Pages on twitch.tv");
  });

  it("keeps API names, drops the generic explanation and orders by sensitivity", () => {
    const out = plainReach([row("storage", "API", "Low"), row("tabs", "API", "High", "Read browser tab metadata and interact with tab state."), row("offscreen", "API", "Low")]);
    expect(out.map((x) => [x.name, x.sensitivity])).toEqual([["tabs", "High"], ["storage", "Low"], ["offscreen", "Low"]]);
    expect(out[0]?.meaning).toBe("Read browser tab metadata and interact with tab state.");
    expect(out[1]?.meaning).toBeNull();
  });
});
