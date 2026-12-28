import { describe, expect, it } from "vitest";
import { profileOf } from "@/auth/profile";

describe("the header's account profile", () => {
  it("uses the name and picture Google gives", () => {
    expect(profileOf({ email: "alex@example.com", user_metadata: { full_name: "Alex Example", avatar_url: "https://pictures.test/a.png" } })).toEqual({
      name: "Alex Example",
      email: "alex@example.com",
      picture: "https://pictures.test/a.png",
      initial: "A",
    });
  });

  it("falls back to the email and its first letter", () => {
    expect(profileOf({ email: "sam@example.com", user_metadata: {} })).toEqual({ name: "sam@example.com", email: "sam@example.com", picture: null, initial: "S" });
  });

  it("ignores a picture that is not https", () => {
    expect(profileOf({ email: "sam@example.com", user_metadata: { picture: "http://pictures.test/a.png" } }).picture).toBeNull();
  });
});
