import { afterEach, expect, test, vi } from "vitest";
import { defaults, generate, groups } from "../src/generator";

afterEach(() => { vi.restoreAllMocks(); });

test("all group combinations, bounds and exclusions", () => {
  expect(new Set(groups.map(g => g.chars).join("")).size).toBe(94);
  for (let mask = 1; mask < 16; mask++) {
    for (const length of [12, 24, 128]) {
      const enabled = groups.map((_, i) => Boolean(mask & (1 << i)));
      const { password, bits } = generate({ length, enabled, excludeSimilar: true });
      expect(password).toHaveLength(length);
      expect(password).not.toMatch(/[0Oo1Il|]/);
      expect(groups.map(g => [...password].some(c => g.chars.includes(c)))).toEqual(enabled);
      expect(Number.isFinite(bits)).toBe(true);
    }
  }
});

test("rejects incomplete byte intervals and computes constrained entropy", () => {
  vi.spyOn(crypto, "getRandomValues").mockImplementation(bytes => {
    (bytes as Uint8Array).fill(249).set([250, 255]);
    return bytes;
  });
  const result = generate({ ...defaults, length: 12, enabled: [false, false, true, false] });
  expect(result.password).toBe("9".repeat(12));
  expect(result.bits).toBeCloseTo(12 * Math.log2(10));
  vi.restoreAllMocks();
  const pair = generate({ ...defaults, length: 12, enabled: [true, true, false, false] });
  expect(pair.bits).toBeCloseTo(Math.log2(52 ** 12 - 2 * 26 ** 12));
});

test("invalid settings and RNG failures fail closed", () => {
  for (const length of [11, 12.5, 129]) expect(() => generate({ ...defaults, length })).toThrow();
  expect(() => generate({ ...defaults, enabled: [] })).toThrow();
  vi.spyOn(crypto, "getRandomValues").mockImplementation(() => { throw new Error("unavailable"); });
  expect(() => generate(defaults)).toThrow("unavailable");
});
