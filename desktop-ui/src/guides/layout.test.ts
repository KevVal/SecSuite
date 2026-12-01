import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { BOARD, labelAnchor, PARTS, partKeys } from "./layout";

describe("disposition 3D des composants", () => {
  it("couvre exactement les clés de hardware.json", () => {
    const hw = JSON.parse(readFileSync(join(import.meta.dirname, "../data/hardware.json"), "utf8")) as Record<string, unknown>;
    expect([...partKeys()].sort()).toEqual(Object.keys(hw).sort());
  });

  it("chaque composant tient sur le PCB", () => {
    for (const p of PARTS) {
      if (p.comp === "motherboard") continue; // le PCB lui-même
      expect(Math.abs(p.pos[0]) + p.size[0] / 2).toBeLessThanOrEqual(BOARD.x + 0.01);
      expect(Math.abs(p.pos[2]) + p.size[2] / 2).toBeLessThanOrEqual(BOARD.z + 0.01);
      expect(p.size[0]).toBeGreaterThan(0);
      expect(p.size[1]).toBeGreaterThan(0);
      expect(p.size[2]).toBeGreaterThan(0);
    }
  });

  it("l'étiquette est ancrée au sommet du composant", () => {
    for (const p of PARTS) {
      const a = labelAnchor(p);
      expect(a[1]).toBeGreaterThan(p.pos[1] + p.size[1] / 2);
    }
  });

  it("pas de clé en double", () => {
    expect(new Set(partKeys()).size).toBe(PARTS.length);
  });
});
