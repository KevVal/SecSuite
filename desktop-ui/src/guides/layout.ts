// Disposition 3D des composants sur la carte mère (données pures, testables — aucun accès WebGL ici).
// Repère local : x = droite, y = hauteur (relief au-dessus du PCB), z = profondeur. Le PCB est centré sur l'origine.
// Les clés correspondent EXACTEMENT à celles de data/hardware.json (donc à HARDWARE côté Python).

export type Vec3 = [number, number, number];

export interface Part {
  comp: string;
  pos: Vec3; // centre
  size: Vec3; // dimensions (x, y, z)
  color: number; // couleur de base (hex)
  fins?: number; // si défini : rendu en N lamelles le long de x (barrettes RAM)
}

// Bords du PCB (sert aux tests et au cadrage caméra).
export const BOARD: { x: number; z: number } = { x: 5.2, z: 6.2 };

export const PARTS: Part[] = [
  { comp: "motherboard", pos: [0, -0.05, 0], size: [10.4, 0.3, 12.4], color: 0x1f7a44 },
  { comp: "case", pos: [-4.8, 0.7, -3.2], size: [0.4, 1.4, 2.4], color: 0x49536b },
  { comp: "cpu", pos: [-0.6, 0.35, -2.4], size: [2.4, 0.7, 2.4], color: 0x9aa3b2 },
  { comp: "ram", pos: [2.9, 0.9, -1.4], size: [1.8, 1.8, 2.8], color: 0x2fbf71, fins: 4 },
  { comp: "cooling", pos: [-0.6, 0.45, 1.9], size: [1.8, 0.9, 1.4], color: 0x4a90a0 },
  { comp: "storage", pos: [-1.2, 0.12, 0.3], size: [3.6, 0.24, 0.8], color: 0x5b7cfa },
  { comp: "psu", pos: [4.0, 0.5, -3.0], size: [0.9, 1.0, 1.7], color: 0x8a94a8 },
  { comp: "gpu", pos: [-0.2, 0.62, 3.0], size: [7.2, 1.1, 1.8], color: 0x3a4252 },
];

/** Sommet d'un composant (point d'ancrage de son étiquette flottante). */
export function labelAnchor(p: Part): Vec3 {
  return [p.pos[0], p.pos[1] + p.size[1] / 2 + 0.6, p.pos[2]];
}

/** Toutes les clés disposées, dans l'ordre de rendu. */
export function partKeys(): string[] {
  return PARTS.map((p) => p.comp);
}
