// Scène 3D de la carte mère (Three.js / WebGL). Dessine dans un <canvas> : non soumis au CSP style/script.
// Rendu réaliste PROCÉDURAL (aucun modèle/texture externe) : matériaux PBR, réflexions d'environnement
// (RoomEnvironment), ombres portées, tone mapping ACES, texture de PCB générée, et géométrie détaillée.
// L'ancrage des étiquettes et la liste des composants viennent de layout.ts (testé).

import {
  ACESFilmicToneMapping,
  AmbientLight,
  Box3,
  BoxGeometry,
  CanvasTexture,
  CylinderGeometry,
  DirectionalLight,
  Group,
  Mesh,
  MeshStandardMaterial,
  type Object3D,
  OrthographicCamera,
  PerspectiveCamera,
  PlaneGeometry,
  PMREMGenerator,
  Raycaster,
  RepeatWrapping,
  Scene,
  ShadowMaterial,
  Sprite,
  SpriteMaterial,
  SRGBColorSpace,
  type Texture,
  Vector2,
  Vector3,
  WebGLRenderer,
} from "three";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import { GLTFLoader } from "three/examples/jsm/loaders/GLTFLoader.js";

import { BOARD, labelAnchor, PARTS } from "./layout";

const HIGHLIGHT = 0x27467a;
const TOP = 0.15; // surface supérieure du PCB

type StdMesh = Mesh<BoxGeometry | CylinderGeometry | RoundedBoxGeometry, MeshStandardMaterial>;

interface PartNode {
  meshes: StdMesh[];
  sprite?: Sprite;
  base?: { x: number; y: number };
}

export type Mode = "2d" | "3d";

// Fabriques de matériaux ------------------------------------------------------------------------
const metal = (color: number, roughness = 0.3) =>
  new MeshStandardMaterial({ color, metalness: 0.92, roughness });
const plastic = (color: number, roughness = 0.62) =>
  new MeshStandardMaterial({ color, metalness: 0.04, roughness });

export class GuideScene {
  private renderer: WebGLRenderer;
  private scene = new Scene();
  private persp: PerspectiveCamera;
  private ortho: OrthographicCamera;
  private camera: PerspectiveCamera | OrthographicCamera;
  private controls: OrbitControls;
  private board = new Group();
  private nodes = new Map<string, PartNode>();
  private ray = new Raycaster();
  private pointer = new Vector2(-2, -2);
  private hover: string | null = null;
  private selected: string | null = null;
  private frame = 0;
  private ro: ResizeObserver;
  private pmrem: PMREMGenerator;
  private textures: Texture[] = [];
  private onPick: (comp: string) => void;
  private onHover: (comp: string | null) => void;
  private onModel?: (loaded: boolean) => void;
  private key!: DirectionalLight;
  private ambient!: AmbientLight;

  constructor(canvas: HTMLCanvasElement, labels: Record<string, string>, opts: {
    onPick: (comp: string) => void;
    onHover: (comp: string | null) => void;
    onModel?: (loaded: boolean) => void;
    modelUrl?: string;
  }) {
    this.onPick = opts.onPick;
    this.onHover = opts.onHover;
    this.onModel = opts.onModel;

    this.renderer = new WebGLRenderer({ canvas, antialias: true, alpha: true });
    this.renderer.setClearColor(0x000000, 0);
    this.renderer.outputColorSpace = SRGBColorSpace;
    this.renderer.toneMapping = ACESFilmicToneMapping;
    this.renderer.toneMappingExposure = 1.05;
    this.renderer.shadowMap.enabled = true;

    this.pmrem = new PMREMGenerator(this.renderer);
    this.scene.environment = this.pmrem.fromScene(new RoomEnvironment(), 0.03).texture;

    this.persp = new PerspectiveCamera(40, 1, 0.1, 100);
    this.persp.position.set(-2, 12, 14);
    this.ortho = new OrthographicCamera(-1, 1, 1, -1, 0.1, 100);
    this.ortho.position.set(0, 18, 0.001);
    this.camera = this.persp;

    this.ambient = new AmbientLight(0xffffff, 0.35);
    this.scene.add(this.ambient);
    const key = new DirectionalLight(0xfff4e6, 2.1);
    key.position.set(7, 15, 9);
    key.castShadow = true;
    key.shadow.mapSize.set(2048, 2048);
    key.shadow.camera.left = -9;
    key.shadow.camera.right = 9;
    key.shadow.camera.top = 10;
    key.shadow.camera.bottom = -10;
    key.shadow.camera.near = 1;
    key.shadow.camera.far = 40;
    key.shadow.bias = -0.0004;
    this.key = key;
    this.scene.add(key);
    const rim = new DirectionalLight(0x6f8cff, 0.5);
    rim.position.set(-9, 5, -7);
    this.scene.add(rim);

    this.scene.add(this.board);
    this.buildBoard();
    for (const part of PARTS) {
      if (part.comp === "motherboard") continue;
      this.addLabel(part.comp, labels[part.comp] ?? part.comp);
    }
    this.addLabel("motherboard", labels.motherboard ?? "motherboard");

    // Ombre de contact sous la carte
    const shadowPlane = new Mesh(new PlaneGeometry(26, 30), new ShadowMaterial({ opacity: 0.32 }));
    shadowPlane.rotation.x = -Math.PI / 2;
    shadowPlane.position.y = -0.2;
    shadowPlane.receiveShadow = true;
    this.scene.add(shadowPlane);

    this.controls = new OrbitControls(this.persp, canvas);
    this.controls.enableDamping = true;
    this.controls.dampingFactor = 0.08;
    this.controls.minDistance = 8;
    this.controls.maxDistance = 32;
    this.controls.maxPolarAngle = Math.PI / 2.05;
    this.controls.target.set(0, 0, 0);

    canvas.addEventListener("pointermove", this.move);
    canvas.addEventListener("pointerleave", this.leave);
    canvas.addEventListener("click", this.click);

    this.ro = new ResizeObserver(() => this.resize());
    this.ro.observe(canvas);
    this.resize();
    this.animate();

    if (opts.modelUrl) this.tryLoadModel(opts.modelUrl);
  }

  // --- modèle glTF optionnel (déposé par l'utilisateur) ---------------------------------------
  // Si un .glb est présent, il REMPLACE le schéma procédural. Sinon on garde le schéma (repli).
  // La liste de composants et les fiches restent pilotées par le panneau latéral dans tous les cas.
  private tryLoadModel(url: string): void {
    new GLTFLoader().load(
      url,
      (gltf) => this.useModel(gltf.scene),
      undefined,
      () => this.onModel?.(false), // absent ou illisible : on garde le schéma procédural
    );
  }

  private useModel(root: Object3D): void {
    // Retire le schéma procédural (meshes + étiquettes), garde lumières / environnement / ombre.
    this.board.clear();
    this.nodes.clear();
    this.hover = null;
    this.selected = null;

    const holder = new Group();
    holder.add(root);

    // Couche la carte à plat : son axe le plus FIN (l'épaisseur du PCB) devient la verticale Y.
    const pre = new Vector3();
    new Box3().setFromObject(root).getSize(pre);
    const minAxis = pre.x <= pre.y && pre.x <= pre.z ? 0 : pre.y <= pre.z ? 1 : 2;
    if (minAxis === 0) root.rotation.z = Math.PI / 2;
    else if (minAxis === 2) root.rotation.x = -Math.PI / 2;
    holder.updateMatrixWorld(true);

    // Centre sur l'origine, pose sur le plan y=0, et met à l'échelle pour tenir dans l'emprise du PCB.
    const bbox = new Box3().setFromObject(holder);
    const size = new Vector3();
    const center = new Vector3();
    bbox.getSize(size);
    bbox.getCenter(center);
    const scale = (BOARD.x * 2) / Math.max(size.x, size.z, 0.001);
    holder.scale.setScalar(scale);
    holder.position.set(-center.x * scale, -bbox.min.y * scale, -center.z * scale);
    holder.traverse((o) => {
      const m = o as Mesh;
      if (m.isMesh) {
        m.castShadow = true;
        m.receiveShadow = true;
      }
    });
    this.board.add(holder);
    this.onModel?.(true);
  }

  // --- construction de la carte ---------------------------------------------------------------
  private box(comp: string, color: number | MeshStandardMaterial, w: number, h: number, d: number,
    x: number, y: number, z: number, round = 0): StdMesh {
    const mat = color instanceof MeshStandardMaterial ? color : plastic(color);
    const geo = round > 0 ? new RoundedBoxGeometry(w, h, d, 3, round) : new BoxGeometry(w, h, d);
    const m = new Mesh(geo, mat) as StdMesh;
    m.position.set(x, y, z);
    m.castShadow = true;
    m.receiveShadow = true;
    m.userData.comp = comp;
    this.register(comp, m);
    this.board.add(m);
    return m;
  }

  private cyl(comp: string, mat: MeshStandardMaterial, rt: number, rb: number, h: number,
    x: number, y: number, z: number, seg = 24): StdMesh {
    const m = new Mesh(new CylinderGeometry(rt, rb, h, seg), mat) as StdMesh;
    m.position.set(x, y, z);
    m.castShadow = true;
    m.receiveShadow = true;
    m.userData.comp = comp;
    this.register(comp, m);
    this.board.add(m);
    return m;
  }

  private register(comp: string, m: StdMesh): void {
    let node = this.nodes.get(comp);
    if (!node) {
      node = { meshes: [] };
      this.nodes.set(comp, node);
    }
    node.meshes.push(m);
  }

  private heatsink(comp: string, color: number, x: number, z: number, w: number, d: number, h: number): void {
    this.box(comp, metal(color, 0.38), w, h, d, x, TOP + h / 2, z, 0.03);
    const fins = Math.max(3, Math.floor(w / 0.22));
    const step = w / fins;
    for (let i = 0; i < fins; i++) {
      this.box(comp, metal(color, 0.3), step * 0.4, h * 0.6, d * 0.96,
        x - w / 2 + step * (i + 0.5), TOP + h + h * 0.3, z, 0);
    }
  }

  private buildBoard(): void {
    // PCB
    const pcbTex = this.pcbTexture();
    const pcbMat = new MeshStandardMaterial({ map: pcbTex, metalness: 0.15, roughness: 0.62 });
    this.box("motherboard", pcbMat, BOARD.x * 2, 0.3, BOARD.z * 2, 0, 0, 0, 0.08);
    // Trous de montage (vis)
    for (const [sx, sz] of [[-1, -1], [1, -1], [-1, 1], [1, 1]] as const) {
      this.cyl("motherboard", metal(0x9aa0ab, 0.3), 0.16, 0.16, 0.14,
        sx * (BOARD.x - 0.5), TOP + 0.05, sz * (BOARD.z - 0.5), 8);
    }

    // CPU : cadre de socket + dissipateur intégré (IHS) + bras de rétention
    this.box("cpu", plastic(0x101217, 0.7), 2.5, 0.28, 2.5, -0.6, TOP + 0.14, -2.4, 0.03);
    this.box("cpu", metal(0xc7ccd4, 0.26), 1.9, 0.3, 1.9, -0.6, TOP + 0.3, -2.4, 0.06);
    this.box("cpu", metal(0xb9bec8, 0.35), 0.5, 0.12, 0.08, -0.6, TOP + 0.46, -1.45);
    this.box("cpu", metal(0x8a909c, 0.35), 0.09, 0.12, 1.9, 0.5, TOP + 0.1, -2.4);

    // VRM (refroidissement) : deux dissipateurs à ailettes autour du socket
    this.heatsink("cooling", 0x30465a, -0.6, -3.7, 2.2, 0.55, 0.85);
    this.heatsink("cooling", 0x30465a, -2.35, -2.4, 0.55, 2.0, 0.85);
    // Chipset (refroidissement)
    this.heatsink("cooling", 0x2b3a4a, -0.6, 1.9, 1.7, 1.3, 0.55);

    // Barrettes mémoire : 4 slots + modules
    for (let i = 0; i < 4; i++) {
      const x = 2.35 + i * 0.42;
      this.box("ram", plastic(0x15171d, 0.6), 0.34, 0.5, 2.9, x, TOP + 0.25, -1.4, 0.02); // slot
      this.box("ram", new MeshStandardMaterial({ color: 0x0c3a22, metalness: 0.2, roughness: 0.5 }),
        0.12, 1.7, 2.7, x, TOP + 1.0, -1.4); // PCB de la barrette
      this.box("ram", metal(0x3a4150, 0.33), 0.2, 1.9, 2.72, x, TOP + 1.1, -1.4, 0.02); // dissipateur
    }

    // Condensateurs (carte mère)
    const capBody = plastic(0x0b0c10, 0.5);
    const capTop = metal(0xc9ccd2, 0.3);
    for (const [cx, cz, r, hh] of [[0.9, -3.5, 0.17, 0.7], [1.3, -3.5, 0.17, 0.7], [-2.2, -3.6, 0.15, 0.6],
      [-2.2, 0.2, 0.15, 0.6], [1.7, 2.4, 0.16, 0.65]] as const) {
      this.cyl("motherboard", capBody, r, r, hh, cx, TOP + hh / 2, cz, 16);
      this.cyl("motherboard", capTop, r * 0.95, r * 0.95, 0.04, cx, TOP + hh, cz, 16);
    }

    // Connecteur d'alimentation ATX 24 broches (psu)
    this.box("psu", plastic(0x16181d, 0.55), 0.95, 1.0, 1.75, 4.1, TOP + 0.5, -3.0, 0.03);
    for (let r = 0; r < 2; r++)
      for (let c = 0; c < 10; c++)
        this.box("psu", metal(0xcaa94a, 0.3), 0.05, 0.12, 0.05,
          4.1 - 0.4 + r * 0.26, TOP + 1.0, -3.0 - 0.75 + c * 0.165);

    // Carte graphique : PCB + capot + ventilateurs + équerre
    this.box("gpu", new MeshStandardMaterial({ color: 0x0c3a22, metalness: 0.2, roughness: 0.5 }),
      7.2, 0.14, 1.9, -0.2, TOP + 0.5, 3.0); // PCB
    this.box("gpu", plastic(0x14171e, 0.5), 7.0, 0.95, 1.8, -0.2, TOP + 1.05, 3.0, 0.05); // capot
    for (const dx of [-2.0, 0.0, 2.0]) {
      this.cyl("gpu", plastic(0x0c0e13, 0.45), 0.62, 0.62, 0.12, -0.2 + dx, TOP + 1.56, 3.0, 28);
      this.cyl("gpu", metal(0x23262e, 0.4), 0.14, 0.14, 0.16, -0.2 + dx, TOP + 1.58, 3.0, 12); // moyeu
    }
    this.box("gpu", metal(0x2b2f38, 0.4), 0.1, 1.2, 1.9, 3.35, TOP + 0.6, 3.0); // équerre

    // M.2 NVMe (stockage) : barrette + vis
    this.box("storage", new MeshStandardMaterial({ color: 0x1b2a55, metalness: 0.3, roughness: 0.45 }),
      3.4, 0.1, 0.5, -1.2, TOP + 0.08, 0.3, 0.02);
    this.box("storage", metal(0xc9ccd2, 0.3), 0.14, 0.12, 0.14, 0.5, TOP + 0.12, 0.3);

    // Ports SATA (stockage) sur le bord droit
    for (let i = 0; i < 4; i++)
      this.box("storage", plastic(0x14408a, 0.45), 0.5, 0.42, 0.34, 4.6, TOP + 0.22, -0.4 + i * 0.5, 0.03);

    // Slots PCIe (carte mère) à contacts dorés
    for (const [z, w] of [[1.3, 3.0], [3.9, 3.0], [-0.4, 1.0]] as const) {
      this.box("motherboard", plastic(0x15181f, 0.55), w, 0.3, 0.26, -1.2, TOP + 0.18, z, 0.02);
      this.box("motherboard", metal(0xc9a94a, 0.35), w * 0.9, 0.16, 0.06, -1.2, TOP + 0.2, z);
    }
    // « Boîtier » n'est pas dessiné sur la carte (pas cohérent) : il reste un composant (liste + fiche) sans géométrie.
  }

  // --- texture procédurale de PCB -------------------------------------------------------------
  private pcbTexture(): Texture {
    const s = 1024;
    const c = document.createElement("canvas");
    c.width = c.height = s;
    const ctx = c.getContext("2d")!;
    ctx.fillStyle = "#0c3a22";
    ctx.fillRect(0, 0, s, s);
    // pistes de cuivre (lignes orthogonales)
    ctx.lineWidth = 1.4;
    for (let i = 0; i < 520; i++) {
      ctx.strokeStyle = Math.random() < 0.5 ? "rgba(26,120,70,0.5)" : "rgba(150,110,40,0.28)";
      const x = Math.random() * s;
      const y = Math.random() * s;
      const len = 40 + Math.random() * 240;
      ctx.beginPath();
      ctx.moveTo(x, y);
      if (Math.random() < 0.5) ctx.lineTo(x + len, y);
      else ctx.lineTo(x, y + len);
      ctx.stroke();
    }
    // pastilles / vias
    for (let i = 0; i < 300; i++) {
      ctx.fillStyle = "rgba(200,170,90,0.35)";
      ctx.beginPath();
      ctx.arc(Math.random() * s, Math.random() * s, 1.6 + Math.random() * 2, 0, Math.PI * 2);
      ctx.fill();
    }
    // sérigraphie blanche
    ctx.strokeStyle = "rgba(220,225,230,0.22)";
    ctx.lineWidth = 2;
    for (let i = 0; i < 26; i++) {
      const x = Math.random() * s;
      const y = Math.random() * s;
      ctx.strokeRect(x, y, 30 + Math.random() * 90, 20 + Math.random() * 60);
    }
    const tex = new CanvasTexture(c);
    tex.colorSpace = SRGBColorSpace;
    tex.wrapS = tex.wrapT = RepeatWrapping;
    tex.anisotropy = 4;
    this.textures.push(tex);
    return tex;
  }

  // --- étiquettes flottantes ------------------------------------------------------------------
  private labelSprite(text: string, opacity = 0.7): Sprite {
    const pad = 22;
    const c = document.createElement("canvas");
    const ctx = c.getContext("2d")!;
    const font = "600 34px system-ui, Segoe UI, sans-serif";
    ctx.font = font;
    const w = Math.ceil(ctx.measureText(text).width) + pad * 2;
    const h = 60;
    c.width = w;
    c.height = h;
    ctx.font = font;
    ctx.fillStyle = "rgba(16,20,28,0.9)";
    roundRect(ctx, 1, 1, w - 2, h - 2, 13);
    ctx.fill();
    ctx.strokeStyle = "rgba(104,135,250,0.6)";
    ctx.lineWidth = 2;
    roundRect(ctx, 1, 1, w - 2, h - 2, 13);
    ctx.stroke();
    ctx.fillStyle = "#eef1f6";
    ctx.textBaseline = "middle";
    ctx.fillText(text, pad, h / 2 + 1);

    const tex = new CanvasTexture(c);
    tex.colorSpace = SRGBColorSpace;
    tex.anisotropy = 4;
    this.textures.push(tex);
    const sprite = new Sprite(new SpriteMaterial({ map: tex, transparent: true, depthTest: false, opacity }));
    const scale = 0.0105;
    sprite.scale.set(w * scale, h * scale, 1);
    sprite.renderOrder = 10;
    return sprite;
  }

  private addLabel(comp: string, text: string): void {
    const node = this.nodes.get(comp);
    if (!node) return;
    const sprite = this.labelSprite(text);
    const a = labelAnchor(PARTS.find((p) => p.comp === comp)!);
    sprite.position.set(a[0], a[1], a[2]);
    this.board.add(sprite);
    node.sprite = sprite;
    node.base = { x: sprite.scale.x, y: sprite.scale.y };
  }

  // --- interaction ----------------------------------------------------------------------------
  private move = (e: PointerEvent): void => {
    const r = this.renderer.domElement.getBoundingClientRect();
    this.pointer.set(((e.clientX - r.left) / r.width) * 2 - 1, -((e.clientY - r.top) / r.height) * 2 + 1);
  };

  private leave = (): void => {
    this.pointer.set(-2, -2);
    this.setHover(null);
  };

  private click = (): void => {
    if (this.hover) {
      this.selected = this.hover;
      this.applyEmissive();
      this.onPick(this.hover);
    }
  };

  private pick(): string | null {
    this.ray.setFromCamera(this.pointer, this.camera);
    const hits = this.ray.intersectObjects(this.board.children, true);
    for (const h of hits) {
      const comp = (h.object as Object3D).userData.comp as string | undefined;
      if (comp) return comp;
    }
    return null;
  }

  private setHover(comp: string | null): void {
    if (comp === this.hover) return;
    this.hover = comp;
    this.renderer.domElement.classList.toggle("picking", !!comp);
    this.applyEmissive();
    this.onHover(comp);
  }

  applyEmissive(): void {
    for (const [comp, node] of this.nodes) {
      const on = comp === this.hover || comp === this.selected;
      for (const m of node.meshes) m.material.emissive.setHex(on ? HIGHLIGHT : 0x000000);
      if (node.sprite && node.base) {
        const k = on ? 1.16 : 1;
        node.sprite.scale.set(node.base.x * k, node.base.y * k, 1);
        (node.sprite.material as SpriteMaterial).opacity = on ? 1 : 0.68;
      }
    }
  }

  highlight(comp: string | null): void {
    this.setHover(comp);
  }

  select(comp: string | null): void {
    this.selected = comp;
    this.applyEmissive();
  }

  // --- caméra / rendu -------------------------------------------------------------------------
  setMode(mode: Mode): void {
    if (mode === "3d") {
      this.camera = this.persp;
      this.controls.enabled = true;
      // Éclairage de volume (contraste, reflets)
      this.renderer.toneMappingExposure = 1.05;
      this.key.intensity = 2.1;
      this.ambient.intensity = 0.35;
      this.scene.environmentIntensity = 1;
    } else {
      this.camera = this.ortho;
      this.controls.enabled = false;
      this.ortho.position.set(0, 18, 0.001);
      this.ortho.lookAt(0, 0, 0);
      // Vue de dessus « à plat » : on baisse la lumière directe et les reflets (sinon surexposition
      // des dissipateurs clairs vus de face) et on compense à l'ambiante → rendu lisible, fidèle.
      this.renderer.toneMappingExposure = 0.82;
      this.key.intensity = 0.7;
      this.ambient.intensity = 1.15;
      this.scene.environmentIntensity = 0.35;
    }
    this.resize();
  }

  private resize(): void {
    const canvas = this.renderer.domElement;
    const w = Math.max(canvas.clientWidth, 1);
    const h = Math.max(canvas.clientHeight, 1);
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    this.renderer.setSize(w, h, false);
    this.persp.aspect = w / h;
    this.persp.updateProjectionMatrix();
    const halfH = BOARD.z + 1.2;
    const halfW = halfH * (w / h);
    Object.assign(this.ortho, { left: -halfW, right: halfW, top: halfH, bottom: -halfH });
    this.ortho.updateProjectionMatrix();
  }

  private animate = (): void => {
    this.frame = requestAnimationFrame(this.animate);
    if (this.pointer.x > -1.5) this.setHover(this.pick());
    if (this.controls.enabled) this.controls.update();
    this.renderer.render(this.scene, this.camera);
  };

  dispose(): void {
    cancelAnimationFrame(this.frame);
    this.ro.disconnect();
    this.controls.dispose();
    const canvas = this.renderer.domElement;
    canvas.removeEventListener("pointermove", this.move);
    canvas.removeEventListener("pointerleave", this.leave);
    canvas.removeEventListener("click", this.click);
    for (const t of this.textures) t.dispose();
    this.scene.traverse((o) => {
      const m = o as Mesh;
      if (m.geometry) m.geometry.dispose();
      const mat = (m as unknown as { material?: MeshStandardMaterial | SpriteMaterial }).material;
      if (mat) mat.dispose();
    });
    this.scene.environment?.dispose();
    this.pmrem.dispose();
    this.renderer.dispose();
  }
}

function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number): void {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}
