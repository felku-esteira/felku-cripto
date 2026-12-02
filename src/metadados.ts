// Metadados YTMD v1 (docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md, seção 6.2). Implementação TypeScript usada pelo produto; primitivas injetadas
// (primitivasWebCrypto, no fim do arquivo).
//
// bloco = "YTMD" (4) || versão 01 (1) || reservado 00 (1) || key_id u32 (4) || nonce (12) || texto cifrado || tag (16)
// chave = HKDF-SHA256(mestra, sal "ytem/cripto/v1", info "ytem/v1/metadados/<key_id>", 32)
// AAD   = bytes 0-9 || "ytem/v1/metadados"
// claro = JSON UTF-8 preenchido com espaços até múltiplo de 256 bytes (256 a 4096).
// Erros: mensagem com "[ytem:<código>]", sem conteúdo.
import { paraHexa, sha256 } from "./chave-reserva";

export const MAGIA_YTMD = [0x59, 0x54, 0x4d, 0x44] as const; // "YTMD"
export const VERSAO_YTMD = 1;
export const USO_METADADOS = "metadados"; // info do HKDF: ytem/v1/metadados/<key_id>
export const ROTULO_METADADOS = "ytem/v1/metadados"; // rótulo na AAD
export const TAM_PREFIXO_YTMD = 10;
export const TAM_NONCE_YTMD = 12;
export const TAG_YTMD = 16;
export const DEGRAU_YTMD = 256;
export const TAM_MIN_YTMD = TAM_PREFIXO_YTMD + TAM_NONCE_YTMD + DEGRAU_YTMD + TAG_YTMD; // 294
export const TAM_MAX_CLARO_YTMD = 4096;

const erro = (codigo: string, msg: string): Error => new Error(`${msg} [ytem:${codigo}]`);

// ---- bytes ------------------------------------------------------------------------------------------------------------------------
export function utf8(s: string): Uint8Array {
  const r: number[] = [];
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    if (c >= 0xd800 && c <= 0xdfff) { r.push(0xef, 0xbf, 0xbd); continue; } // metade de par substituto: U+FFFD
    if (c < 0x80) r.push(c);
    else if (c < 0x800) r.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) r.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else r.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return Uint8Array.from(r);
}
export function deUtf8(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length;) {
    const x = b[i] as number;
    const n = x < 0x80 ? 1 : x >= 0xf0 ? 4 : x >= 0xe0 ? 3 : x >= 0xc0 ? 2 : 0;
    if (n === 0 || i + n > b.length) throw erro("corrompido", "Metadados ilegíveis.");
    let c = n === 1 ? x : x & (0xff >> (n + 1));
    for (let k = 1; k < n; k++) {
      const y = b[i + k] as number;
      if ((y & 0xc0) !== 0x80) throw erro("corrompido", "Metadados ilegíveis.");
      c = (c << 6) | (y & 63);
    }
    s += String.fromCodePoint(c);
    i += n;
  }
  return s;
}
const juntar = (...p: readonly Uint8Array[]): Uint8Array => {
  const r = new Uint8Array(p.reduce((a, x) => a + x.length, 0));
  let o = 0;
  for (const x of p) { r.set(x, o); o += x.length; }
  return r;
};
const u32 = (n: number): Uint8Array => Uint8Array.from([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const lerU32 = (b: Uint8Array, i: number): number => (((b[i] as number) << 24) >>> 0) + ((b[i + 1] as number) << 16) + ((b[i + 2] as number) << 8) + (b[i + 3] as number);

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
export function paraBase64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = ((b[i] as number) << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    s += B64.charAt((n >> 18) & 63) + B64.charAt((n >> 12) & 63) + (i + 1 < b.length ? B64.charAt((n >> 6) & 63) : "=") + (i + 2 < b.length ? B64.charAt(n & 63) : "=");
  }
  return s;
}
export function deBase64(s: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) throw erro("corrompido", "Base64 inválido.");
  const r: number[] = [];
  for (let i = 0; i < s.length; i += 4) {
    const v = [0, 1, 2, 3].map((k) => (s[i + k] === "=" ? 0 : B64.indexOf(s[i + k] as string)));
    const n = ((v[0] as number) << 18) | ((v[1] as number) << 12) | ((v[2] as number) << 6) | (v[3] as number);
    r.push((n >> 16) & 255);
    if (s[i + 2] !== "=") r.push((n >> 8) & 255);
    if (s[i + 3] !== "=") r.push(n & 255);
  }
  return Uint8Array.from(r);
}

// ---- texto claro --------------------------------------------------------------------------------------------------------------------
// Preenche com espaços até o próximo múltiplo de 256 bytes, com mínimo de 256.
export function preencher(json: string): string {
  const n = utf8(json).length;
  if (n > TAM_MAX_CLARO_YTMD) throw erro("corrompido", "Metadados grandes demais.");
  const alvo = Math.max(DEGRAU_YTMD, Math.ceil(n / DEGRAU_YTMD) * DEGRAU_YTMD);
  return json + " ".repeat(alvo - n);
}
export function cabDoCabecalho(cabecalhoBase64: string): string {
  const b = deBase64(cabecalhoBase64);
  if (b.length !== 80 && b.length !== 100) throw erro("cabecalho_curto", "Cabeçalho do objeto fora do formato.");
  return paraHexa(sha256(b));
}

// ---- layout ---------------------------------------------------------------------------------------------------------------------
export const ehYtmd = (b: Uint8Array): boolean => b.length >= 4 && MAGIA_YTMD.every((x, i) => b[i] === x);
export const prefixoYtmd = (keyId: number): Uint8Array => juntar(Uint8Array.from([...MAGIA_YTMD, VERSAO_YTMD, 0]), u32(keyId));
export const aadYtmd = (prefixo: Uint8Array): Uint8Array => juntar(prefixo.subarray(0, TAM_PREFIXO_YTMD), utf8(ROTULO_METADADOS));
export const infoYtmd = (keyId: number): Uint8Array => utf8(`ytem/v1/${USO_METADADOS}/${keyId}`);
// Tamanho válido de bloco: prefixo + nonce + claro em múltiplos de 256 (256 a 4096) + tag.
export const tamanhoYtmdValido = (n: number): boolean => {
  const claro = n - TAM_PREFIXO_YTMD - TAM_NONCE_YTMD - TAG_YTMD;
  return Number.isInteger(n) && claro >= DEGRAU_YTMD && claro <= TAM_MAX_CLARO_YTMD && claro % DEGRAU_YTMD === 0;
};
// Valida o formato sem decifrar. A ordem das verificações define o código de erro.
export function lerYtmd(b: Uint8Array): { keyId: number; prefixo: Uint8Array; nonce: Uint8Array; corpo: Uint8Array } {
  if (b.length < 4 || !ehYtmd(b)) throw erro("magia", "Não é um bloco de metadados YTMD.");
  if (b.length < TAM_PREFIXO_YTMD + TAM_NONCE_YTMD + TAG_YTMD) throw erro("truncado", "Bloco de metadados curto.");
  if (b[4] !== VERSAO_YTMD) throw erro("versao", "Versão dos metadados desconhecida.");
  if (b[5] !== 0) throw erro("corrompido", "Reservado diferente de zero.");
  const keyId = lerU32(b, 6);
  if (keyId < 1) throw erro("corrompido", "key_id inválido.");
  return { keyId, prefixo: b.subarray(0, TAM_PREFIXO_YTMD), nonce: b.subarray(TAM_PREFIXO_YTMD, TAM_PREFIXO_YTMD + TAM_NONCE_YTMD), corpo: b.subarray(TAM_PREFIXO_YTMD + TAM_NONCE_YTMD) };
}

// ---- cifrar e decifrar -------------------------------------------------------------------------------------------------------------
export type PrimitivasYtmd = {
  hkdf(mestra: Uint8Array, info: Uint8Array): Promise<Uint8Array>; // sal "ytem/cripto/v1", 32 bytes
  gcmCifrar(chave: Uint8Array, nonce: Uint8Array, aad: Uint8Array, claro: Uint8Array): Promise<Uint8Array>; // texto cifrado || tag
  gcmDecifrar(chave: Uint8Array, nonce: Uint8Array, aad: Uint8Array, cifradoETag: Uint8Array): Promise<Uint8Array>; // lança se a tag não fecha
  aleatorio(n: number): Uint8Array; // gerador criptograficamente seguro
};
// `nonce` é fixado apenas em vetores; sem ele, 12 bytes novos de `aleatorio`.
export async function cifrarYtmd(p: PrimitivasYtmd, mestra: Uint8Array, jsonPreenchido: string, keyId = 1, nonce?: Uint8Array): Promise<Uint8Array> {
  const claro = utf8(jsonPreenchido);
  if (claro.length % DEGRAU_YTMD !== 0 || claro.length < DEGRAU_YTMD || claro.length > TAM_MAX_CLARO_YTMD) throw erro("corrompido", "Metadados sem o preenchimento.");
  const n = nonce ?? p.aleatorio(TAM_NONCE_YTMD);
  if (n.length !== TAM_NONCE_YTMD) throw erro("corrompido", "Nonce fora do tamanho.");
  const prefixo = prefixoYtmd(keyId);
  const chave = await p.hkdf(mestra, infoYtmd(keyId));
  return juntar(prefixo, n, await p.gcmCifrar(chave, n, aadYtmd(prefixo), claro));
}
export async function decifrarYtmd(p: PrimitivasYtmd, mestra: Uint8Array, b: Uint8Array): Promise<string> {
  const l = lerYtmd(b);
  const chave = await p.hkdf(mestra, infoYtmd(l.keyId));
  let claro: Uint8Array;
  try {
    claro = await p.gcmDecifrar(chave, l.nonce, aadYtmd(l.prefixo), l.corpo);
  } catch {
    throw erro("corrompido", "Os metadados não abrem com esta chave.");
  }
  return deUtf8(claro);
}

// Vínculo entre metadados e objeto: `cab` = SHA-256 do cabeçalho YTEC (80 ou 100 bytes). "diverge" quando não corresponde ao cabeçalho recebido;
// "sem_amarra" quando a meta não tem `cab` (meta v1).
export function amarraDaMeta(cab: string | null | undefined, cabecalhoBase64: string): "confere" | "diverge" | "sem_amarra" {
  if (!cab) return "sem_amarra";
  try { return cabDoCabecalho(cabecalhoBase64) === cab ? "confere" : "diverge"; } catch { return "diverge"; }
}

// ---- primitivas sobre WebCrypto (HKDF-SHA256, AES-256-GCM) ----------------------------------------------------------------------
type Subtle = {
  importKey(f: "raw", k: Uint8Array, alg: unknown, extraivel: boolean, usos: string[]): Promise<unknown>;
  deriveBits(alg: unknown, k: unknown, bits: number): Promise<ArrayBuffer>;
  encrypt(alg: unknown, k: unknown, d: Uint8Array): Promise<ArrayBuffer>;
  decrypt(alg: unknown, k: unknown, d: Uint8Array): Promise<ArrayBuffer>;
};
type CryptoWeb = { subtle?: Subtle; getRandomValues?(a: Uint8Array): Uint8Array };

const SAL = Uint8Array.from([..."ytem/cripto/v1"].map((c) => c.charCodeAt(0)));

export function primitivasWebCrypto(c: CryptoWeb | undefined = (globalThis as unknown as { crypto?: CryptoWeb }).crypto): PrimitivasYtmd {
  const s = c?.subtle;
  const g = c?.getRandomValues;
  if (!s || typeof g !== "function") throw new Error("Web Crypto ausente neste ambiente");
  return {
    hkdf: async (mestra, info) => {
      const k = await s.importKey("raw", mestra, "HKDF", false, ["deriveBits"]);
      return new Uint8Array(await s.deriveBits({ name: "HKDF", hash: "SHA-256", salt: SAL, info }, k, 256));
    },
    gcmCifrar: async (chave, nonce, aad, claro) => {
      const k = await s.importKey("raw", chave, { name: "AES-GCM" }, false, ["encrypt"]);
      return new Uint8Array(await s.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, k, claro));
    },
    gcmDecifrar: async (chave, nonce, aad, cifradoETag) => {
      const k = await s.importKey("raw", chave, { name: "AES-GCM" }, false, ["decrypt"]);
      return new Uint8Array(await s.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, k, cifradoETag));
    },
    aleatorio: (n) => g.call(c, new Uint8Array(n)),
  };
}

