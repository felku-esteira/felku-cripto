// Chave reserva e embrulho YTRK v1 (docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md, seção 8.2). Implementação TypeScript usada pelo produto,
// sem dependências; primitivas HKDF e AES-GCM injetadas (primitivasWebCrypto, no fim do arquivo).
// A conferência de 3 bytes detecta erros de digitação; a aceitação de uma chave exige sempre que o embrulho abra (tag do GCM).

export const ALFABETO = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // sem 0, O, 1 e I
export const TAM_S = 17;
export const TAM_CONFERENCIA = 3;
export const SIMBOLOS = 32; // (17 + 3) * 8 / 5
export const GRUPOS = 8;
export const POR_GRUPO = 4;
export const TAM_EMBRULHO = 84;
export const TAM_CABECALHO_EMBRULHO = 36;
export const MAGIA_YTRK = [0x59, 0x54, 0x52, 0x4b] as const; // "YTRK"
export const VERSAO_YTRK = 1;
export const ALGORITMO_YTRK = 1; // HKDF-SHA256 + AES-256-GCM
export const PREFIXO_CONFERENCIA = "ytem/rec/v1/checksum";
export const SAL = "ytem/cripto/v1";
export const INFO_KEK = "ytem/v1/recuperacao/kek";

const utf8 = (s: string): Uint8Array => {
  const r: number[] = [];
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    if (c < 0x80) r.push(c);
    else if (c < 0x800) r.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) r.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else r.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return Uint8Array.from(r);
};
export const juntar = (...partes: readonly Uint8Array[]): Uint8Array => {
  const r = new Uint8Array(partes.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of partes) { r.set(p, o); o += p.length; }
  return r;
};
export const paraHexa = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export function deHexa(h: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(h)) throw new Error("hexa inválido");
  return Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
}
// Comparação em tempo constante.
export function iguais(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return d === 0;
}

// ---- SHA-256 (FIPS 180-4), sem tabelas indexadas por dados secretos ------------------------------------------------------------
const K = Uint32Array.from([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const rotr = (x: number, n: number): number => (x >>> n) | (x << (32 - n));
export function sha256(dados: Uint8Array): Uint8Array {
  const tam = dados.length;
  const total = Math.ceil((tam + 9) / 64) * 64;
  const m = new Uint8Array(total);
  m.set(dados);
  m[tam] = 0x80;
  const bits = tam * 8;
  const v = new DataView(m.buffer);
  v.setUint32(total - 8, Math.floor(bits / 2 ** 32));
  v.setUint32(total - 4, bits >>> 0);
  const h = Uint32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  for (let o = 0; o < total; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = v.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15] ?? 0, b = w[i - 2] ?? 0;
      const s0 = rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3);
      const s1 = rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10);
      w[i] = ((w[i - 16] ?? 0) + s0 + (w[i - 7] ?? 0) + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = [h[0] ?? 0, h[1] ?? 0, h[2] ?? 0, h[3] ?? 0, h[4] ?? 0, h[5] ?? 0, h[6] ?? 0, h[7] ?? 0];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + (K[i] ?? 0) + (w[i] ?? 0)) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    const soma = [a, b, c, d, e, f, g, hh];
    for (let i = 0; i < 8; i++) h[i] = ((h[i] ?? 0) + (soma[i] ?? 0)) >>> 0;
  }
  const r = new Uint8Array(32);
  const rv = new DataView(r.buffer);
  for (let i = 0; i < 8; i++) rv.setUint32(i * 4, h[i] ?? 0);
  return r;
}

// ---- representação textual da chave ---------------------------------------------------------------------------------------------
export const conferencia = (s: Uint8Array): Uint8Array => sha256(juntar(utf8(PREFIXO_CONFERENCIA), s)).subarray(0, TAM_CONFERENCIA);

// 20 bytes -> 32 símbolos de 5 bits, do bit mais significativo para o menos significativo.
export function paraSimbolos(bytes: Uint8Array): string {
  if (bytes.length !== TAM_S + TAM_CONFERENCIA) throw new Error("tamanho");
  let acc = 0, nbits = 0, r = "";
  for (const b of bytes) {
    acc = (acc << 8) | b; nbits += 8;
    while (nbits >= 5) { nbits -= 5; r += ALFABETO[(acc >> nbits) & 31] ?? ""; }
    acc &= (1 << nbits) - 1;
  }
  return r;
}
// 32 símbolos -> 20 bytes; símbolo fora do alfabeto: null.
export function deSimbolos(simbolos: string): Uint8Array | null {
  if (simbolos.length !== SIMBOLOS) return null;
  const r = new Uint8Array(TAM_S + TAM_CONFERENCIA);
  let acc = 0, nbits = 0, k = 0;
  for (const ch of simbolos) {
    const v = ALFABETO.indexOf(ch);
    if (v < 0) return null;
    acc = (acc << 5) | v; nbits += 5;
    if (nbits >= 8) { nbits -= 8; r[k++] = (acc >> nbits) & 255; }
    acc &= (1 << nbits) - 1;
  }
  return r;
}

// S aceitável: 17 bytes, não todos iguais (com gerador correto, a probabilidade de 17 bytes iguais é 2^-128).
export function sAceitavel(s: Uint8Array): boolean {
  return s.length === TAM_S && s.some((b) => b !== s[0]);
}
// S vem do gerador injetado (crypto.getRandomValues, SecRandomCopyBytes, SecureRandom). Duas amostras inaceitáveis seguidas: erro.
export function gerarS(aleatorio: (n: number) => Uint8Array): Uint8Array {
  for (let t = 0; t < 2; t++) {
    const s = aleatorio(TAM_S);
    if (sAceitavel(s)) return Uint8Array.from(s);
  }
  throw new Error("[ytem:cofre_falha] gerador");
}

// Qualquer S de 17 bytes tem representação textual; a recusa de S com bytes iguais ocorre em gerarS e em embrulhar.
export const simbolosDaChave = (s: Uint8Array): string => {
  if (s.length !== TAM_S) throw new Error("[ytem:cofre_falha] S inválido");
  return paraSimbolos(juntar(s, conferencia(s)));
};
export const gruposDe = (simbolos: string): string[] => Array.from({ length: GRUPOS }, (_, i) => simbolos.slice(i * POR_GRUPO, (i + 1) * POR_GRUPO));
export const formatarChave = (simbolos: string): string => gruposDe(simbolos).join("-");
export const textoDaChave = (s: Uint8Array): string => formatarChave(simbolosDaChave(s));
export const grupoDe = (posicao: number): number => Math.floor(posicao / POR_GRUPO) + 1;

// Verdadeiro se os 3 bytes de conferência correspondem a S.
export function conferenciaFecha(simbolos: string): boolean {
  const b = deSimbolos(simbolos);
  return !!b && iguais(conferencia(b.subarray(0, TAM_S)), b.subarray(TAM_S));
}
export function sDosSimbolos(simbolos: string): Uint8Array | null {
  const b = deSimbolos(simbolos);
  return b && conferenciaFecha(simbolos) ? b.slice(0, TAM_S) : null;
}

// ---- leitura da chave digitada ----------------------------------------------------------------------------------------------------
export type ErroDeLeitura =
  | { codigo: "chave_caractere"; grupo: number }
  | { codigo: "chave_tamanho"; faltam: number; sobram: number }
  | { codigo: "chave_digitacao" };
export type Candidato = { simbolos: string; grupoConsertado: number | null };
export type Leitura = { ok: true; candidatos: Candidato[] } | ({ ok: false } & ErroDeLeitura);

// Maiúsculas; remove espaços, quebras de linha, '-', '.', ',', ';' e U+2010 a U+2015. Nenhum outro caractere é convertido.
export const limparDigitado = (texto: string): string => texto.toUpperCase().replace(/[\s\-.,;‐-―]/g, "");

// Verifica apenas alfabeto e tamanho, sem a conferência.
export function lerForma(texto: string): { ok: true; simbolos: string } | ({ ok: false } & Exclude<ErroDeLeitura, { codigo: "chave_digitacao" }>) {
  const s = limparDigitado(texto);
  for (let i = 0; i < s.length; i++) if (!ALFABETO.includes(s[i] ?? "")) return { ok: false, codigo: "chave_caractere", grupo: grupoDe(i) };
  if (s.length !== SIMBOLOS) return { ok: false, codigo: "chave_tamanho", faltam: Math.max(0, SIMBOLOS - s.length), sobram: Math.max(0, s.length - SIMBOLOS) };
  return { ok: true, simbolos: s };
}

// Correção quando a conferência falha: 992 substituições de um símbolo (32 posições x 31) e até 31 trocas de símbolos vizinhos.
// Devolve apenas os candidatos cuja conferência corresponde. A aceitação exige que exatamente um candidato abra o embrulho.
export function candidatosDeConserto(simbolos: string): Candidato[] {
  const vistos = new Set<string>();
  const r: Candidato[] = [];
  const tentar = (c: string, grupo: number) => {
    if (c === simbolos || vistos.has(c)) return;
    vistos.add(c);
    if (conferenciaFecha(c)) r.push({ simbolos: c, grupoConsertado: grupo });
  };
  for (let i = 0; i < SIMBOLOS; i++) {
    for (const ch of ALFABETO) {
      if (ch === simbolos[i]) continue;
      tentar(simbolos.slice(0, i) + ch + simbolos.slice(i + 1), grupoDe(i));
    }
  }
  for (let i = 0; i < SIMBOLOS - 1; i++) {
    const a = simbolos[i] ?? "", b = simbolos[i + 1] ?? "";
    if (a === b) continue;
    tentar(simbolos.slice(0, i) + b + a + simbolos.slice(i + 2), grupoDe(i));
  }
  return r;
}

export function lerChave(texto: string): Leitura {
  const f = lerForma(texto);
  if (!f.ok) return f;
  if (conferenciaFecha(f.simbolos)) return { ok: true, candidatos: [{ simbolos: f.simbolos, grupoConsertado: null }] };
  const c = candidatosDeConserto(f.simbolos);
  return c.length > 0 ? { ok: true, candidatos: c } : { ok: false, codigo: "chave_digitacao" };
}

// ---- embrulho YTRK v1 -------------------------------------------------------------------------------------------------------------
// bytes 0-3 magia, 4 versão, 5 algoritmo, 6-7 reservado (zero), 8-23 id_chave, 24-35 nonce, 36-83 mestra cifrada (32 + tag 16).
export function uuidParaBytes(uuid: string): Uint8Array {
  const h = uuid.toLowerCase();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(h)) throw new Error("[ytem:cofre_falha] user_id");
  return deHexa(h.replace(/-/g, ""));
}
export function cabecalhoDoEmbrulho(idChave: Uint8Array, nonce: Uint8Array): Uint8Array {
  if (idChave.length !== 16 || nonce.length !== 12) throw new Error("tamanho");
  return juntar(Uint8Array.from(MAGIA_YTRK), Uint8Array.from([VERSAO_YTRK, ALGORITMO_YTRK, 0, 0]), idChave, nonce);
}
export const infoDaKek = (userId: Uint8Array, idChave: Uint8Array): Uint8Array => juntar(utf8(INFO_KEK), Uint8Array.from([0]), userId, idChave);
export const aadDoEmbrulho = (cabecalho: Uint8Array, userId: Uint8Array): Uint8Array => juntar(cabecalho.subarray(0, TAM_CABECALHO_EMBRULHO), userId);
export const bytesDoSal = (): Uint8Array => utf8(SAL);

export type EmbrulhoLido = { idChave: Uint8Array; nonce: Uint8Array; cabecalho: Uint8Array; trancada: Uint8Array };
// Valida o formato sem decifrar. Erros: corrompido (tamanho ou reservado), magia, versao (versão ou algoritmo).
export function lerEmbrulho(b: Uint8Array): EmbrulhoLido {
  if (b.length !== TAM_EMBRULHO) throw new Error("[ytem:corrompido] tamanho do embrulho");
  if (!MAGIA_YTRK.every((x, i) => b[i] === x)) throw new Error("[ytem:magia]");
  if (b[4] !== VERSAO_YTRK || b[5] !== ALGORITMO_YTRK) throw new Error("[ytem:versao]");
  if (b[6] !== 0 || b[7] !== 0) throw new Error("[ytem:corrompido] reservado");
  return { idChave: b.slice(8, 24), nonce: b.slice(24, 36), cabecalho: b.slice(0, 36), trancada: b.slice(36) };
}

// Primitivas injetadas (por exemplo, primitivasWebCrypto).
export type Primitivas = {
  hkdf(ikm: Uint8Array, sal: Uint8Array, info: Uint8Array, tamanho: number): Promise<Uint8Array>;
  selar(chave: Uint8Array, nonce: Uint8Array, aad: Uint8Array, texto: Uint8Array): Promise<Uint8Array>; // texto cifrado || tag
  abrir(chave: Uint8Array, nonce: Uint8Array, aad: Uint8Array, cifradoComTag: Uint8Array): Promise<Uint8Array>; // lança se a tag não fecha
};

export const kek = (p: Primitivas, s: Uint8Array, userId: Uint8Array, idChave: Uint8Array): Promise<Uint8Array> => p.hkdf(s, bytesDoSal(), infoDaKek(userId, idChave), 32);

export async function embrulhar(p: Primitivas, a: { mestra: Uint8Array; s: Uint8Array; idChave: Uint8Array; nonce: Uint8Array; userId: string }): Promise<Uint8Array> {
  if (a.mestra.length !== 32) throw new Error("[ytem:cofre_falha] mestra");
  if (!sAceitavel(a.s)) throw new Error("[ytem:cofre_falha] S inválido");
  const uid = uuidParaBytes(a.userId);
  const cab = cabecalhoDoEmbrulho(a.idChave, a.nonce);
  const trancada = await p.selar(await kek(p, a.s, uid, a.idChave), a.nonce, aadDoEmbrulho(cab, uid), a.mestra);
  return juntar(cab, trancada);
}

// Abre com S. Falha de tag (S, user_id ou bytes incorretos): chave_errada.
export async function abrirEmbrulho(p: Primitivas, a: { embrulho: Uint8Array; s: Uint8Array; userId: string }): Promise<Uint8Array> {
  const e = lerEmbrulho(a.embrulho);
  const uid = uuidParaBytes(a.userId);
  try {
    const m = await p.abrir(await kek(p, a.s, uid, e.idChave), e.nonce, aadDoEmbrulho(e.cabecalho, uid), e.trancada);
    if (m.length !== 32) throw new Error("tamanho");
    return m;
  } catch {
    throw new Error("[ytem:chave_errada]");
  }
}

// Gera S, id_chave e nonce com o gerador injetado e produz o embrulho.
export async function criarChaveReserva(p: Primitivas, aleatorio: (n: number) => Uint8Array, mestra: Uint8Array, userId: string): Promise<{ s: Uint8Array; idChave: Uint8Array; embrulho: Uint8Array; texto: string }> {
  const s = gerarS(aleatorio);
  const idChave = Uint8Array.from(aleatorio(16));
  const nonce = Uint8Array.from(aleatorio(12));
  const embrulho = await embrulhar(p, { mestra, s, idChave, nonce, userId });
  return { s, idChave, embrulho, texto: textoDaChave(s) };
}


// ---- primitivas sobre WebCrypto (HKDF-SHA256, AES-256-GCM) ----------------------------------------------------------------------

type ChaveWeb = unknown;
export type SubtleMinimo = {
  importKey(formato: "raw", dados: Uint8Array, algoritmo: string | { name: string }, extraivel: boolean, usos: string[]): Promise<ChaveWeb>;
  deriveBits(algoritmo: { name: "HKDF"; hash: "SHA-256"; salt: Uint8Array; info: Uint8Array }, chave: ChaveWeb, bits: number): Promise<ArrayBuffer>;
  encrypt(algoritmo: { name: "AES-GCM"; iv: Uint8Array; additionalData: Uint8Array; tagLength: 128 }, chave: ChaveWeb, dados: Uint8Array): Promise<ArrayBuffer>;
  decrypt(algoritmo: { name: "AES-GCM"; iv: Uint8Array; additionalData: Uint8Array; tagLength: 128 }, chave: ChaveWeb, dados: Uint8Array): Promise<ArrayBuffer>;
};

export function primitivasWebCrypto(subtle: SubtleMinimo): Primitivas {
  const gcm = (iv: Uint8Array, aad: Uint8Array) => ({ name: "AES-GCM" as const, iv, additionalData: aad, tagLength: 128 as const });
  return {
    async hkdf(ikm, sal, info, tamanho) {
      const base = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
      return new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: sal, info }, base, tamanho * 8));
    },
    async selar(chave, nonce, aad, texto) {
      const k = await subtle.importKey("raw", chave, { name: "AES-GCM" }, false, ["encrypt"]);
      return new Uint8Array(await subtle.encrypt(gcm(nonce, aad), k, texto));
    },
    async abrir(chave, nonce, aad, cifrado) {
      const k = await subtle.importKey("raw", chave, { name: "AES-GCM" }, false, ["decrypt"]);
      return new Uint8Array(await subtle.decrypt(gcm(nonce, aad), k, cifrado));
    },
  };
}
