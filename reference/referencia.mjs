// Implementação de referência dos formatos de docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md, apenas com node:crypto e sem dependência de src/.
// Usada pelos testes e por reference/gerar-vetores.mjs. Não é código de produção.
import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";

export const MAGICA = Buffer.from("YTEC", "ascii");
export const VERSAO = 1;
export const TAM_CABECALHO = 80;
export const LOG2_PADRAO = 22; // blocos de 4 MiB
export const LOG2_MIN = 6;
export const LOG2_MAX = 26;
export const TAG = 16;
export const TIPO_ARQUIVO = 0;
export const TIPO_MINIATURA = 1;
const SAL = Buffer.from("ytem/cripto/v1", "utf8");

export const subchave = (mestra, uso, keyId) => Buffer.from(hkdfSync("sha256", mestra, SAL, Buffer.from(`ytem/v1/${uso}/${keyId}`, "utf8"), 32));

const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const gcmCifrar = (chave, nonce, aad, pt) => {
  const c = createCipheriv("aes-256-gcm", chave, nonce);
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(pt), c.final()]);
  return Buffer.concat([ct, c.getAuthTag()]);
};
const gcmDecifrar = (chave, nonce, aad, ctTag) => {
  if (ctTag.length < TAG) throw new Error("curto");
  const d = createDecipheriv("aes-256-gcm", chave, nonce);
  d.setAAD(aad);
  d.setAuthTag(ctTag.subarray(ctTag.length - TAG));
  return Buffer.concat([d.update(ctTag.subarray(0, ctTag.length - TAG)), d.final()]);
};

// YTEC v1 (especificação, seção 5). Cabeçalho de 80 bytes: magia, versão, tipo, log2, reservado, key_id, nonce base, nonce do envelope, envelope (32 + 16).
export function montarCabecalho({ mestra, keyId = 1, chaveArquivo, nonceBase, nonceEnvelope, tipo = TIPO_ARQUIVO, log2 = LOG2_PADRAO }) {
  const prefixo = Buffer.concat([MAGICA, Buffer.from([VERSAO, tipo, log2, 0]), u32(keyId), nonceBase]);
  const env = gcmCifrar(subchave(mestra, "envelope", keyId), nonceEnvelope, prefixo, chaveArquivo);
  return Buffer.concat([prefixo, nonceEnvelope, env]);
}

export function lerCabecalho(buf) {
  if (buf.length < TAM_CABECALHO) throw new Error("cabecalho_curto");
  if (!buf.subarray(0, 4).equals(MAGICA)) throw new Error("magia");
  if (buf[4] !== VERSAO) throw new Error("versao");
  const tipo = buf[5], log2 = buf[6];
  if (tipo > 1) throw new Error("tipo");
  if (log2 < LOG2_MIN || log2 > LOG2_MAX) throw new Error("bloco");
  if (buf[7] !== 0) throw new Error("reservado");
  return { tipo, log2, keyId: buf.readUInt32BE(8), nonceBase: buf.subarray(12, 20), nonceEnvelope: buf.subarray(20, 32), envelope: buf.subarray(32, 80), bruto: buf.subarray(0, TAM_CABECALHO) };
}

export function abrirCabecalho(buf, mestra) {
  const h = lerCabecalho(buf);
  const chaveArquivo = gcmDecifrar(subchave(mestra, "envelope", h.keyId), h.nonceEnvelope, buf.subarray(0, 20), h.envelope);
  return { ...h, chaveArquivo };
}

const nonceDoBloco = (nonceBase, i) => Buffer.concat([nonceBase, u32(i)]);

export function cifrar(plano, { cabecalho, chaveArquivo }) {
  const h = lerCabecalho(cabecalho);
  const tam = 2 ** h.log2;
  const n = Math.max(1, Math.ceil(plano.length / tam));
  const partes = [cabecalho];
  for (let i = 0; i < n; i++) {
    const final = i === n - 1;
    partes.push(gcmCifrar(chaveArquivo, nonceDoBloco(h.nonceBase, i), Buffer.concat([cabecalho, Buffer.from([final ? 1 : 0])]), plano.subarray(i * tam, (i + 1) * tam)));
  }
  return Buffer.concat(partes);
}

// O último bloco é o que termina no fim do objeto; um objeto truncado na fronteira de bloco falha na tag do bloco tratado como final.
export function decifrar(objeto, mestra) {
  const h = abrirCabecalho(objeto, mestra);
  const tam = 2 ** h.log2;
  const cab = objeto.subarray(0, TAM_CABECALHO);
  const saida = [];
  let pos = TAM_CABECALHO, i = 0;
  for (;;) {
    const resta = objeto.length - pos;
    if (resta < TAG) throw new Error("truncado");
    const final = resta <= tam + TAG;
    const fim = final ? objeto.length : pos + tam + TAG;
    saida.push(gcmDecifrar(h.chaveArquivo, nonceDoBloco(h.nonceBase, i), Buffer.concat([cab, Buffer.from([final ? 1 : 0])]), objeto.subarray(pos, fim)));
    if (final) break;
    pos = fim; i++;
  }
  return Buffer.concat(saida);
}

// Intervalo de bytes do bloco i (bloco completo), para leitura parcial por Range.
export const intervaloDoBloco = (i, log2 = LOG2_PADRAO) => ({ inicio: TAM_CABECALHO + i * (2 ** log2 + TAG), tamanho: 2 ** log2 + TAG });

export function cifrarMeta(json, { mestra, keyId = 1, nonce }) {
  const pre = Buffer.concat([Buffer.from([VERSAO]), u32(keyId)]);
  const aad = Buffer.concat([pre, Buffer.from("ytem/v1/meta", "utf8")]);
  return Buffer.concat([pre, nonce, gcmCifrar(subchave(mestra, "meta", keyId), nonce, aad, Buffer.from(json, "utf8"))]);
}
export function decifrarMeta(blob, mestra) {
  if (blob.length < 5 + 12 + TAG || blob[0] !== VERSAO) throw new Error("meta");
  const pre = blob.subarray(0, 5);
  const keyId = blob.readUInt32BE(1);
  const aad = Buffer.concat([pre, Buffer.from("ytem/v1/meta", "utf8")]);
  return gcmDecifrar(subchave(mestra, "meta", keyId), blob.subarray(5, 17), aad, blob.subarray(17)).toString("utf8");
}

export const hashConta = (plano, mestra, keyId = 1) => createHmac("sha256", subchave(mestra, "dedup", keyId)).update(plano).digest("hex");
export const sha256Hex = (b) => createHash("sha256").update(b).digest("hex");

// ---- BIP39: a mestra (256 bits) é a entropia; 24 palavras (especificação, seção 8.1) ----
const lista = (idioma) => readFileSync(new URL(`../vectors/bip39/${idioma === "pt" ? "portuguese" : "english"}.txt`, import.meta.url), "utf8").trim().split("\n");
export function mestraParaPalavras(mestra, idioma = "en") {
  const L = lista(idioma);
  const cs = createHash("sha256").update(mestra).digest()[0];
  const bits = [...mestra, cs].map((b) => b.toString(2).padStart(8, "0")).join("");
  const r = [];
  for (let i = 0; i < 24; i++) r.push(L[parseInt(bits.slice(i * 11, i * 11 + 11), 2)]);
  return r;
}
const semAcento = (s) => s.normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase().trim();
export function palavrasParaMestra(palavras, idioma = "en") {
  const L = lista(idioma).map(semAcento);
  if (palavras.length !== 24) throw new Error("palavras");
  let bits = "";
  for (const p of palavras) {
    const k = L.indexOf(semAcento(p));
    if (k < 0) throw new Error("palavra");
    bits += k.toString(2).padStart(11, "0");
  }
  const bytes = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const mestra = bytes.subarray(0, 32);
  const cs = createHash("sha256").update(mestra).digest()[0];
  if (cs !== bytes[32]) throw new Error("checksum");
  return mestra;
}

export const iguais = (a, b) => a.length === b.length && timingSafeEqual(a, b);

// ---- YTEC v2: selo HPKE (RFC 9180, modo base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM); especificação, seção 9 ----
// Independente de src/selo.ts: node:crypto (diffieHellman, createHmac), sem WebCrypto. Fonte dos vetores da seção `selo`.
import { createPrivateKey, createPublicKey, diffieHellman } from "node:crypto";

export const VERSAO_2 = 2;
export const TAM_CABECALHO_V2 = 100;
const PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI = Buffer.from("302a300506032b656e032100", "hex");
const i2 = (n) => Buffer.from([(n >> 8) & 255, n & 255]);
const hmac = (k, d) => createHmac("sha256", k.length ? k : Buffer.alloc(32)).update(d).digest();
const SUITE_KEM = Buffer.concat([Buffer.from("KEM"), i2(0x20)]);
const SUITE = Buffer.concat([Buffer.from("HPKE"), i2(0x20), i2(1), i2(2)]);
const rext = (suite, sal, rot, ikm) => hmac(sal, Buffer.concat([Buffer.from("HPKE-v1"), suite, Buffer.from(rot), ikm]));
const rexp = (suite, prk, rot, info, L) => hmac(prk, Buffer.concat([i2(L), Buffer.from("HPKE-v1"), suite, Buffer.from(rot), info, Buffer.from([1])])).subarray(0, L);

export const x25519Publica = (sk) => createPublicKey(createPrivateKey({ key: Buffer.concat([PKCS8, sk]), format: "der", type: "pkcs8" })).export({ format: "der", type: "spki" }).subarray(-32);
const x25519Dh = (sk, pk) => diffieHellman({ privateKey: createPrivateKey({ key: Buffer.concat([PKCS8, sk]), format: "der", type: "pkcs8" }), publicKey: createPublicKey({ key: Buffer.concat([SPKI, pk]), format: "der", type: "spki" }) });

export const subchaveSelo = (mestra, keyId) => subchave(mestra, "selo", keyId);
export const parDeSelo = (mestra, keyId) => { const sk = subchaveSelo(mestra, keyId); return { sk, pk: x25519Publica(sk) }; };
export const compromisso = (mestra, userId, keyId, pk) => hmac(subchave(mestra, "ancora", keyId), Buffer.concat([Buffer.from("ytem/v2/selo"), Buffer.from(userId, "utf8"), u32(keyId), pk]));

function hpkeChaves(shared, info) {
  const z = Buffer.alloc(0);
  const ctx = Buffer.concat([Buffer.from([0]), rext(SUITE, z, "psk_id_hash", z), rext(SUITE, z, "info_hash", info)]);
  const segredo = rext(SUITE, shared, "secret", z);
  return { chave: rexp(SUITE, segredo, "key", ctx, 32), nonce: rexp(SUITE, segredo, "base_nonce", ctx, 12) };
}
const compartilhado = (dh, enc, pkR) => rexp(SUITE_KEM, rext(SUITE_KEM, Buffer.alloc(0), "eae_prk", dh), "shared_secret", Buffer.concat([enc, pkR]), 32);

export function hpkeSelar(pkR, info, aad, claro, skE) {
  const enc = x25519Publica(skE);
  const { chave, nonce } = hpkeChaves(compartilhado(x25519Dh(skE, pkR), enc, pkR), info);
  return { enc, cifrado: gcmCifrar(chave, nonce, aad, claro) };
}
export function hpkeAbrir(skR, enc, info, aad, cifrado) {
  const { chave, nonce } = hpkeChaves(compartilhado(x25519Dh(skR, enc), enc, x25519Publica(skR)), info);
  return gcmDecifrar(chave, nonce, aad, cifrado);
}

export function montarCabecalhoV2({ pkSelo, keyId = 1, chaveArquivo, nonceBase, tipo = TIPO_ARQUIVO, log2 = LOG2_PADRAO, skE }) {
  const prefixo = Buffer.concat([MAGICA, Buffer.from([VERSAO_2, tipo, log2, 0]), u32(keyId), nonceBase]);
  const s = hpkeSelar(pkSelo, Buffer.from("ytem/v2/selo/arquivo"), prefixo, chaveArquivo, skE);
  return Buffer.concat([prefixo, s.enc, s.cifrado]);
}
export function abrirCabecalhoV2(buf, skSelo) {
  if (buf.length < 5) throw new Error("cabecalho_curto");
  if (!buf.subarray(0, 4).equals(MAGICA)) throw new Error("magia");
  if (buf[4] !== VERSAO_2) throw new Error("versao");
  if (buf.length < TAM_CABECALHO_V2) throw new Error("cabecalho_curto");
  const log2 = buf[6];
  if (buf[5] > 1 || buf[7] !== 0 || log2 < LOG2_MIN || log2 > LOG2_MAX) throw new Error("bloco");
  const chaveArquivo = hpkeAbrir(skSelo, buf.subarray(20, 52), Buffer.from("ytem/v2/selo/arquivo"), buf.subarray(0, 20), buf.subarray(52, 100));
  return { tipo: buf[5], log2, keyId: buf.readUInt32BE(8), nonceBase: buf.subarray(12, 20), chaveArquivo, bruto: buf.subarray(0, TAM_CABECALHO_V2) };
}
export function cifrarV2(plano, { cabecalho, chaveArquivo }) {
  const log2 = cabecalho[6], tam = 2 ** log2, nonceBase = cabecalho.subarray(12, 20);
  const n = Math.max(1, Math.ceil(plano.length / tam));
  const partes = [cabecalho];
  for (let i = 0; i < n; i++) partes.push(gcmCifrar(chaveArquivo, Buffer.concat([nonceBase, u32(i)]), Buffer.concat([cabecalho, Buffer.from([i === n - 1 ? 1 : 0])]), plano.subarray(i * tam, (i + 1) * tam)));
  return Buffer.concat(partes);
}
export function decifrarV2(objeto, skSelo) {
  const h = abrirCabecalhoV2(objeto, skSelo);
  const tam = 2 ** h.log2;
  const saida = [];
  let pos = TAM_CABECALHO_V2, i = 0;
  for (;;) {
    const resta = objeto.length - pos;
    if (resta < TAG) throw new Error("truncado");
    const final = resta <= tam + TAG;
    const fim = final ? objeto.length : pos + tam + TAG;
    saida.push(gcmDecifrar(h.chaveArquivo, Buffer.concat([h.nonceBase, u32(i)]), Buffer.concat([h.bruto, Buffer.from([final ? 1 : 0])]), objeto.subarray(pos, fim)));
    if (final) break;
    pos = fim; i++;
  }
  return Buffer.concat(saida);
}
export function selarMetaV2(json, { pkSelo, keyId = 1, skE }) {
  const pre = Buffer.concat([Buffer.from([VERSAO_2]), u32(keyId)]);
  const s = hpkeSelar(pkSelo, Buffer.from("ytem/v2/selo/meta"), pre, Buffer.from(json, "utf8"), skE);
  return Buffer.concat([pre, s.enc, s.cifrado]);
}
export function abrirMetaV2(blob, skSelo) {
  if (blob.length < 5 + 32 + TAG || blob[0] !== VERSAO_2) throw new Error("meta");
  return hpkeAbrir(skSelo, blob.subarray(5, 37), Buffer.from("ytem/v2/selo/meta"), blob.subarray(0, 5), blob.subarray(37)).toString("utf8");
}
// hash_sha_conta (v2) = HMAC-SHA256(subchave dedup, "ytem/v2/hc" || SHA-256 do original). Calculado no aparelho, que detém a subchave.
export const hashShaConta = (sha256Original, mestra, keyId = 1) => createHmac("sha256", subchave(mestra, "dedup", keyId)).update(Buffer.concat([Buffer.from("ytem/v2/hc"), sha256Original])).digest();

// ---- chave reserva e embrulho YTRK v1 (especificação, seção 8.2) ----
// Base32 por BigInt, HKDF e AES-GCM do node:crypto: implementação distinta da usada no aplicativo, para detectar ambiguidade na especificação.
export const ALFABETO_RESERVA = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
export const conferenciaReserva = (s) => createHash("sha256").update(Buffer.concat([Buffer.from("ytem/rec/v1/checksum", "utf8"), s])).digest().subarray(0, 3);
export function chaveReserva(s) {
  if (s.length !== 17) throw new Error("S precisa de 17 bytes");
  let n = BigInt("0x" + Buffer.concat([s, conferenciaReserva(s)]).toString("hex"));
  let r = "";
  for (let i = 0; i < 32; i++) { r = ALFABETO_RESERVA[Number(n & 31n)] + r; n >>= 5n; }
  return r.match(/.{4}/g).join("-");
}
export const limparChaveReserva = (texto) => texto.toUpperCase().replace(/[\s\-.,;\u2010-\u2015]/g, "");
export function sDaChaveReserva(texto) {
  const t = limparChaveReserva(texto);
  if (t.length !== 32) throw new Error("chave_tamanho");
  let n = 0n;
  for (const ch of t) { const v = ALFABETO_RESERVA.indexOf(ch); if (v < 0) throw new Error("chave_caractere"); n = (n << 5n) | BigInt(v); }
  const b = Buffer.from(n.toString(16).padStart(40, "0"), "hex");
  const s = b.subarray(0, 17);
  if (!conferenciaReserva(s).equals(b.subarray(17))) throw new Error("chave_digitacao");
  return s;
}
// Correção de digitação (especificação, seção 8.2): quando a conferência falha, candidatos com um símbolo substituído (32 x 31) ou com dois
// símbolos vizinhos trocados (31), mantidos apenas os que passam na conferência. A aceitação exige que exatamente um abra o embrulho.
const conferenciaPassa = (simbolos) => { try { sDaChaveReserva(simbolos); return true; } catch { return false; } };
export function candidatosReserva(simbolos) {
  const vistos = new Set([simbolos]), r = [];
  const tentar = (c, pos) => { if (!vistos.has(c)) { vistos.add(c); if (conferenciaPassa(c)) r.push({ simbolos: c, grupo: Math.floor(pos / 4) + 1 }); } };
  for (let i = 0; i < 32; i++) for (const ch of ALFABETO_RESERVA) if (ch !== simbolos[i]) tentar(simbolos.slice(0, i) + ch + simbolos.slice(i + 1), i);
  for (let i = 0; i < 31; i++) if (simbolos[i] !== simbolos[i + 1]) tentar(simbolos.slice(0, i) + simbolos[i + 1] + simbolos[i] + simbolos.slice(i + 2), i);
  return r;
}
// Leitura completa: caractere fora do alfabeto, tamanho, conferência e, se ela falhar, candidatos de correção.
export function lerChaveReserva(texto) {
  const t = limparChaveReserva(texto);
  for (let i = 0; i < t.length; i++) if (!ALFABETO_RESERVA.includes(t[i])) return { codigo: "chave_caractere", grupo: Math.floor(i / 4) + 1 };
  if (t.length !== 32) return { codigo: "chave_tamanho" };
  if (conferenciaPassa(t)) return { candidatos: [{ simbolos: t, grupo: null }] };
  const c = candidatosReserva(t);
  return c.length ? { candidatos: c } : { codigo: "chave_digitacao" };
}
const uidBytes = (uuid) => Buffer.from(uuid.replace(/-/g, ""), "hex");
export const kekReserva = (s, userId, idChave) =>
  Buffer.from(hkdfSync("sha256", s, SAL, Buffer.concat([Buffer.from("ytem/v1/recuperacao/kek", "utf8"), Buffer.from([0]), uidBytes(userId), idChave]), 32));
export function embrulharReserva({ mestra, s, idChave, nonce, userId }) {
  const cab = Buffer.concat([Buffer.from("YTRK", "ascii"), Buffer.from([1, 1, 0, 0]), idChave, nonce]);
  return Buffer.concat([cab, gcmCifrar(kekReserva(s, userId, idChave), nonce, Buffer.concat([cab, uidBytes(userId)]), mestra)]);
}
export function abrirReserva(embrulho, s, userId) {
  if (embrulho.length !== 84) throw new Error("corrompido");
  if (!embrulho.subarray(0, 4).equals(Buffer.from("YTRK", "ascii"))) throw new Error("magia");
  if (embrulho[4] !== 1 || embrulho[5] !== 1) throw new Error("versao");
  if (embrulho[6] !== 0 || embrulho[7] !== 0) throw new Error("corrompido");
  const idChave = embrulho.subarray(8, 24), nonce = embrulho.subarray(24, 36);
  try {
    return gcmDecifrar(kekReserva(s, userId, idChave), nonce, Buffer.concat([embrulho.subarray(0, 36), uidBytes(userId)]), embrulho.subarray(36));
  } catch {
    throw new Error("chave_errada");
  }
}

// ---- metadados YTMD v1 (especificação, seção 6.2) ----
// "YTMD" | 01 | 00 | key_id u32 | nonce (12) | cifrado | tag (16). Subchave "metadados"; AAD = bytes 0-9 || "ytem/v1/metadados".
export const MAGIA_YTMD = Buffer.from("YTMD", "ascii");
export const ROTULO_METADADOS = "ytem/v1/metadados";
export const DEGRAU_YTMD = 256;
export function preencherYtmd(json) {
  const n = Buffer.byteLength(json, "utf8");
  const alvo = Math.max(DEGRAU_YTMD, Math.ceil(n / DEGRAU_YTMD) * DEGRAU_YTMD);
  return json + " ".repeat(alvo - n);
}
export function cifrarMetadados(jsonPreenchido, { mestra, keyId = 1, nonce }) {
  const claro = Buffer.from(jsonPreenchido, "utf8");
  if (claro.length % DEGRAU_YTMD !== 0 || claro.length < DEGRAU_YTMD || claro.length > 4096) throw new Error("corrompido");
  const pre = Buffer.concat([MAGIA_YTMD, Buffer.from([1, 0]), u32(keyId)]);
  const aad = Buffer.concat([pre, Buffer.from(ROTULO_METADADOS, "utf8")]);
  return Buffer.concat([pre, nonce, gcmCifrar(subchave(mestra, "metadados", keyId), nonce, aad, claro)]);
}
export function decifrarMetadados(blob, mestra) {
  if (blob.length < 4 || !blob.subarray(0, 4).equals(MAGIA_YTMD)) throw new Error("magia");
  if (blob.length < 10 + 12 + TAG) throw new Error("truncado");
  if (blob[4] !== 1) throw new Error("versao");
  if (blob[5] !== 0) throw new Error("corrompido");
  const keyId = blob.readUInt32BE(6);
  if (keyId < 1) throw new Error("corrompido");
  const aad = Buffer.concat([blob.subarray(0, 10), Buffer.from(ROTULO_METADADOS, "utf8")]);
  try {
    return gcmDecifrar(subchave(mestra, "metadados", keyId), blob.subarray(10, 22), aad, blob.subarray(22)).toString("utf8");
  } catch {
    throw new Error("corrompido");
  }
}
