// Selo do formato YTEC versão 2 (docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md, seção "Versão 2"): HPKE (RFC 9180), modo base, KEM DHKEM(X25519, HKDF-SHA256),
// KDF HKDF-SHA256, AEAD AES-256-GCM, escrito à mão em cima do WebCrypto (X25519, HMAC e AES-GCM do `subtle`). Só WebCrypto: roda no Node 22, no Deno
// (Edge Function e motor), no navegador e no Hermes com polyfill. NÃO registra chave nem conteúdo, e nunca devolve texto claro em caso de falha.
//

export const VERSAO_V2 = 2;
export const TAM_CABECALHO_V2 = 100;
export const TAG = 16;
export const INFO_ARQUIVO = "ytem/v2/selo/arquivo";
export const INFO_META = "ytem/v2/selo/meta";
const SAL_MESTRA = "ytem/cripto/v1";

export const CODIGOS_SELO = ["selo", "selo_trocado", "versao", "magia", "bloco", "cabecalho_curto"] as const;
export type CodigoSelo = (typeof CODIGOS_SELO)[number];
export class ErroDeSelo extends Error {
  codigo: CodigoSelo;
  constructor(codigo: CodigoSelo) {
    super(`[ytem:${codigo}]`); // só o código: nunca bytes, chave ou conteúdo
    this.name = "ErroDeSelo";
    this.codigo = codigo;
  }
}

type Bytes = Uint8Array;
const enc = new TextEncoder();
const subtle = (): SubtleCrypto => globalThis.crypto.subtle;
const buf = (b: Bytes): BufferSource => b as unknown as BufferSource;
export const juntar = (...p: Bytes[]): Bytes => {
  const o = new Uint8Array(p.reduce((s, x) => s + x.length, 0));
  let k = 0;
  for (const x of p) { o.set(x, k); k += x.length; }
  return o;
};
export const u32 = (n: number): Bytes => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, false); return b; };
export const lerU32 = (b: Bytes, pos: number): number => new DataView(b.buffer, b.byteOffset, b.byteLength).getUint32(pos, false);
const i2osp2 = (n: number): Bytes => Uint8Array.of((n >> 8) & 255, n & 255);
export const txt = (s: string): Bytes => enc.encode(s);
export const iguais = (a: Bytes, b: Bytes): boolean => {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= (a[i] as number) ^ (b[i] as number);
  return d === 0;
};
export const hex = (b: Bytes): string => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
export const deHex = (t: string): Bytes => Uint8Array.from(t.match(/../g) ?? [], (x) => parseInt(x, 16));

// ---- HKDF e HMAC ---------------------------------------------------------------------------------------------------------------
async function hmac(chave: Bytes, dados: Bytes): Promise<Bytes> {
  const k = await subtle().importKey("raw", buf(chave.length === 0 ? new Uint8Array(32) : chave), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle().sign("HMAC", k, buf(dados)));
}
// HKDF-Expand de UM bloco (L <= 32, tudo o que o HPKE desta suíte e as subchaves pedem).
const expandir = async (prk: Bytes, info: Bytes, L: number): Promise<Bytes> => (await hmac(prk, juntar(info, Uint8Array.of(1)))).subarray(0, L);

export async function subchaveDaMestra(mestra: Bytes, info: string): Promise<Bytes> {
  if (mestra.length !== 32) throw new ErroDeSelo("selo");
  const prk = await hmac(txt(SAL_MESTRA), mestra);
  return expandir(prk, txt(info), 32);
}

// ---- X25519 --------------------------------------------------------------------------------------------------------------------
const PKCS8_X25519 = Uint8Array.of(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20);
const importarPrivada = (sk: Bytes) => subtle().importKey("pkcs8", buf(juntar(PKCS8_X25519, sk)), { name: "X25519" }, true, ["deriveBits"]);
const importarPublica = (pk: Bytes) => subtle().importKey("raw", buf(pk), { name: "X25519" }, false, []);
const deB64u = (t: string): Bytes => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0));

export async function publicaDe(sk: Bytes): Promise<Bytes> {
  const jwk = await subtle().exportKey("jwk", await importarPrivada(sk));
  if (typeof jwk.x !== "string") throw new ErroDeSelo("selo");
  return deB64u(jwk.x);
}
async function dh(sk: Bytes, pk: Bytes): Promise<Bytes> {
  const r = new Uint8Array(await subtle().deriveBits({ name: "X25519", public: await importarPublica(pk) }, await importarPrivada(sk), 256));
  if (r.every((x) => x === 0)) throw new ErroDeSelo("selo"); // ponto de ordem pequena
  return r;
}

// ---- HPKE (RFC 9180, modo base) ------------------------------------------------------------------------------------------------
const SUITE_KEM = juntar(txt("KEM"), i2osp2(0x0020));
const SUITE = juntar(txt("HPKE"), i2osp2(0x0020), i2osp2(0x0001), i2osp2(0x0002));
const rotulado = (suite: Bytes, rotulo: string, resto: Bytes): Bytes => juntar(txt("HPKE-v1"), suite, txt(rotulo), resto);
const extrair = (suite: Bytes, sal: Bytes, rotulo: string, ikm: Bytes) => hmac(sal, rotulado(suite, rotulo, ikm));
const expandirRot = (suite: Bytes, prk: Bytes, rotulo: string, info: Bytes, L: number) => expandir(prk, juntar(i2osp2(L), rotulado(suite, rotulo, info)), L);

async function segredoCompartilhado(dhBytes: Bytes, enc_: Bytes, pkR: Bytes): Promise<Bytes> {
  const prk = await extrair(SUITE_KEM, new Uint8Array(0), "eae_prk", dhBytes);
  return expandirRot(SUITE_KEM, prk, "shared_secret", juntar(enc_, pkR), 32);
}
async function agendar(shared: Bytes, info: Bytes): Promise<{ chave: Bytes; nonce: Bytes }> {
  const vazio = new Uint8Array(0);
  const pskIdHash = await extrair(SUITE, vazio, "psk_id_hash", vazio);
  const infoHash = await extrair(SUITE, vazio, "info_hash", info);
  const ctx = juntar(Uint8Array.of(0), pskIdHash, infoHash);
  const segredo = await extrair(SUITE, shared, "secret", vazio);
  return { chave: await expandirRot(SUITE, segredo, "key", ctx, 32), nonce: await expandirRot(SUITE, segredo, "base_nonce", ctx, 12) };
}
async function gcm(chave: Bytes, nonce: Bytes, aad: Bytes, claro: Bytes): Promise<Bytes> {
  const k = await subtle().importKey("raw", buf(chave), "AES-GCM", false, ["encrypt"]);
  return new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv: buf(nonce), additionalData: buf(aad), tagLength: 128 }, k, buf(claro)));
}
async function gcmAbrir(chave: Bytes, nonce: Bytes, aad: Bytes, cifrado: Bytes): Promise<Bytes> {
  const k = await subtle().importKey("raw", buf(chave), "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: buf(nonce), additionalData: buf(aad), tagLength: 128 }, k, buf(cifrado)));
}

// Sela `claro` para a pública `pkR`. `skE` só existe para os vetores (efêmera fixa); em uso real vem do sorteio.
export async function selar(pkR: Bytes, info: Bytes, aad: Bytes, claro: Bytes, skE?: Bytes): Promise<{ enc: Bytes; cifrado: Bytes }> {
  if (pkR.length !== 32) throw new ErroDeSelo("selo");
  const sk = skE ?? globalThis.crypto.getRandomValues(new Uint8Array(32));
  const pkE = await publicaDe(sk);
  const { chave, nonce } = await agendar(await segredoCompartilhado(await dh(sk, pkR), pkE, pkR), info);
  return { enc: pkE, cifrado: await gcm(chave, nonce, aad, claro) };
}
// Abre. Qualquer falha (enc trocado, tag, aad, mestra errada, pública de terceiro) vira ErroDeSelo("selo"): nunca devolve nada parcial.
export async function abrirSelo(skR: Bytes, enc_: Bytes, info: Bytes, aad: Bytes, cifrado: Bytes): Promise<Bytes> {
  try {
    if (enc_.length !== 32 || cifrado.length < TAG) throw new ErroDeSelo("selo");
    const pkR = await publicaDe(skR);
    const { chave, nonce } = await agendar(await segredoCompartilhado(await dh(skR, enc_), enc_, pkR), info);
    return await gcmAbrir(chave, nonce, aad, cifrado);
  } catch {
    throw new ErroDeSelo("selo");
  }
}

// ---- par de selo derivado da mestra, âncora e compromisso ------------------------------------------------------------------------
export async function parDeSelo(mestra: Bytes, keyId: number): Promise<{ sk: Bytes; pk: Bytes }> {
  const sk = await subchaveDaMestra(mestra, `ytem/v1/selo/${keyId}`);
  return { sk, pk: await publicaDe(sk) };
}
// compromisso = HMAC-SHA256(âncora, "ytem/v2/selo" || user_id (UTF-8) || u32(key_id) || pública)
export async function compromisso(mestra: Bytes, userId: string, keyId: number, pk: Bytes): Promise<Bytes> {
  const ancora = await subchaveDaMestra(mestra, `ytem/v1/ancora/${keyId}`);
  return hmac(ancora, juntar(txt("ytem/v2/selo"), txt(userId), u32(keyId), pk));
}
// Confere o que o servidor guarda contra o que a mestra deriva. "selo_trocado" = pública diferente da derivada OU compromisso inválido.
export async function conferirRegistro(mestra: Bytes, userId: string, keyId: number, registro: { publica: Bytes; compromisso: Bytes }): Promise<void> {
  const { pk } = await parDeSelo(mestra, keyId);
  if (!iguais(pk, registro.publica)) throw new ErroDeSelo("selo_trocado");
  if (!iguais(await compromisso(mestra, userId, keyId, pk), registro.compromisso)) throw new ErroDeSelo("selo_trocado");
}

// ---- cabeçalho v2 (100 bytes) ----------------------------------------------------------------------------------------------------
export type CabecalhoV2 = { tipo: number; log2: number; keyId: number; nonceBase: Bytes; enc: Bytes; selada: Bytes; bruto: Bytes };

export async function montarCabecalhoV2(o: { pkSelo: Bytes; keyId: number; chaveArquivo: Bytes; nonceBase: Bytes; tipo?: number; log2?: number; skE?: Bytes }): Promise<Bytes> {
  if (o.chaveArquivo.length !== 32 || o.nonceBase.length !== 8) throw new ErroDeSelo("selo");
  const prefixo = juntar(txt("YTEC"), Uint8Array.of(VERSAO_V2, o.tipo ?? 0, o.log2 ?? 22, 0), u32(o.keyId), o.nonceBase); // bytes 0-19 = AAD do selo
  const s = await selar(o.pkSelo, txt(INFO_ARQUIVO), prefixo, o.chaveArquivo, o.skE);
  return juntar(prefixo, s.enc, s.cifrado);
}
export function lerCabecalhoV2(b: Bytes): CabecalhoV2 {
  if (b.length < 5) throw new ErroDeSelo("cabecalho_curto");
  if (!iguais(b.subarray(0, 4), txt("YTEC"))) throw new ErroDeSelo("magia");
  if (b[4] !== VERSAO_V2) throw new ErroDeSelo("versao");
  if (b.length < TAM_CABECALHO_V2) throw new ErroDeSelo("cabecalho_curto");
  const tipo = b[5] as number, log2 = b[6] as number;
  if (tipo > 1 || b[7] !== 0 || log2 < 6 || log2 > 26) throw new ErroDeSelo("bloco");
  return { tipo, log2, keyId: lerU32(b, 8), nonceBase: b.slice(12, 20), enc: b.slice(20, 52), selada: b.slice(52, 100), bruto: b.slice(0, TAM_CABECALHO_V2) };
}
export async function abrirCabecalhoV2(b: Bytes, skSelo: Bytes): Promise<CabecalhoV2 & { chaveArquivo: Bytes }> {
  const h = lerCabecalhoV2(b);
  const chaveArquivo = await abrirSelo(skSelo, h.enc, txt(INFO_ARQUIVO), b.subarray(0, 20), h.selada);
  if (chaveArquivo.length !== 32) throw new ErroDeSelo("selo");
  return { ...h, chaveArquivo };
}

// ---- blocos (iguais aos da v1; a AAD é o cabeçalho inteiro, agora de 100 bytes, mais o byte final) -----------------------------------
export const nonceDoBloco = (nonceBase: Bytes, i: number): Bytes => juntar(nonceBase, u32(i));
export const aadDoBloco = (cabecalho: Bytes, final: boolean): Bytes => juntar(cabecalho, Uint8Array.of(final ? 1 : 0));
export const cifrarBloco = (chaveArquivo: Bytes, cabecalho: Bytes, nonceBase: Bytes, i: number, final: boolean, claro: Bytes): Promise<Bytes> =>
  gcm(chaveArquivo, nonceDoBloco(nonceBase, i), aadDoBloco(cabecalho, final), claro);

// Objeto inteiro de uma vez (vetores e testes; o servidor cifra por parte).
export async function cifrarObjetoV2(plano: Bytes, cabecalho: Bytes, chaveArquivo: Bytes): Promise<Bytes> {
  const h = lerCabecalhoV2(cabecalho);
  const tam = 2 ** h.log2;
  const n = Math.max(1, Math.ceil(plano.length / tam));
  const partes: Bytes[] = [cabecalho];
  for (let i = 0; i < n; i++) partes.push(await cifrarBloco(chaveArquivo, cabecalho, h.nonceBase, i, i === n - 1, plano.subarray(i * tam, (i + 1) * tam)));
  return juntar(...partes);
}
export async function decifrarObjetoV2(objeto: Bytes, skSelo: Bytes): Promise<Bytes> {
  const h = await abrirCabecalhoV2(objeto, skSelo);
  const tam = 2 ** h.log2;
  const saida: Bytes[] = [];
  let pos = TAM_CABECALHO_V2, i = 0;
  for (;;) {
    const resta = objeto.length - pos;
    if (resta < TAG) throw new ErroDeSelo("bloco");
    const final = resta <= tam + TAG;
    const fim = final ? objeto.length : pos + tam + TAG;
    try {
      saida.push(await gcmAbrir(h.chaveArquivo, nonceDoBloco(h.nonceBase, i), aadDoBloco(h.bruto, final), objeto.subarray(pos, fim)));
    } catch {
      throw new ErroDeSelo("bloco");
    }
    if (final) break;
    pos = fim; i++;
  }
  return juntar(...saida);
}
export const tamanhoDoObjetoV2 = (claro: number, log2 = 22): number => TAM_CABECALHO_V2 + Math.max(1, Math.ceil(claro / 2 ** log2)) * TAG + claro;

// ---- metadados selados (versão 02) -----------------------------------------------------------------------------------------------
// meta = 02 || key_id (u32) || enc (32) || texto cifrado || tag ; HPKE com info "ytem/v2/selo/meta" e aad = 02 || key_id
export async function selarMeta(json: string, pkSelo: Bytes, keyId: number, skE?: Bytes): Promise<Bytes> {
  const pre = juntar(Uint8Array.of(VERSAO_V2), u32(keyId));
  const s = await selar(pkSelo, txt(INFO_META), pre, txt(json), skE);
  return juntar(pre, s.enc, s.cifrado);
}
export async function abrirMetaSelada(blob: Bytes, skSelo: Bytes): Promise<string> {
  if (blob.length < 5 + 32 + TAG || blob[0] !== VERSAO_V2) throw new ErroDeSelo(blob[0] === VERSAO_V2 || blob.length < 5 + 32 + TAG ? "selo" : "versao");
  const claro = await abrirSelo(skSelo, blob.slice(5, 37), txt(INFO_META), blob.subarray(0, 5), blob.subarray(37));
  return new TextDecoder().decode(claro);
}
