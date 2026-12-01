// KEM híbrido versionado da 1.3 (docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md). Módulo PURO: sem rede, sem disco, sem log, sem react-native.
// Proposta ainda não adotada no produto: o esquema híbrido está especificado e testado, mas é opcional
// e depois da revisão independente de criptografia pedida no desenho.
//
// Regra de ouro: NENHUMA primitiva é escrita aqui. ML-KEM (FIPS 203) vem da @noble/post-quantum (testada contra os vetores ACVP do NIST em
// test/pq-kem.test.mjs), X25519 da @noble/curves, SHA3-256/HKDF-SHA256 da @noble/hashes e AES-256-GCM da @noble/ciphers.
// Este arquivo só faz: (1) a tabela de esquemas, (2) o combinador universal (UG) do draft-irtf-cfrg-hybrid-kems, (3) a serialização versionada
// da pública (YTPK) e do envelope (YTKE), (4) a política que recusa rebaixamento.
//
// Erros: só o código (ErroPq.codigo). Nunca bytes, chave, segredo ou conteúdo na mensagem.
import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { gcm } from "@noble/ciphers/aes.js";

type Bytes = Uint8Array;

export const CODIGOS_PQ = ["cabecalho_curto", "magia", "versao", "esquema", "rebaixamento", "corrompido", "geracao", "selo", "selo_trocado", "chave_tamanho", "compromisso", "bloco"] as const;
export type CodigoPq = (typeof CODIGOS_PQ)[number];
export class ErroPq extends Error {
  codigo: CodigoPq;
  constructor(codigo: CodigoPq) {
    super(`[ytem:pq:${codigo}]`);
    this.name = "ErroPq";
    this.codigo = codigo;
  }
}

// ---- tabela de esquemas ------------------------------------------------------------------------------------------------------------
// id (u16) -> componentes. Acrescentar um esquema = uma linha nova aqui + vetores; os antigos continuam legíveis.
// 0x0001 e 0x0002: X25519 + ML-KEM (768 ou 1024), combinador universal com SHA3-256.
// 0x00F0: "só clássico" (X25519 puro). Reconhecido SÓ para recusar com "rebaixamento": ninguém grava, ninguém abre.
// 0x0101: reservado para X25519 + ML-KEM-1024 + uma família baseada em códigos (HQC), quando houver biblioteca auditada. Hoje = "esquema".
export const ESQUEMA_X25519_MLKEM768 = 0x0001;
export const ESQUEMA_X25519_MLKEM1024 = 0x0002;
export const ESQUEMA_SO_CLASSICO = 0x00f0;
export const ESQUEMA_RESERVADO_HQC = 0x0101;
export const ESQUEMA_PADRAO = ESQUEMA_X25519_MLKEM1024; // CIRG 30/11/2026: maior nível suportado

type Kem = typeof ml_kem768;
type Esquema = { id: number; nome: string; rotulo: Bytes; pq: Kem; tamPkPq: number; tamCtPq: number };
const T = 32; // X25519: pública, segredo e "texto cifrado" (pública efêmera) têm 32 bytes
const enc = new TextEncoder();
const txt = (s: string): Bytes => enc.encode(s);

const ESQUEMAS: ReadonlyMap<number, Esquema> = new Map([
  [ESQUEMA_X25519_MLKEM768, { id: ESQUEMA_X25519_MLKEM768, nome: "x25519-mlkem768", rotulo: txt("ytem/kem/1/x25519-mlkem768"), pq: ml_kem768, tamPkPq: 1184, tamCtPq: 1088 }],
  [ESQUEMA_X25519_MLKEM1024, { id: ESQUEMA_X25519_MLKEM1024, nome: "x25519-mlkem1024", rotulo: txt("ytem/kem/1/x25519-mlkem1024"), pq: ml_kem1024, tamPkPq: 1568, tamCtPq: 1568 }],
]);
export const esquemasConhecidos = (): number[] => [...ESQUEMAS.keys()];
function esquemaOuFalha(id: number): Esquema {
  if (id === ESQUEMA_SO_CLASSICO) throw new ErroPq("rebaixamento");
  const e = ESQUEMAS.get(id);
  if (!e) throw new ErroPq("esquema"); // desconhecido (inclui o reservado do HQC): falha segura, nunca "tenta o clássico"
  return e;
}
export const tamanhoDoCtKem = (id: number): number => { const e = esquemaOuFalha(id); return e.tamCtPq + T; };

// ---- bytes ------------------------------------------------------------------------------------------------------------------------
export const juntar = (...p: Bytes[]): Bytes => {
  const o = new Uint8Array(p.reduce((s, x) => s + x.length, 0));
  let k = 0;
  for (const x of p) { o.set(x, k); k += x.length; }
  return o;
};
const u16 = (n: number): Bytes => Uint8Array.of((n >>> 8) & 255, n & 255);
const u32 = (n: number): Bytes => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, false); return b; };
const lerU16 = (b: Bytes, p: number): number => (((b[p] as number) << 8) | (b[p + 1] as number)) >>> 0;
const lerU32 = (b: Bytes, p: number): number => new DataView(b.buffer, b.byteOffset, b.byteLength).getUint32(p, false);
const comPrefixo = (b: Bytes): Bytes => juntar(u16(b.length), b); // separação de domínio sem ambiguidade nas entradas do HKDF
export const iguais = (a: Bytes, b: Bytes): boolean => {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= (a[i] as number) ^ (b[i] as number);
  return d === 0;
};
const apagar = (b: Bytes): void => { b.fill(0); };

// ---- combinador universal (draft-irtf-cfrg-hybrid-kems-12, seção 5.1.3, UG) ---------------------------------------------------------
// ss = SHA3-256( ss_PQ || ss_T || ct_PQ || ct_T || ek_PQ || ek_T || rótulo ). Todos os campos têm tamanho fixo pelo esquema; o rótulo é o
// último e os rótulos da tabela não são sufixo um do outro (o teste confere). Não depende de propriedade especial do ML-KEM (C2PRI).
export function combinar(e: { rotulo: Bytes }, ssPq: Bytes, ssT: Bytes, ctPq: Bytes, ctT: Bytes, ekPq: Bytes, ekT: Bytes): Bytes {
  return sha3_256(juntar(ssPq, ssT, ctPq, ctT, ekPq, ekT, e.rotulo));
}

// ---- pública serializada (YTPK v1) ------------------------------------------------------------------------------------------------
// YTPK | 01 | esquema u16 | 00 | key_id u32 | ek_PQ | ek_T
const MAGIA_PK = txt("YTPK");
const MAGIA_ENV = txt("YTKE");
const VERSAO = 1;
const CAB = 12;

export type Publica = { esquema: number; keyId: number; ekPq: Bytes; ekT: Bytes; bruto: Bytes };
export type Par = { publica: Publica; dkPq: Bytes; skT: Bytes };

function lerCabecalho(b: Bytes, magia: Bytes): { esquema: Esquema; keyId: number } {
  if (b.length < CAB) throw new ErroPq("cabecalho_curto");
  if (!iguais(b.subarray(0, 4), magia)) throw new ErroPq("magia");
  if (b[4] !== VERSAO) throw new ErroPq("versao");
  if (b[7] !== 0) throw new ErroPq("corrompido");
  return { esquema: esquemaOuFalha(lerU16(b, 5)), keyId: lerU32(b, 8) };
}
const cabecalho = (magia: Bytes, esquema: number, keyId: number): Bytes => juntar(magia, Uint8Array.of(VERSAO), u16(esquema), Uint8Array.of(0), u32(keyId));

export function lerPublica(b: Bytes): Publica {
  const { esquema, keyId } = lerCabecalho(b, MAGIA_PK);
  if (b.length !== CAB + esquema.tamPkPq + T) throw new ErroPq("corrompido");
  return { esquema: esquema.id, keyId, ekPq: b.slice(CAB, CAB + esquema.tamPkPq), ekT: b.slice(CAB + esquema.tamPkPq), bruto: b.slice() };
}

// ---- par derivado da mestra -------------------------------------------------------------------------------------------------------
// Determinístico: as 24 palavras e a chave reserva (YTRK, que tranca a mesma mestra) recuperam o par sem nada novo para guardar.
// seed_PQ (64 = d || z do FIPS 203) = HKDF-SHA256(mestra, sal "ytem/cripto/v1", "ytem/v3/kem/<esquema>/mlkem/<key_id>", 64)
// skT (32)                         = HKDF-SHA256(mestra, sal "ytem/cripto/v1", "ytem/v3/kem/<esquema>/x25519/<key_id>", 32)
// Contextos separados do selo v2 ("ytem/v1/selo/<k>"): o X25519 daqui NÃO é o da v2.
const SAL_MESTRA = txt("ytem/cripto/v1");
const hex4 = (n: number): string => n.toString(16).padStart(4, "0");
export function parDaMestra(mestra: Bytes, esquemaId: number, keyId: number): Par {
  if (mestra.length !== 32) throw new ErroPq("chave_tamanho");
  if (!Number.isInteger(keyId) || keyId < 1 || keyId > 0xffffffff) throw new ErroPq("geracao");
  const e = esquemaOuFalha(esquemaId);
  const seed = hkdf(sha256, mestra, SAL_MESTRA, txt(`ytem/v3/kem/${hex4(e.id)}/mlkem/${keyId}`), 64);
  const skT = hkdf(sha256, mestra, SAL_MESTRA, txt(`ytem/v3/kem/${hex4(e.id)}/x25519/${keyId}`), 32);
  const { publicKey, secretKey } = e.pq.keygen(seed);
  apagar(seed);
  const ekT = x25519.getPublicKey(skT);
  const bruto = juntar(cabecalho(MAGIA_PK, e.id, keyId), publicKey, ekT);
  return { publica: { esquema: e.id, keyId, ekPq: publicKey, ekT, bruto }, dkPq: secretKey, skT };
}
export const esquecerPar = (p: Par): void => { apagar(p.dkPq); apagar(p.skT); };

// ---- encapsular / decapsular (KEM híbrido puro) ---------------------------------------------------------------------------------
// `aleatorio` (64 bytes: 32 para o ML-KEM, 32 para a efêmera X25519) existe só para vetores. Em uso real vem do gerador seguro.
export type Aleatorio = (n: number) => Bytes;
const aleatorioPadrao: Aleatorio = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

function dh(sk: Bytes, pk: Bytes): Bytes {
  let r: Bytes;
  try { r = x25519.getSharedSecret(sk, pk); } catch { throw new ErroPq("selo"); }
  if (r.every((x) => x === 0)) throw new ErroPq("selo"); // ponto de ordem pequena (a biblioteca já recusa; conferido de novo aqui)
  return r;
}

export function encapsular(pub: Publica, o: { aleatorio?: Aleatorio } = {}): { ct: Bytes; ss: Bytes } {
  const e = esquemaOuFalha(pub.esquema);
  if (pub.ekPq.length !== e.tamPkPq || pub.ekT.length !== T) throw new ErroPq("corrompido");
  const r = (o.aleatorio ?? aleatorioPadrao)(64);
  if (r.length !== 64) throw new ErroPq("chave_tamanho");
  let pq: { cipherText: Bytes; sharedSecret: Bytes };
  try { pq = e.pq.encapsulate(pub.ekPq, r.slice(0, 32)); } catch { throw new ErroPq("corrompido"); } // FIPS 203: checagem do módulo da pública
  const ekE = r.slice(32, 64);
  const ctT = x25519.getPublicKey(ekE);
  const ssT = dh(ekE, pub.ekT);
  const ss = combinar(e, pq.sharedSecret, ssT, pq.cipherText, ctT, pub.ekPq, pub.ekT);
  apagar(r); apagar(ekE); apagar(ssT); apagar(pq.sharedSecret);
  return { ct: juntar(pq.cipherText, ctT), ss };
}

export function decapsular(par: Par, ct: Bytes): Bytes {
  const e = esquemaOuFalha(par.publica.esquema);
  if (ct.length !== e.tamCtPq + T) throw new ErroPq("corrompido");
  const ctPq = ct.subarray(0, e.tamCtPq);
  const ctT = ct.subarray(e.tamCtPq);
  let ssPq: Bytes;
  try { ssPq = e.pq.decapsulate(ctPq, par.dkPq); } catch { throw new ErroPq("selo"); } // ML-KEM: rejeição implícita (não lança em ct adulterado)
  const ssT = dh(par.skT, ctT);
  const ss = combinar(e, ssPq, ssT, ctPq, ctT, par.publica.ekPq, par.publica.ekT);
  apagar(ssPq); apagar(ssT);
  return ss;
}

// ---- política ---------------------------------------------------------------------------------------------------------------------
// Quem abre diz quais esquemas aceita PARA AQUELE CONTEXTO (normalmente: exatamente o esquema registrado da pessoa). Envelope com esquema
// fora da lista = "rebaixamento", mesmo que seja um esquema conhecido e o selo abrisse. Lista vazia ou com o "só clássico" = erro de uso.
export type Politica = { aceitos: readonly number[] };
export function politicaExata(esquemaRegistrado: number): Politica {
  esquemaOuFalha(esquemaRegistrado);
  return { aceitos: [esquemaRegistrado] };
}
export function conferirPolitica(p: Politica, esquema: number): void {
  if (p.aceitos.length === 0 || p.aceitos.includes(ESQUEMA_SO_CLASSICO)) throw new ErroPq("rebaixamento");
  if (!p.aceitos.includes(esquema)) throw new ErroPq("rebaixamento");
}

// ---- envelope (YTKE v1): sela um segredo curto (ex.: a chave de 32 bytes de um arquivo) para a pública híbrida -----------------------
// YTKE | 01 | esquema u16 | 00 | key_id u32 | ct_KEM (ct_PQ || ct_T) | AES-256-GCM(claro) || tag(16)
// chave(32) || nonce(12) = HKDF-SHA256(ikm = ss, sal = "ytem/v3/selo", info = "ytem/v3/selo/aead" || pref(uso) || cabeçalho(12), 44)
// AAD do GCM = cabeçalho(12) || pref(uso) || pref(aad externa). Cabeçalho entra no HKDF E na AAD: trocar esquema ou key_id derruba o tag.
// `uso` separa contextos ("ytem/v3/selo/arquivo", "ytem/v3/selo/meta", "ytem/v3/pareamento"...). `aad` amarra o envelope ao objeto
// (núcleo do cabeçalho do arquivo, user_id, id do item).
const SAL_SELO = txt("ytem/v3/selo");
export const TAG = 16;
export const MAX_AAD = 0xffff;

function chaveENonce(ss: Bytes, uso: Bytes, cab: Bytes): { k: Bytes; n: Bytes } {
  const okm = hkdf(sha256, ss, SAL_SELO, juntar(txt("ytem/v3/selo/aead"), comPrefixo(uso), cab), 44);
  return { k: okm.slice(0, 32), n: okm.slice(32, 44) };
}
function validarContexto(uso: string, aad: Bytes): Bytes {
  const u = txt(uso);
  if (u.length === 0 || u.length > 255 || aad.length > MAX_AAD) throw new ErroPq("corrompido");
  return u;
}

export function selarEnvelope(pub: Publica, o: { uso: string; aad: Bytes; claro: Bytes; aleatorio?: Aleatorio }): Bytes {
  const u = validarContexto(o.uso, o.aad);
  const cab = cabecalho(MAGIA_ENV, pub.esquema, pub.keyId);
  const { ct, ss } = encapsular(pub, { aleatorio: o.aleatorio });
  const { k, n } = chaveENonce(ss, u, cab);
  const cifrado = gcm(k, n, juntar(cab, comPrefixo(u), comPrefixo(o.aad))).encrypt(o.claro);
  apagar(ss); apagar(k);
  return juntar(cab, ct, cifrado);
}

// Parse estrito do YTKE (sem abrir): devolve as partes ou falha. `tamClaro` (quando o chamador sabe, ex.: 32 para a chave de um arquivo)
// torna o tamanho EXATO: byte a mais ou a menos = "corrompido", antes de qualquer operação de KEM.
export type EnvelopeLido = { esquema: number; keyId: number; cab: Bytes; ct: Bytes; cifrado: Bytes };
export function lerEnvelope(b: Bytes, tamClaro?: number): EnvelopeLido {
  const { esquema, keyId } = lerCabecalho(b, MAGIA_ENV);
  const nCt = esquema.tamCtPq + T;
  if (b.length < CAB + nCt + TAG) throw new ErroPq("corrompido");
  if (tamClaro !== undefined && b.length !== CAB + nCt + tamClaro + TAG) throw new ErroPq("corrompido");
  return { esquema: esquema.id, keyId, cab: b.slice(0, CAB), ct: b.slice(CAB, CAB + nCt), cifrado: b.slice(CAB + nCt) };
}

export type CabecalhoEnvelope = { esquema: number; keyId: number };
export function lerCabecalhoEnvelope(b: Bytes): CabecalhoEnvelope {
  const { esquema, keyId } = lerCabecalho(b, MAGIA_ENV);
  return { esquema: esquema.id, keyId };
}

// Qualquer falha de selo vira "selo" e nada parcial sai. Ordem: estrutura -> política -> geração -> tamanho -> KEM -> tag.
export function abrirEnvelope(par: Par, b: Bytes, o: { uso: string; aad: Bytes; politica: Politica }): Bytes {
  const u = validarContexto(o.uso, o.aad);
  const { esquema, keyId } = lerCabecalho(b, MAGIA_ENV);
  conferirPolitica(o.politica, esquema.id);
  if (esquema.id !== par.publica.esquema) throw new ErroPq("rebaixamento");
  if (keyId !== par.publica.keyId) throw new ErroPq("geracao");
  const nCt = esquema.tamCtPq + T;
  if (b.length < CAB + nCt + TAG) throw new ErroPq("corrompido");
  const cab = b.subarray(0, CAB);
  const ss = decapsular(par, b.subarray(CAB, CAB + nCt));
  const { k, n } = chaveENonce(ss, u, cab);
  try {
    return gcm(k, n, juntar(cab, comPrefixo(u), comPrefixo(o.aad))).decrypt(b.subarray(CAB + nCt));
  } catch {
    throw new ErroPq("selo");
  } finally {
    apagar(ss); apagar(k);
  }
}
export const tamanhoDoEnvelope = (esquemaId: number, tamClaro: number): number => CAB + tamanhoDoCtKem(esquemaId) + tamClaro + TAG;

// ---- registro da pública (compromisso amarrado à mestra) -----------------------------------------------------------------------------
// compromisso = HMAC-SHA256(âncora, "ytem/v3/kem/registro" || pref(user_id) || YTPK inteiro). A âncora é a MESMA subchave da v2
// ("ytem/v1/ancora/<key_id>"), mas o rótulo é outro: um compromisso v2 nunca vale como v3. O YTPK inteiro leva o esquema: o servidor não
// troca a pública híbrida por uma "só clássica" nem por um esquema mais fraco sem o aparelho perceber ("selo_trocado").
export function compromissoDoRegistro(mestra: Bytes, userId: string, pub: Publica): Bytes {
  if (mestra.length !== 32) throw new ErroPq("chave_tamanho");
  const ancora = hkdf(sha256, mestra, SAL_MESTRA, txt(`ytem/v1/ancora/${pub.keyId}`), 32);
  const r = hmac(sha256, ancora, juntar(txt("ytem/v3/kem/registro"), comPrefixo(txt(userId)), pub.bruto));
  apagar(ancora);
  return r;
}
export function conferirRegistro(mestra: Bytes, userId: string, registro: { publica: Bytes; compromisso: Bytes }, esperado: { esquema: number; keyId: number }): Publica {
  let pub: Publica;
  try { pub = lerPublica(registro.publica); } catch { throw new ErroPq("selo_trocado"); }
  if (pub.esquema !== esperado.esquema || pub.keyId !== esperado.keyId) throw new ErroPq("selo_trocado");
  const par = parDaMestra(mestra, esperado.esquema, esperado.keyId);
  const ok = iguais(par.publica.bruto, pub.bruto) && iguais(compromissoDoRegistro(mestra, userId, pub), registro.compromisso);
  esquecerPar(par);
  if (!ok) throw new ErroPq("selo_trocado");
  return pub;
}
