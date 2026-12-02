// YTEC v3 (docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md, seção 10.6). Proposta; não usado em produção.
// Objeto com envelope substituível. O envelope é um YTKE (kem-hibrido.ts). Os blocos seguem a v1/v2 (nonce `nonce base || u32(i)`,
// AAD `cabeçalho || final`), com o núcleo de 52 bytes no lugar do cabeçalho.
//
//   núcleo (52)  = "YTEC" | 03 | tipo | log2 | 00 | key_id u32 | nonce base (8) | compromisso (32)
//   compromisso  = HMAC-SHA256(chave do arquivo, "ytem/v3/compromisso" || núcleo[0..20))          (compromisso de chave)
//   objeto       = núcleo || u16 tam_env || envelope YTKE || bloco_0 || ... || bloco_n
//   envelope     = YTKE sobre a chave do arquivo (32 bytes); uso "ytem/v3/selo/arquivo"; aad = núcleo || user_id (UTF-8)
//   AAD do bloco = núcleo (52) || final (01 no último, 00 nos demais). O envelope não entra na AAD dos blocos.
//   bloco i      = início em 54 + tam_env + i * (2^log2 + 16); o último tem de 1 a 2^log2 bytes de claro + tag (claro vazio: um bloco só com a tag)
//
// Erros: ErroPq com código, sem bytes na mensagem. Qualquer versão diferente de 3 (inclusive v1 e v2) resulta em `versao`.
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { gcm } from "@noble/ciphers/aes.js";
import { ErroPq, abrirEnvelope, conferirPolitica, iguais, juntar, lerEnvelope, selarEnvelope, TAG, type Aleatorio, type Politica, type Par, type Publica } from "./kem-hibrido";
import { aadDoBloco, nonceDoBloco } from "./selo";

type Bytes = Uint8Array;
export const VERSAO_YTEC_V3 = 3;
export const TAM_NUCLEO = 52;
export const USO_ARQUIVO = "ytem/v3/selo/arquivo";
const TAM_CHAVE = 32;
const enc = new TextEncoder();
const txt = (s: string): Bytes => enc.encode(s);
const u16 = (n: number): Bytes => Uint8Array.of((n >>> 8) & 255, n & 255);
const u32 = (n: number): Bytes => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, false); return b; };

export type NucleoV3 = { tipo: number; log2: number; keyId: number; nonceBase: Bytes; compromisso: Bytes; bruto: Bytes };
export type EstruturaV3 = { nucleo: NucleoV3; envelope: Bytes; tamEnv: number; inicioBlocos: number; esquema: number; keyIdEnvelope: number };

export const compromissoDaChave = (chave: Bytes, prefixo20: Bytes): Bytes => hmac(sha256, chave, juntar(txt("ytem/v3/compromisso"), prefixo20));
const aadDoEnvelope = (nucleo: Bytes, userId: string): Bytes => juntar(nucleo, txt(userId));

function lerNucleo(o: Bytes): NucleoV3 {
  if (o.length < 5) throw new ErroPq("cabecalho_curto");
  if (!iguais(o.subarray(0, 4), txt("YTEC"))) throw new ErroPq("magia");
  if (o[4] !== VERSAO_YTEC_V3) throw new ErroPq("versao");
  if (o.length < TAM_NUCLEO + 2) throw new ErroPq("cabecalho_curto");
  const tipo = o[5] as number, log2 = o[6] as number;
  if (tipo > 1 || o[7] !== 0 || log2 < 6 || log2 > 26) throw new ErroPq("bloco");
  const dv = new DataView(o.buffer, o.byteOffset, o.byteLength);
  return { tipo, log2, keyId: dv.getUint32(8, false), nonceBase: o.slice(12, 20), compromisso: o.slice(20, TAM_NUCLEO), bruto: o.slice(0, TAM_NUCLEO) };
}

// Lê a estrutura sem decifrar. Usado para escolher o par pelo esquema e key_id do envelope, e por quem não tem chave (servidor).
export function lerEstruturaV3(o: Bytes): EstruturaV3 {
  const nucleo = lerNucleo(o);
  const tamEnv = (((o[TAM_NUCLEO] as number) << 8) | (o[TAM_NUCLEO + 1] as number)) >>> 0;
  const ini = TAM_NUCLEO + 2;
  if (o.length < ini + tamEnv) throw new ErroPq("corrompido"); // envelope truncado
  const envelope = o.slice(ini, ini + tamEnv);
  const lido = lerEnvelope(envelope, TAM_CHAVE); // tam_env deve ser exatamente o tamanho do envelope para o esquema
  return { nucleo, envelope, tamEnv, inicioBlocos: ini + tamEnv, esquema: lido.esquema, keyIdEnvelope: lido.keyId };
}

function abrirChave(e: EstruturaV3, a: { par: Par; userId: string; politica: Politica }): Bytes {
  const chave = abrirEnvelope(a.par, e.envelope, { uso: USO_ARQUIVO, aad: aadDoEnvelope(e.nucleo.bruto, a.userId), politica: a.politica });
  if (chave.length !== TAM_CHAVE) throw new ErroPq("corrompido");
  if (!iguais(compromissoDaChave(chave, e.nucleo.bruto.subarray(0, 20)), e.nucleo.compromisso)) throw new ErroPq("compromisso");
  return chave;
}

export type EscritaV3 = { pub: Publica; userId: string; chaveArquivo: Bytes; nonceBase: Bytes; tipo?: number; log2?: number; aleatorio?: Aleatorio };
// Escritor de referência (vetores e testes). Cifra o objeto inteiro em memória.
export function escreverObjetoV3(plano: Bytes, a: EscritaV3): Bytes {
  const tipo = a.tipo ?? 0, log2 = a.log2 ?? 22;
  if (a.chaveArquivo.length !== TAM_CHAVE || a.nonceBase.length !== 8) throw new ErroPq("chave_tamanho");
  if (tipo > 1 || log2 < 6 || log2 > 26) throw new ErroPq("bloco");
  const prefixo = juntar(txt("YTEC"), Uint8Array.of(VERSAO_YTEC_V3, tipo, log2, 0), u32(a.pub.keyId), a.nonceBase);
  const nucleo = juntar(prefixo, compromissoDaChave(a.chaveArquivo, prefixo));
  const envelope = selarEnvelope(a.pub, { uso: USO_ARQUIVO, aad: aadDoEnvelope(nucleo, a.userId), claro: a.chaveArquivo, aleatorio: a.aleatorio });
  if (envelope.length > 0xffff) throw new ErroPq("corrompido");
  const tam = 2 ** log2, n = Math.max(1, Math.ceil(plano.length / tam));
  const partes: Bytes[] = [nucleo, u16(envelope.length), envelope];
  for (let i = 0; i < n; i++) partes.push(gcm(a.chaveArquivo, nonceDoBloco(a.nonceBase, i), aadDoBloco(nucleo, i === n - 1)).encrypt(plano.subarray(i * tam, (i + 1) * tam)));
  return juntar(...partes);
}

export function abrirObjetoV3(objeto: Bytes, a: { par: Par; userId: string; politica: Politica }): Bytes {
  const e = lerEstruturaV3(objeto);
  const chave = abrirChave(e, a);
  const tam = 2 ** e.nucleo.log2;
  const saida: Bytes[] = [];
  let pos = e.inicioBlocos, i = 0;
  try {
    for (;;) {
      const resta = objeto.length - pos;
      if (resta < TAG) throw new ErroPq("bloco");
      const final = resta <= tam + TAG; // o último bloco é o que termina no fim do objeto; não há tamanho gravado
      const fim = final ? objeto.length : pos + tam + TAG;
      let claro: Bytes;
      try { claro = gcm(chave, nonceDoBloco(e.nucleo.nonceBase, i), aadDoBloco(e.nucleo.bruto, final)).decrypt(objeto.subarray(pos, fim)); } catch { throw new ErroPq("bloco"); }
      saida.push(claro);
      if (final) break;
      pos = fim; i++;
    }
  } finally { chave.fill(0); }
  return juntar(...saida);
}

// ---- reembrulho ------------------------------------------------------------------------------------------------------------------
// Executado sem chave (servidor): substitui apenas o envelope. Saída = núcleo || u16 tam_env || envelope novo || blocos originais.
// Valida o que é verificável sem chave: estrutura do objeto, estrutura do envelope novo (tamanho exato, esquema conhecido, diferente de
// 0x00F0) e a política do servidor. A abertura do envelope novo só é verificada pelo aparelho, na leitura seguinte.
export function reembrulhar(objeto: Bytes, envelopeNovo: Bytes, politicaDoServidor: Politica): Bytes {
  const e = lerEstruturaV3(objeto);
  const novo = lerEnvelope(envelopeNovo, TAM_CHAVE);
  conferirPolitica(politicaDoServidor, novo.esquema);
  return juntar(e.nucleo.bruto, u16(envelopeNovo.length), envelopeNovo, objeto.subarray(e.inicioBlocos));
}

// Executado no aparelho: abre o envelope atual (conferindo o compromisso) e sela a mesma chave de arquivo para a nova pública.
// A AAD do envelope é o núcleo, que não muda; o envelope novo vale para o objeto sem recifrar os blocos.
export function novoEnvelopeParaObjeto(objeto: Bytes, a: { par: Par; userId: string; politica: Politica; novaPublica: Publica; aleatorio?: Aleatorio }): Bytes {
  const e = lerEstruturaV3(objeto);
  const chave = abrirChave(e, a);
  try { return selarEnvelope(a.novaPublica, { uso: USO_ARQUIVO, aad: aadDoEnvelope(e.nucleo.bruto, a.userId), claro: chave, aleatorio: a.aleatorio }); } finally { chave.fill(0); }
}
