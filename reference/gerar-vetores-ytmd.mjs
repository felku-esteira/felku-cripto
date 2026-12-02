// Gera vectors/metadados-vetores.json (YTMD v1) a partir de reference/referencia.mjs, com entradas fixas.
// Uso: node reference/gerar-vetores-ytmd.mjs (test/metadados.test.mjs confere que o arquivo corresponde à saída atual)
import { writeFileSync, readFileSync } from "node:fs";
import * as R from "./referencia.mjs";

const seq = (n, ini) => Buffer.from(Array.from({ length: n }, (_, i) => (ini + i) & 255));
const hex = (b) => Buffer.from(b).toString("hex");
const mestra = seq(32, 0x00);
const v1 = JSON.parse(readFileSync(new URL("../vectors/cripto-vetores.json", import.meta.url), "utf8"));
const cabV1 = Buffer.from(v1.objetos[0].cabecalhoHex, "hex");
const cabV2 = Buffer.from(v1.selo.objetos[0].cabecalhoHex, "hex");

const meta = (extra) => JSON.stringify({ v: 1, nome: "IMG_0001.HEIC", data: "2026-11-26T10:00:00.000Z", tipo: "foto", mime: "image/heic", largura: 4032, altura: 3024, duracaoMs: null, tamanhoOriginal: 2048000, origem: "galeria", ...extra });
const entradas = [
  { nome: "curto_key_id_1", keyId: 1, nonce: seq(12, 0xc0), json: meta({ pasta: null, cab: R.sha256Hex(cabV1) }) },
  { nome: "nome_longo_dois_degraus", keyId: 1, nonce: seq(12, 0xd0), json: meta({ nome: "a".repeat(250) + ".jpg", caminhoRelativo: "Fotos/2026/" + "b".repeat(40), pasta: "Fotos/2026", cab: R.sha256Hex(cabV1) }) },
  { nome: "utf8_acentos_e_emoji", keyId: 1, nonce: seq(12, 0xe0), json: meta({ nome: "férias à beira-mar 🌊.jpg", pasta: "Viagens/Ilhabela", cab: R.sha256Hex(cabV2) }) },
  { nome: "key_id_2", keyId: 2, nonce: seq(12, 0xf0), json: meta({ cab: R.sha256Hex(cabV1) }) },
];
const casos = entradas.map((e) => {
  const claro = R.preencherYtmd(e.json);
  const blob = R.cifrarMetadados(claro, { mestra, keyId: e.keyId, nonce: e.nonce });
  return { nome: e.nome, keyId: e.keyId, nonceHex: hex(e.nonce), json: e.json, tamanhoJson: Buffer.byteLength(e.json, "utf8"), tamanhoPreenchido: Buffer.byteLength(claro, "utf8"), subchaveHex: hex(R.subchave(mestra, "metadados", e.keyId)), blobHex: hex(blob), blobBase64: blob.toString("base64") };
});

const base = Buffer.from(casos[0].blobHex, "hex");
const mexer = (i, x = 1) => { const c = Buffer.from(base); c[i] ^= x; return hex(c); };
const comKeyId = (k) => { const c = Buffer.from(base); c.writeUInt32BE(k, 6); return hex(c); };

const vetores = {
  descricao: "YTMD v1 (especificação, seção 6.2). Gerado por reference/gerar-vetores-ytmd.mjs a partir de reference/referencia.mjs. Valores binários em hexadecimal.",
  entradas: { mestraHex: hex(mestra) },
  preenchimento: [0, 1, 255, 256, 257, 4095, 4096].map((n) => ({ tamanhoJson: n, tamanhoPreenchido: Buffer.byteLength(R.preencherYtmd("x".repeat(n)), "utf8") })),
  cab: [
    { cabecalhoHex: hex(cabV1), sha256Hex: R.sha256Hex(cabV1) },
    { cabecalhoHex: hex(cabV2), sha256Hex: R.sha256Hex(cabV2) },
  ],
  casos,
  negativos: [
    { nome: "magia", hex: mexer(0), codigo: "magia" },
    { nome: "truncado_37_bytes", hex: hex(base.subarray(0, 37)), codigo: "truncado" },
    { nome: "versao_02", hex: mexer(4, 3), codigo: "versao" },
    { nome: "reservado_nao_zero", hex: mexer(5), codigo: "corrompido" },
    { nome: "key_id_zero", hex: comKeyId(0), codigo: "corrompido" },
    { nome: "key_id_trocado", hex: comKeyId(2), codigo: "corrompido" },
    { nome: "bit_no_nonce", hex: mexer(10), codigo: "corrompido" },
    { nome: "bit_no_texto", hex: mexer(30), codigo: "corrompido" },
    { nome: "bit_na_tag", hex: mexer(base.length - 1), codigo: "corrompido" },
  ],
};
writeFileSync(new URL("../vectors/metadados-vetores.json", import.meta.url), JSON.stringify(vetores, null, 2) + "\n");
console.log("ok", casos.length, "casos");
