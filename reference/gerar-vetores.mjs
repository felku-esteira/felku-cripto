// Gera vectors/cripto-vetores.json a partir de reference/referencia.mjs, com entradas fixas. Implementações independentes devem reproduzir cada saída.
// Uso: node reference/gerar-vetores.mjs (test/formato.test.mjs confere que o arquivo corresponde à saída atual)
import { writeFileSync } from "node:fs";
import * as R from "./referencia.mjs";

const seq = (n, ini) => Buffer.from(Array.from({ length: n }, (_, i) => (ini + i) & 255));
const mestra = seq(32, 0x00);
const chaveArquivo = seq(32, 0x20);
const nonceBase = seq(8, 0xa0);
const nonceEnvelope = seq(12, 0xb0);
const hex = (b) => Buffer.from(b).toString("hex");
const cab = (log2, tipo = 0) => R.montarCabecalho({ mestra, keyId: 1, chaveArquivo, nonceBase, nonceEnvelope, tipo, log2 });
const padrao = (n) => Buffer.from(Array.from({ length: n }, (_, i) => i % 251));

function caso(nome, plano, log2, tipo = 0) {
  const c = cab(log2, tipo);
  const obj = R.cifrar(plano, { cabecalho: c, chaveArquivo });
  const base = { nome, log2, tipo, planoHex: plano.length <= 300 ? hex(plano) : undefined, tamanhoPlano: plano.length, cabecalhoHex: hex(c), tamanhoObjeto: obj.length, sha256Objeto: R.sha256Hex(obj) };
  if (obj.length <= 700) base.objetoHex = hex(obj);
  return base;
}

const texto = Buffer.from("Felku Cloud: olá, cofre!", "utf8");
const meta = JSON.stringify({ v: 1, nome: "IMG_0001.HEIC", data: "2026-11-26T10:00:00.000Z", tipo: "foto", mime: "image/heic", largura: 4032, altura: 3024, duracaoMs: null, tamanhoOriginal: 2048000, origem: "galeria" });
const nonceMeta = seq(12, 0xc0);
const blobMeta = R.cifrarMeta(meta, { mestra, keyId: 1, nonce: nonceMeta });
const planoDedup = Buffer.from("conteúdo do original", "utf8");

const v = {
  descricao: "Vetores do formato docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md (versão 1). Gerado por reference/gerar-vetores.mjs. Tudo em hexadecimal.",
  entradas: { mestraHex: hex(mestra), keyId: 1, chaveArquivoHex: hex(chaveArquivo), nonceBaseHex: hex(nonceBase), nonceEnvelopeHex: hex(nonceEnvelope), nonceMetaHex: hex(nonceMeta) },
  subchaves: Object.fromEntries(["envelope", "meta", "dedup"].map((u) => [u, hex(R.subchave(mestra, u, 1))])),
  objetos: [
    caso("texto_um_bloco_4MiB", texto, 22),
    caso("vazio", Buffer.alloc(0), 22),
    caso("blocos_de_64_bytes_tres_blocos_ultimo_curto", padrao(64 * 2 + 10), 6),
    caso("blocos_de_64_bytes_multiplo_exato", padrao(64 * 2), 6),
    caso("miniatura_um_bloco", texto, 22, 1),
    { ...caso("quatro_MiB_exatos", padrao(4 * 1024 * 1024), 22), observacao: "bloco cheio e único: é o final (final=1)" },
    { ...caso("quatro_MiB_mais_dez_dois_blocos", padrao(4 * 1024 * 1024 + 10), 22), observacao: "o primeiro bloco tem final=0 e o segundo final=1" },
  ],
  padraoDoPlano: "plano[i] = i mod 251 (só nos casos sem planoHex)",
  meta: { json: meta, blobHex: hex(blobMeta), blobBase64: blobMeta.toString("base64") },
  hashConta: { planoHex: hex(planoDedup), hmacHex: R.hashConta(planoDedup, mestra, 1) },
  kit: { en: R.mestraParaPalavras(mestra, "en"), pt: R.mestraParaPalavras(mestra, "pt") },
  recuperacao: vetoresDaRecuperacao(),
};
v.selo = (await import("./gerar-vetores-selo.mjs")).gerarSelo({ R, mestra, seq, padrao });
// ---- chave reserva e embrulho YTRK v1 (especificação, seção 8.2). Entradas fixas; S é um valor de teste.
function vetoresDaRecuperacao() {
  const userId = "00000000-0000-4000-8000-000000000001";
  const outraConta = "00000000-0000-4000-8000-000000000002";
  const idChave = seq(16, 0xa0);
  const nonce = seq(12, 0x30);
  const ss = [seq(17, 0x00), Buffer.alloc(17, 0xff), Buffer.from("8f3a1c5e7b9d204681acef13572468bd9e", "hex")];
  const chaves = ss.map((s) => ({ sHex: hex(s), conferenciaHex: hex(R.conferenciaReserva(s)), chave: R.chaveReserva(s), kekHex: hex(R.kekReserva(s, userId, idChave)) }));
  const emb = R.embrulharReserva({ mestra, s: ss[0], idChave, nonce, userId });
  const k3 = chaves[2].chave;
  const simb = k3.replace(/-/g, "");
  const A = R.ALFABETO_RESERVA;
  const trocar = (t, i, ch) => t.slice(0, i) + ch + t.slice(i + 1);
  const proximo = (ch) => A[(A.indexOf(ch) + 1) % 32];
  const conserto = [];
  for (let g = 1; g <= 8; g++) { const i = (g - 1) * 4 + 1; conserto.push({ texto: trocar(simb, i, proximo(simb[i])), chave: k3, grupo: g }); }
  const inv = 9; // inverte as posições 9 e 10 (grupo 3)
  conserto.push({ texto: simb.slice(0, inv) + simb[inv + 1] + simb[inv] + simb.slice(inv + 2), chave: k3, grupo: 3, observacao: "dois vizinhos invertidos" });
  const mexer = (b, i, x = 1) => { const c = Buffer.from(b); c[i] ^= x; return c; };
  const negativos = [
    { nome: "outra_conta", hex: hex(emb), userId: outraConta, codigo: "chave_errada" },
    { nome: "id_chave_trocado_no_cabecalho", hex: hex(mexer(emb, 8)), userId, codigo: "chave_errada" },
    { nome: "bit_no_nonce", hex: hex(mexer(emb, 24)), userId, codigo: "chave_errada" },
    { nome: "bit_na_tag", hex: hex(mexer(emb, 83)), userId, codigo: "chave_errada" },
    { nome: "bit_no_texto", hex: hex(mexer(emb, 40)), userId, codigo: "chave_errada" },
    { nome: "versao_02", hex: hex(mexer(emb, 4, 3)), userId, codigo: "versao" },
    { nome: "algoritmo_02", hex: hex(mexer(emb, 5, 3)), userId, codigo: "versao" },
    { nome: "magia_errada", hex: hex(mexer(emb, 0)), userId, codigo: "magia" },
    { nome: "reservado_nao_zero", hex: hex(mexer(emb, 7)), userId, codigo: "corrompido" },
    { nome: "83_bytes", hex: hex(emb.subarray(0, 83)), userId, codigo: "corrompido" },
    { nome: "85_bytes", hex: hex(Buffer.concat([emb, Buffer.from([0])])), userId, codigo: "corrompido" },
  ];
  return {
    descricao: "Chave reserva (32 símbolos: S de 17 bytes + 3 de conferência) e embrulho YTRK v1 de 84 bytes. KEK = HKDF-SHA256(S, 'ytem/cripto/v1', 'ytem/v1/recuperacao/kek' || 00 || user_id || id_chave). AAD = bytes 0-35 || user_id.",
    alfabeto: A,
    entradas: { userId, idChaveHex: hex(idChave), nonceHex: hex(nonce), mestraHex: hex(mestra) },
    chaves,
    embrulho: { sHex: hex(ss[0]), hex: hex(emb) },
    leitura: [
      { texto: k3.toLowerCase(), chave: k3 },
      { texto: simb.match(/.{1,3}/g).join(" - "), chave: k3 },
      { texto: k3.replace(/-/g, "\n") + "\n", chave: k3 },
      { texto: " " + k3.replace(/-/g, ".") + " ", chave: k3 },
    ],
    conserto,
    recusa: [
      { texto: trocar(simb, 4, "0"), codigo: "chave_caractere", grupo: 2 },
      { texto: trocar(simb, 13, "O"), codigo: "chave_caractere", grupo: 4 },
      { texto: trocar(simb, 22, "1"), codigo: "chave_caractere", grupo: 6 },
      { texto: trocar(simb, 31, "I"), codigo: "chave_caractere", grupo: 8 },
      { texto: simb.slice(0, 31), codigo: "chave_tamanho", faltam: 1 },
      { texto: simb + "2", codigo: "chave_tamanho", sobram: 1 },
    ],
    negativos,
  };
}

writeFileSync(new URL("../vectors/cripto-vetores.json", import.meta.url), JSON.stringify(v, null, 2) + "\n");
console.log("ok", v.objetos.length, "objetos");
