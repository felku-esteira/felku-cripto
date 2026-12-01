// Gera vectors/cripto-pq-vetores.json (YTPK v1, YTKE v1 e YTEC v3). Gera os vetores: node reference/gerar-vetores-pq.mjs
// Os valores de entrada são FIXOS; o teste test/pq-ytec3.test.mjs confere a saída contra o escritor do módulo E contra uma referência em node:crypto.
import "../_registrar.mjs";
import { writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
const K = await import("../src/kem-hibrido.ts");
const Y = await import("../src/ytec-v3.ts");
const hex = (b) => Buffer.from(b).toString("hex");
const H = (h) => new Uint8Array(Buffer.from(h, "hex"));
const sha = (b) => createHash("sha256").update(b).digest("hex");
const mestra = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const aleatorio = "a5".repeat(32) + "5a".repeat(32);
const chaveArquivo = "c0".repeat(32);
const nonceBase = "0102030405060708";
const userId = "u-1";
const plano = (n) => hex(new Uint8Array(n).map((_, i) => (i * 7 + 3) & 255));
const casos = [];
for (const [nome, esquema] of [["x25519-mlkem768", K.ESQUEMA_X25519_MLKEM768], ["x25519-mlkem1024", K.ESQUEMA_X25519_MLKEM1024]]) {
  for (const n of [0, 150]) {
    const keyId = 1;
    const par = K.parDaMestra(H(mestra), esquema, keyId);
    const log2 = 6;
    const objeto = Y.escreverObjetoV3(H(plano(n)), { pub: par.publica, userId, chaveArquivo: H(chaveArquivo), nonceBase: H(nonceBase), log2, aleatorio: () => H(aleatorio) });
    const nucleo = objeto.subarray(0, 52);
    const aadEnvelope = hex(Buffer.concat([nucleo, Buffer.from(userId)]));
    const ytke = K.selarEnvelope(par.publica, { uso: "ytem/v3/selo/arquivo", aad: H(aadEnvelope), claro: H(chaveArquivo), aleatorio: () => H(aleatorio) });
    const ini = Y.lerEstruturaV3(objeto).inicioBlocos;
    casos.push({
      nome: `${nome}-${n}b`, esquema, keyId, mestra, userId, chaveArquivo, nonceBase, aleatorio, log2, plano: plano(n),
      ytpk: hex(par.publica.bruto), ytpkSha256: sha(par.publica.bruto), aadEnvelope, ytkeArquivo: hex(ytke),
      objeto: hex(objeto), objetoSha256: sha(objeto), inicioBlocos: ini,
      negativos: [
        { nome: "magia", pos: 0, xor: 1, codigo: "magia" }, { nome: "versao", pos: 4, xor: 1, codigo: "versao" }, { nome: "tipo", pos: 5, xor: 0x80, codigo: "bloco" },
        { nome: "compromisso (entra na AAD do envelope)", pos: 20, xor: 1, codigo: "selo" }, { nome: "tam_env", pos: 53, xor: 1, codigo: "corrompido" },
        { nome: "ct_PQ do envelope", pos: 70, xor: 1, codigo: "selo" }, { nome: "tag do ultimo bloco", pos: objeto.length - 1, xor: 1, codigo: "bloco" },
        { nome: "byte a mais no fim", pos: "fim+1", xor: 0, codigo: "bloco" },
      ],
    });
  }
}
const saida = {
  descricao: "Vetores YTPK v1, YTKE v1 e YTEC v3 (docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md, seção 12). Todos os valores em hexadecimal minúsculo. Entradas fixas: mestra, aleatório (64 bytes = 32 do ML-KEM encapsulate + 32 da efêmera X25519), chave do arquivo, nonce base. log2 = 6 (blocos de 64 bytes). Gerado por reference/gerar-vetores-pq.mjs.",
  aviso: "Só para teste. Nenhum destes valores é segredo de ninguém.",
  casos,
};
writeFileSync(new URL("../vectors/cripto-pq-vetores.json", import.meta.url), JSON.stringify(saida, null, 1) + "\n");
console.log("casos:", casos.length);
