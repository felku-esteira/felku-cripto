// Formato do objeto cifrado (docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md) contra os vetores que o Swift e o Kotlin têm de reproduzir. Só node:crypto.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { createDecipheriv } from "node:crypto";
import * as R from "../reference/referencia.mjs";

const V = JSON.parse(readFileSync(new URL("../vectors/cripto-vetores.json", import.meta.url), "utf8"));
const H = (h) => Buffer.from(h, "hex");
const mestra = H(V.entradas.mestraHex);
const chaveArquivo = H(V.entradas.chaveArquivoHex);
const padrao = (n) => Buffer.from(Array.from({ length: n }, (_, i) => i % 251));
const falha = (f, motivo) => assert.throws(f, motivo ? (e) => (motivo instanceof RegExp ? motivo.test(e.message) : e.message === motivo) : undefined);

// Constrói o objeto de um vetor a partir das ENTRADAS (não do hexa pronto), para provar que as entradas geram a saída.
function reconstruir(v) {
  const plano = v.planoHex !== undefined ? H(v.planoHex) : padrao(v.tamanhoPlano);
  const cab = R.montarCabecalho({ mestra, keyId: V.entradas.keyId, chaveArquivo, nonceBase: H(V.entradas.nonceBaseHex), nonceEnvelope: H(V.entradas.nonceEnvelopeHex), tipo: v.tipo, log2: v.log2 });
  return { plano, cab, obj: R.cifrar(plano, { cabecalho: cab, chaveArquivo }) };
}

test("vetores: as subchaves HKDF batem (envelope, meta, dedup)", () => {
  for (const uso of ["envelope", "meta", "dedup"]) assert.equal(R.subchave(mestra, uso, 1).toString("hex"), V.subchaves[uso], uso);
  assert.notEqual(V.subchaves.envelope, V.subchaves.meta);
  assert.notEqual(R.subchave(mestra, "meta", 1).toString("hex"), R.subchave(mestra, "meta", 2).toString("hex"), "outra geração, outra subchave");
});

test("vetores: cada objeto reconstruído das entradas tem o cabeçalho, o tamanho e o SHA-256 do vetor", () => {
  assert.ok(V.objetos.length >= 7);
  for (const v of V.objetos) {
    const { plano, cab, obj } = reconstruir(v);
    assert.equal(cab.length, 80, v.nome);
    assert.equal(cab.toString("hex"), v.cabecalhoHex, `cabeçalho de ${v.nome}`);
    assert.equal(obj.length, v.tamanhoObjeto, `tamanho de ${v.nome}`);
    assert.equal(R.sha256Hex(obj), v.sha256Objeto, `sha256 de ${v.nome}`);
    if (v.objetoHex) assert.equal(obj.toString("hex"), v.objetoHex, `bytes de ${v.nome}`);
    assert.ok(R.decifrar(obj, mestra).equals(plano), `volta ao original: ${v.nome}`);
  }
});

test("vetores: o objeto em hexa do vetor decifra para o texto claro do vetor (o que o Kotlin recebe pronto)", () => {
  const pequenos = V.objetos.filter((v) => v.objetoHex && v.planoHex !== undefined);
  assert.ok(pequenos.length >= 4);
  for (const v of pequenos) assert.equal(R.decifrar(H(v.objetoHex), mestra).toString("hex"), v.planoHex, v.nome);
});

test("layout: tamanho = 80 + n_blocos × 16 + original, com bloco final sempre presente (vazio = só a tag)", () => {
  const por = Object.fromEntries(V.objetos.map((v) => [v.nome, v]));
  assert.equal(por.vazio.tamanhoObjeto, 80 + 16);
  assert.equal(por.quatro_MiB_exatos.tamanhoObjeto, 80 + 16 + 4 * 1048576, "4 MiB exatos = UM bloco cheio e final");
  assert.equal(por.quatro_MiB_mais_dez_dois_blocos.tamanhoObjeto, 80 + 2 * 16 + 4 * 1048576 + 10);
  assert.equal(por.blocos_de_64_bytes_multiplo_exato.tamanhoObjeto, 80 + 2 * 16 + 128);
  assert.equal(R.intervaloDoBloco(1).inicio, 80 + 4194304 + 16);
});

test("o último bloco é marcado: tem final=1 na AAD, e só ele", () => {
  const { obj, cab } = reconstruir(V.objetos.find((v) => v.nome === "blocos_de_64_bytes_tres_blocos_ultimo_curto"));
  const h = R.abrirCabecalho(obj, mestra);
  const abrir = (i, ini, fim, final) => {
    const d = createDecipheriv("aes-256-gcm", h.chaveArquivo, Buffer.concat([h.nonceBase, Buffer.from([0, 0, 0, i])]));
    d.setAAD(Buffer.concat([cab, Buffer.from([final])]));
    d.setAuthTag(obj.subarray(fim - 16, fim));
    return Buffer.concat([d.update(obj.subarray(ini, fim - 16)), d.final()]);
  };
  const b0 = 80, b1 = 80 + 80, b2 = 80 + 160;
  assert.doesNotThrow(() => abrir(0, b0, b1, 0));
  assert.throws(() => abrir(0, b0, b1, 1), "bloco do meio com final=1 não autentica");
  assert.doesNotThrow(() => abrir(2, b2, obj.length, 1));
  assert.throws(() => abrir(2, b2, obj.length, 0), "último bloco com final=0 não autentica");
});

// ---- o que TEM de falhar (cada um morde: se a referência deixasse passar, estas linhas denunciariam) ----
const trio = () => reconstruir(V.objetos.find((v) => v.nome === "blocos_de_64_bytes_tres_blocos_ultimo_curto")).obj;

test("falha: truncar o último bloco no meio, ou cortar o objeto na fronteira de um bloco (a versão sem o bloco final)", () => {
  const o = trio();
  falha(() => R.decifrar(o.subarray(0, o.length - 5), mestra));
  falha(() => R.decifrar(o.subarray(0, 80 + 80 + 80), mestra), /./); // dois blocos inteiros, sem o final: o "último" visto é o bloco 1 com final=0
  falha(() => R.decifrar(o.subarray(0, 80 + 80), mestra));
  falha(() => R.decifrar(o.subarray(0, 80 + 8), mestra), "truncado");
});

test("falha: tag errada (qualquer bit da tag de qualquer bloco)", () => {
  const o = trio();
  for (const pos of [80 + 63 + 1, 80 + 80 + 63 + 1, o.length - 1]) {
    const c = Buffer.from(o);
    c[pos] ^= 1;
    falha(() => R.decifrar(c, mestra));
  }
});

test("falha: texto cifrado adulterado (um bit em cada bloco)", () => {
  const o = trio();
  for (const pos of [80, 80 + 80 + 3, 80 + 160 + 2]) {
    const c = Buffer.from(o);
    c[pos] ^= 0x80;
    falha(() => R.decifrar(c, mestra));
  }
});

test("falha: trocar o nonce (base, no cabeçalho) ou o nonce do envelope", () => {
  const o = trio();
  for (const pos of [12, 19, 20, 31]) {
    const c = Buffer.from(o);
    c[pos] ^= 1;
    falha(() => R.decifrar(c, mestra));
  }
});

test("falha: qualquer byte do cabeçalho alterado (magia, versão, tipo, bloco, key_id, envelope)", () => {
  const o = trio();
  const esperado = { 0: "magia", 4: "versao" };
  for (let pos = 0; pos < 80; pos++) {
    const c = Buffer.from(o);
    c[pos] ^= 1;
    falha(() => R.decifrar(c, mestra), esperado[pos]);
  }
});

test("falha: blocos fora de ordem ou repetidos", () => {
  const o = trio();
  const b = (i) => o.subarray(80 + i * 80, i === 2 ? o.length : 80 + (i + 1) * 80);
  falha(() => R.decifrar(Buffer.concat([o.subarray(0, 80), b(1), b(0), b(2)]), mestra));
  falha(() => R.decifrar(Buffer.concat([o.subarray(0, 80), b(0), b(0), b(2)]), mestra));
});

test("falha: mestra errada não abre o envelope (chave_errada) nem os metadados", () => {
  const o = trio();
  const outra = Buffer.from(mestra);
  outra[0] ^= 1;
  falha(() => R.decifrar(o, outra));
  const blob = H(V.meta.blobHex);
  falha(() => R.decifrarMeta(blob, outra));
  assert.equal(R.decifrarMeta(blob, mestra), V.meta.json);
});

test("falha: metadados adulterados, com a geração trocada ou versão desconhecida", () => {
  const blob = H(V.meta.blobHex);
  for (const pos of [0, 1, 4, 5, 16, 17, blob.length - 1]) {
    const c = Buffer.from(blob);
    c[pos] ^= 1;
    falha(() => R.decifrarMeta(c, mestra));
  }
});

test("a mesma mestra e o mesmo original dão o mesmo hash_conta; outra mestra, outro valor; o SHA-256 do original não aparece", () => {
  const plano = H(V.hashConta.planoHex);
  assert.equal(R.hashConta(plano, mestra, 1), V.hashConta.hmacHex);
  const outra = Buffer.from(mestra);
  outra[31] ^= 1;
  assert.notEqual(R.hashConta(plano, outra, 1), V.hashConta.hmacHex);
  assert.notEqual(V.hashConta.hmacHex, R.sha256Hex(plano));
  assert.notEqual(R.hashConta(plano, mestra, 2), V.hashConta.hmacHex, "outra geração");
});

test("kit: a mestra de 00..1f dá o vetor oficial do BIP39, nos dois idiomas, e volta", () => {
  assert.equal(V.kit.en.join(" "), "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch range attend journey unaware");
  for (const idioma of ["en", "pt"]) {
    const w = R.mestraParaPalavras(mestra, idioma);
    assert.deepEqual(w, V.kit[idioma]);
    assert.equal(w.length, 24);
    assert.ok(R.palavrasParaMestra(w, idioma).equals(mestra));
    assert.ok(R.palavrasParaMestra(w.map((x) => x.toUpperCase()), idioma).equals(mestra), "maiúscula não importa");
  }
  assert.ok(R.palavrasParaMestra(R.mestraParaPalavras(mestra, "pt").map((x) => x.normalize("NFD").replace(/[̀-ͯ]/g, "")), "pt").equals(mestra), "acento não importa");
});

test("kit: checksum errado, palavra fora da lista e número errado de palavras falham", () => {
  const w = [...V.kit.en];
  falha(() => R.palavrasParaMestra([...w.slice(0, 23), "zoo"], "en"), "checksum");
  falha(() => R.palavrasParaMestra([...w.slice(0, 23), "felku"], "en"), "palavra");
  falha(() => R.palavrasParaMestra(w.slice(0, 23), "en"), "palavras");
  falha(() => R.palavrasParaMestra([w[1], w[0], ...w.slice(2)], "en"), "checksum");
});

test("as listas BIP39 do repositório são as oficiais (2048 palavras, sem repetição; SHA-256 conhecido do inglês)", () => {
  const en = readFileSync(new URL("../vectors/bip39/english.txt", import.meta.url));
  assert.equal(R.sha256Hex(en), "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
  for (const n of ["english", "portuguese"]) {
    const l = readFileSync(new URL(`../vectors/bip39/${n}.txt`, import.meta.url), "utf8").trim().split("\n");
    assert.equal(l.length, 2048, n);
    assert.equal(new Set(l).size, 2048, n);
  }
});

test("vetores: o arquivo gerado é o que o gerador produz hoje (não ficou velho)", async () => {
  const { execFileSync } = await import("node:child_process");
  const antes = readFileSync(new URL("../vectors/cripto-vetores.json", import.meta.url), "utf8");
  execFileSync(process.execPath, [new URL("../reference/gerar-vetores.mjs", import.meta.url).pathname], { stdio: "pipe" });
  assert.equal(readFileSync(new URL("../vectors/cripto-vetores.json", import.meta.url), "utf8"), antes);
});
