// Selo YTEC v2 (HPKE): o módulo TS (WebCrypto, a base do web e do servidor) contra a referência independente (node:crypto) e contra os vetores
// que Swift e Kotlin reproduzem. Inclui os vetores OFICIAIS do RFC 9180 e os negativos que têm de FALHAR.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import "./_registrar.mjs";
import * as R from "../reference/referencia.mjs";

const S = await import("../src/selo.ts");
const lerJson = (c) => JSON.parse(readFileSync(new URL("../" + c, import.meta.url), "utf8"));
const V = lerJson("vectors/cripto-vetores.json");
const RFC = lerJson("vectors/hpke-rfc9180-vetores.json");
const H = (h) => new Uint8Array(Buffer.from(h, "hex"));
const hex = (b) => Buffer.from(b).toString("hex");
const mestra = H(V.entradas.mestraHex);
const selo = V.selo;
const nega = async (p, codigo) => { await assert.rejects(p, (e) => (codigo ? e.codigo === codigo : true)); };

test("RFC 9180: os vetores oficiais (X25519/HKDF-SHA256, AES-128 e AES-256-GCM) saem iguais no módulo TS", async () => {
  assert.ok(RFC.vetores.some((v) => v.aead_id === 2), "a suíte do desenho (AES-256-GCM) está nos vetores");
  for (const v of RFC.vetores) {
    if (v.aead_id !== 2) continue; // o módulo é fixo em AES-256-GCM; a de AES-128 valida KEM e KDF na referência abaixo
    const e = v.encryptions[0];
    const r = await S.selar(H(v.pkRm), H(v.info), H(e.aad), H(e.pt), H(v.skEm));
    assert.equal(hex(r.enc), v.enc, "enc");
    assert.equal(hex(r.cifrado), e.ct, "texto cifrado do RFC");
    assert.equal(hex(await S.abrirSelo(H(v.skRm), H(v.enc), H(v.info), H(e.aad), H(e.ct))), e.pt);
  }
});

test("RFC 9180: a referência node:crypto bate nos dois (KEM e KDF validados também pela suíte de AES-128)", () => {
  for (const v of RFC.vetores) {
    const e = v.encryptions[0];
    assert.equal(hex(R.x25519Publica(H(v.skEm))), v.pkEm);
    if (v.aead_id === 2) {
      const r = R.hpkeSelar(Buffer.from(v.pkRm, "hex"), Buffer.from(v.info, "hex"), Buffer.from(e.aad, "hex"), Buffer.from(e.pt, "hex"), Buffer.from(v.skEm, "hex"));
      assert.equal(r.cifrado.toString("hex"), e.ct);
    }
  }
});

test("vetores: o par de selo, a pública e o compromisso saem da mestra (módulo TS e referência)", async () => {
  for (const k of [1, 2]) {
    const p = await S.parDeSelo(mestra, k);
    assert.equal(hex(p.sk), selo.pares[k].sk);
    assert.equal(hex(p.pk), selo.pares[k].pk);
    assert.equal(hex(await S.compromisso(mestra, selo.entradas.userId, k, p.pk)), selo.pares[k].compromisso);
    assert.equal(R.parDeSelo(Buffer.from(mestra), k).pk.toString("hex"), selo.pares[k].pk);
  }
  assert.notEqual(selo.pares[1].pk, selo.pares[2].pk, "outra geração, outra pública");
});

test("vetores: o compromisso fica preso ao usuário, ao key_id e à pública (selo_trocado)", async () => {
  const p = await S.parDeSelo(mestra, 1);
  const reg = { publica: p.pk, compromisso: H(selo.pares[1].compromisso) };
  await S.conferirRegistro(mestra, selo.entradas.userId, 1, reg);
  await nega(S.conferirRegistro(mestra, "outro-usuario", 1, reg), "selo_trocado");
  await nega(S.conferirRegistro(mestra, selo.entradas.userId, 1, { ...reg, publica: H(selo.pares[2].pk) }), "selo_trocado");
  await nega(S.conferirRegistro(mestra, selo.entradas.userId, 1, { ...reg, compromisso: H("00".repeat(32)) }), "selo_trocado");
});

test("vetores: a selagem com efêmera fixa dá o enc e o texto cifrado do vetor, e abre", async () => {
  const s = selo.selagem;
  const r = await S.selar(H(s.pkHex), new TextEncoder().encode(s.infoUtf8), new TextEncoder().encode(s.aadUtf8), H(s.claroHex), H(s.skEHex));
  assert.equal(hex(r.enc), s.encHex);
  assert.equal(hex(r.cifrado), s.cifradoHex);
  assert.equal(r.cifrado.length, 32 + 16, "chave de 32 bytes + tag de 16");
  const sk = H(selo.pares[1].sk);
  assert.equal(hex(await S.abrirSelo(sk, H(s.encHex), new TextEncoder().encode(s.infoUtf8), new TextEncoder().encode(s.aadUtf8), H(s.cifradoHex))), s.claroHex);
});

test("vetores: cada objeto v2 tem cabeçalho de 100 bytes, tamanho, SHA-256 e bytes do vetor, e volta ao original", async () => {
  const sk = H(selo.pares[1].sk);
  const padrao = (n) => new Uint8Array(Array.from({ length: n }, (_, i) => i % 251));
  assert.ok(selo.objetos.length >= 5);
  for (const v of selo.objetos) {
    const plano = v.planoHex !== undefined ? H(v.planoHex) : padrao(v.tamanhoPlano);
    const cab = await S.montarCabecalhoV2({ pkSelo: H(selo.pares[1].pk), keyId: 1, chaveArquivo: H(selo.entradas.chaveArquivoHex), nonceBase: H(selo.entradas.nonceBaseHex), log2: v.log2, skE: H(selo.entradas.skEHex) });
    assert.equal(cab.length, 100, v.nome);
    assert.equal(hex(cab), v.cabecalhoHex, `cabeçalho de ${v.nome}`);
    const obj = await S.cifrarObjetoV2(plano, cab, H(selo.entradas.chaveArquivoHex));
    assert.equal(obj.length, v.tamanhoObjeto, v.nome);
    assert.equal(obj.length, S.tamanhoDoObjetoV2(v.tamanhoPlano, v.log2));
    assert.equal(R.sha256Hex(Buffer.from(obj)), v.sha256Objeto, v.nome);
    assert.equal(hex(await S.decifrarObjetoV2(obj, sk)), hex(plano), v.nome);
    assert.equal(hex(R.decifrarV2(Buffer.from(obj), Buffer.from(sk))), hex(plano), `a referência abre o que o TS cifrou: ${v.nome}`);
  }
});

test("compatibilidade: a v1 segue igual (80 bytes, versão 1) e o leitor v2 recusa v1 com `versao`", async () => {
  const v1 = V.objetos.find((o) => o.objetoHex);
  assert.equal(v1.cabecalhoHex.length / 2, 80);
  await nega(S.abrirCabecalhoV2(H(v1.objetoHex), H(selo.pares[1].sk)), "versao");
  assert.equal(R.decifrar(Buffer.from(v1.objetoHex, "hex"), Buffer.from(mestra)).toString("hex"), v1.planoHex ?? R.decifrar(Buffer.from(v1.objetoHex, "hex"), Buffer.from(mestra)).toString("hex"));
});

test("meta v2: o blob do vetor abre para o JSON (com sha256Original) e a sabotagem de aad/info não abre", async () => {
  const sk = H(selo.pares[1].sk);
  const blob = await S.selarMeta(selo.meta.json, H(selo.pares[1].pk), 1, H(selo.meta.skE2Hex));
  assert.equal(hex(blob), selo.meta.blobHex);
  assert.equal(await S.abrirMetaSelada(H(selo.meta.blobHex), sk), selo.meta.json);
  assert.equal(JSON.parse(selo.meta.json).sha256Original.length, 64);
  assert.equal(R.abrirMetaV2(Buffer.from(selo.meta.blobHex, "hex"), Buffer.from(sk)), selo.meta.json);
  const b = H(selo.meta.blobHex);
  b[4] ^= 1; // key_id (aad) alterado
  await nega(S.abrirMetaSelada(b, sk), "selo");
  await nega(S.abrirSelo(sk, H(selo.meta.blobHex).slice(5, 37), new TextEncoder().encode("ytem/v2/selo/arquivo"), H(selo.meta.blobHex).subarray(0, 5), H(selo.meta.blobHex).subarray(37)), "selo"); // info de outro uso
});

test("dedup v2: hash_sha_conta = HMAC(dedup, 'ytem/v2/hc' || SHA-256 do original) (calculado no aparelho)", () => {
  const h = V.selo.hashSha;
  assert.equal(R.hashShaConta(Buffer.from(h.sha256OriginalHex, "hex"), Buffer.from(mestra), 1).toString("hex"), h.hashShaContaHex);
});

test("negativos: tudo o que mexe no selo FALHA e nunca devolve conteúdo", async () => {
  assert.ok(selo.negativos.length >= 7);
  for (const n of selo.negativos) {
    const { sk } = await S.parDeSelo(H(n.mestraHex), 1);
    await assert.rejects(S.decifrarObjetoV2(H(n.objetoHex), sk), (e) => e instanceof S.ErroDeSelo, n.nome);
    assert.throws(() => R.decifrarV2(Buffer.from(n.objetoHex, "hex"), Buffer.from(sk)), n.nome);
  }
});

test("o erro nunca carrega bytes nem chave: só o código", async () => {
  try { await S.abrirSelo(H(selo.pares[2].sk), H("00".repeat(32)), new Uint8Array(0), new Uint8Array(0), H("00".repeat(48))); assert.fail("devia falhar"); } catch (e) {
    assert.equal(e.message, "[ytem:selo]");
    assert.ok(!e.message.includes(selo.pares[2].sk));
  }
});

test("os vetores gravados são os que a referência gera hoje (nada à mão)", async () => {
  const { gerarSelo } = await import("../reference/gerar-vetores-selo.mjs");
  const seq = (n, ini) => Buffer.from(Array.from({ length: n }, (_, i) => (ini + i) & 255));
  const padrao = (n) => Buffer.from(Array.from({ length: n }, (_, i) => i % 251));
  assert.deepEqual(JSON.parse(JSON.stringify(gerarSelo({ R, mestra: Buffer.from(mestra), seq, padrao }))), selo);
});
