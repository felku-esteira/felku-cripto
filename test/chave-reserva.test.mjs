// Chave reserva e YTRK v1 (especificação, seção 8.2): src/chave-reserva.ts (WebCrypto) contra reference/referencia.mjs (node:crypto)
// e a seção `recuperacao` de vectors/cripto-vetores.json.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import "./_registrar.mjs";
import * as R from "../reference/referencia.mjs";

const C = await import("../src/chave-reserva.ts");
const V = JSON.parse(readFileSync(new URL("../vectors/cripto-vetores.json", import.meta.url), "utf8")).recuperacao;
const H = (h) => new Uint8Array(Buffer.from(h, "hex"));
const hex = (b) => Buffer.from(b).toString("hex");
const P = C.primitivasWebCrypto(globalThis.crypto.subtle);
const E = V.entradas;
const codigoTs = (e) => /\[ytem:([a-z_]+)\]/.exec(e.message)?.[1];
const semHifen = (k) => k.replace(/-/g, "");
const ordenar = (l) => l.map((c) => `${c.simbolos}:${c.grupo ?? c.grupoConsertado}`).sort();

test("YTRK: conferência, texto da chave e KEK de cada S (módulo TS e referência)", async () => {
  assert.equal(C.ALFABETO, V.alfabeto);
  assert.equal(R.ALFABETO_RESERVA, V.alfabeto);
  for (const k of V.chaves) {
    const s = H(k.sHex);
    assert.equal(hex(C.conferencia(s)), k.conferenciaHex);
    assert.equal(hex(R.conferenciaReserva(Buffer.from(s))), k.conferenciaHex);
    assert.equal(C.textoDaChave(s), k.chave);
    assert.equal(R.chaveReserva(Buffer.from(s)), k.chave);
    assert.equal(hex(await C.kek(P, s, C.uuidParaBytes(E.userId), H(E.idChaveHex))), k.kekHex);
    assert.equal(hex(R.kekReserva(Buffer.from(s), E.userId, Buffer.from(H(E.idChaveHex)))), k.kekHex);
    assert.equal(hex(C.sDosSimbolos(semHifen(k.chave))), k.sHex);
    assert.equal(hex(R.sDaChaveReserva(k.chave)), k.sHex);
  }
});

test("YTRK: o embrulho do vetor sai igual no módulo TS e abre nos dois para a mestra", async () => {
  const s = H(V.embrulho.sHex);
  const emb = await C.embrulhar(P, { mestra: H(E.mestraHex), s, idChave: H(E.idChaveHex), nonce: H(E.nonceHex), userId: E.userId });
  assert.equal(emb.length, 84);
  assert.equal(hex(emb), V.embrulho.hex);
  assert.equal(hex(await C.abrirEmbrulho(P, { embrulho: H(V.embrulho.hex), s, userId: E.userId })), E.mestraHex);
  assert.equal(R.abrirReserva(Buffer.from(V.embrulho.hex, "hex"), Buffer.from(s), E.userId).toString("hex"), E.mestraHex);
});

test("YTRK: cada negativo é recusado com o mesmo código pelo módulo TS e pela referência", async () => {
  assert.ok(V.negativos.length >= 11);
  const s = H(V.embrulho.sHex);
  for (const n of V.negativos) {
    await assert.rejects(C.abrirEmbrulho(P, { embrulho: H(n.hex), s, userId: n.userId }), (e) => codigoTs(e) === n.codigo, `TS: ${n.nome}`);
    assert.throws(() => R.abrirReserva(Buffer.from(n.hex, "hex"), Buffer.from(s), n.userId), (e) => e.message === n.codigo, `referência: ${n.nome}`);
  }
  const outraS = Uint8Array.from(s); outraS[0] ^= 1;
  await assert.rejects(C.abrirEmbrulho(P, { embrulho: H(V.embrulho.hex), s: outraS, userId: E.userId }), (e) => codigoTs(e) === "chave_errada");
});

test("YTRK: S com os 17 bytes iguais é recusado na geração e no embrulho", async () => {
  assert.equal(C.sAceitavel(new Uint8Array(17).fill(0xff)), false);
  assert.throws(() => C.gerarS(() => new Uint8Array(17).fill(7)), (e) => codigoTs(e) === "cofre_falha");
  await assert.rejects(C.embrulhar(P, { mestra: H(E.mestraHex), s: new Uint8Array(17).fill(0xff), idChave: H(E.idChaveHex), nonce: H(E.nonceHex), userId: E.userId }), (e) => codigoTs(e) === "cofre_falha");
});

test("leitura: minúsculas, separadores e quebras de linha resultam na mesma chave", () => {
  for (const l of V.leitura) {
    const ts = C.lerChave(l.texto);
    assert.ok(ts.ok, l.texto);
    assert.deepEqual(ts.candidatos.map((c) => c.simbolos), [semHifen(l.chave)]);
    assert.deepEqual(R.lerChaveReserva(l.texto).candidatos.map((c) => c.simbolos), [semHifen(l.chave)]);
  }
  const travessao = V.leitura[0].chave.replace(/-/g, "–");
  assert.deepEqual(C.lerChave(travessao).candidatos.map((c) => c.simbolos), [semHifen(V.leitura[0].chave)]);
  assert.deepEqual(R.lerChaveReserva(travessao).candidatos.map((c) => c.simbolos), [semHifen(V.leitura[0].chave)]);
});

test("correção: um símbolo errado por grupo e dois vizinhos trocados produzem a chave entre os candidatos, com o grupo corrigido", () => {
  assert.ok(V.conserto.length >= 9);
  for (const c of V.conserto) {
    const ts = C.lerChave(c.texto);
    const ref = R.lerChaveReserva(c.texto);
    assert.ok(ts.ok && ref.candidatos, c.texto);
    assert.deepEqual(ordenar(ts.candidatos), ordenar(ref.candidatos), `mesmos candidatos: ${c.texto}`);
    const achado = ts.candidatos.find((x) => x.simbolos === semHifen(c.chave));
    assert.ok(achado, `a chave está entre os candidatos: ${c.texto}`);
    assert.equal(achado.grupoConsertado, c.grupo);
    assert.equal(C.conferenciaFecha(c.texto), false, "o texto digitado não passa na conferência");
  }
});

test("correção: só é aceito o candidato que abre o embrulho", async () => {
  const s = H(V.embrulho.sHex);
  const chave = semHifen(C.textoDaChave(s));
  const errado = chave.slice(0, 5) + (chave[5] === "2" ? "3" : "2") + chave.slice(6);
  const candidatos = C.lerChave(errado).candidatos;
  const abrem = [];
  for (const c of candidatos) {
    try { await C.abrirEmbrulho(P, { embrulho: H(V.embrulho.hex), s: C.sDosSimbolos(c.simbolos), userId: E.userId }); abrem.push(c.simbolos); } catch { /* candidato recusado pela tag */ }
  }
  assert.deepEqual(abrem, [chave]);
});

test("recusa: caractere fora do alfabeto (com o grupo) e tamanho errado", () => {
  for (const r of V.recusa) {
    const ts = C.lerChave(r.texto);
    const ref = R.lerChaveReserva(r.texto);
    assert.equal(ts.ok, false);
    assert.equal(ts.codigo, r.codigo, r.texto);
    assert.equal(ref.codigo, r.codigo, r.texto);
    if (r.grupo) { assert.equal(ts.grupo, r.grupo); assert.equal(ref.grupo, r.grupo); }
    if (r.faltam) assert.equal(ts.faltam, r.faltam);
    if (r.sobram) assert.equal(ts.sobram, r.sobram);
  }
});
