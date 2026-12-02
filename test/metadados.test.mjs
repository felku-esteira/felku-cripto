// YTMD v1 (especificação, seção 6.2): src/metadados.ts (WebCrypto) contra reference/referencia.mjs (node:crypto) e vectors/metadados-vetores.json.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import "./_registrar.mjs";
import * as R from "../reference/referencia.mjs";

const M = await import("../src/metadados.ts");
const V = JSON.parse(readFileSync(new URL("../vectors/metadados-vetores.json", import.meta.url), "utf8"));
const H = (h) => new Uint8Array(Buffer.from(h, "hex"));
const hex = (b) => Buffer.from(b).toString("hex");
const mestra = H(V.entradas.mestraHex);
const P = M.primitivasWebCrypto();
const codigoTs = (e) => /\[ytem:([a-z_]+)\]/.exec(e.message)?.[1];

test("YTMD: subchave, preenchimento e blob de cada caso; o módulo TS e a referência produzem os mesmos bytes", async () => {
  assert.ok(V.casos.length >= 4);
  for (const c of V.casos) {
    assert.equal(R.subchave(Buffer.from(mestra), "metadados", c.keyId).toString("hex"), c.subchaveHex, c.nome);
    const preenchidoTs = M.preencher(c.json);
    assert.equal(preenchidoTs, R.preencherYtmd(c.json), `preenchimento: ${c.nome}`);
    assert.equal(Buffer.byteLength(preenchidoTs, "utf8"), c.tamanhoPreenchido, c.nome);
    assert.equal(c.tamanhoPreenchido % 256, 0);
    const blob = await M.cifrarYtmd(P, mestra, preenchidoTs, c.keyId, H(c.nonceHex));
    assert.equal(hex(blob), c.blobHex, `blob do módulo TS: ${c.nome}`);
    assert.equal(M.paraBase64(blob), c.blobBase64, c.nome);
    assert.equal(R.cifrarMetadados(R.preencherYtmd(c.json), { mestra: Buffer.from(mestra), keyId: c.keyId, nonce: Buffer.from(H(c.nonceHex)) }).toString("hex"), c.blobHex, `blob da referência: ${c.nome}`);
    assert.equal((await M.decifrarYtmd(P, mestra, H(c.blobHex))).trimEnd(), c.json, `TS abre: ${c.nome}`);
    assert.equal(R.decifrarMetadados(Buffer.from(c.blobHex, "hex"), Buffer.from(mestra)).trimEnd(), c.json, `referência abre: ${c.nome}`);
    assert.ok(M.tamanhoYtmdValido(blob.length), c.nome);
  }
});

test("YTMD: tabela de preenchimento (mínimo 256, múltiplos de 256, máximo 4096)", () => {
  for (const p of V.preenchimento) {
    assert.equal(Buffer.byteLength(M.preencher("x".repeat(p.tamanhoJson)), "utf8"), p.tamanhoPreenchido, `${p.tamanhoJson}`);
    assert.equal(Buffer.byteLength(R.preencherYtmd("x".repeat(p.tamanhoJson)), "utf8"), p.tamanhoPreenchido);
  }
  assert.throws(() => M.preencher("x".repeat(4097)), (e) => codigoTs(e) === "corrompido");
});

test("YTMD: cab = SHA-256 do cabeçalho YTEC (80 e 100 bytes); amarraDaMeta distingue confere, diverge e sem_amarra", () => {
  for (const c of V.cab) {
    const b64 = Buffer.from(c.cabecalhoHex, "hex").toString("base64");
    assert.equal(M.cabDoCabecalho(b64), c.sha256Hex);
    assert.equal(R.sha256Hex(Buffer.from(c.cabecalhoHex, "hex")), c.sha256Hex);
    assert.equal(M.amarraDaMeta(c.sha256Hex, b64), "confere");
    assert.equal(M.amarraDaMeta(V.cab.find((x) => x !== c).sha256Hex, b64), "diverge");
    assert.equal(M.amarraDaMeta(null, b64), "sem_amarra");
  }
  assert.equal(M.amarraDaMeta(V.cab[0].sha256Hex, Buffer.alloc(79).toString("base64")), "diverge", "cabeçalho fora do tamanho");
});

test("YTMD: cada negativo é recusado com o mesmo código pelo módulo TS e pela referência", async () => {
  assert.ok(V.negativos.length >= 9);
  for (const n of V.negativos) {
    await assert.rejects(M.decifrarYtmd(P, mestra, H(n.hex)), (e) => codigoTs(e) === n.codigo, `TS: ${n.nome}`);
    assert.throws(() => R.decifrarMetadados(Buffer.from(n.hex, "hex"), Buffer.from(mestra)), (e) => e.message === n.codigo, `referência: ${n.nome}`);
  }
  const outra = Uint8Array.from(mestra); outra[0] ^= 1;
  await assert.rejects(M.decifrarYtmd(P, outra, H(V.casos[0].blobHex)), (e) => codigoTs(e) === "corrompido", "outra mestra");
});

test("YTMD: o rótulo e a subchave são distintos dos da meta v1", () => {
  assert.notEqual(R.subchave(Buffer.from(mestra), "metadados", 1).toString("hex"), R.subchave(Buffer.from(mestra), "meta", 1).toString("hex"));
  assert.equal(M.ROTULO_METADADOS, "ytem/v1/metadados");
});

test("vetores: vectors/metadados-vetores.json é idêntico à saída atual do gerador", async () => {
  const { execFileSync } = await import("node:child_process");
  const arq = new URL("../vectors/metadados-vetores.json", import.meta.url);
  const antes = readFileSync(arq, "utf8");
  execFileSync(process.execPath, [new URL("../reference/gerar-vetores-ytmd.mjs", import.meta.url).pathname], { stdio: "pipe" });
  assert.equal(readFileSync(arq, "utf8"), antes);
});
