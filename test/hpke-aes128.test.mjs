// RFC 9180, modo base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256: os dois vetores oficiais (AEAD 1 = AES-128-GCM e AEAD 2 = AES-256-GCM)
// recalculados por um escalonamento de chaves escrito aqui, só com node:crypto, sem usar src/ nem reference/.
// O módulo src/selo.ts é fixo em AES-256-GCM e por isso só roda o vetor 2 (test/selo.test.mjs). O vetor AES-128 não se aplica ao módulo,
// mas cobre KEM, KDF e escalonamento: é aqui que ele é conferido, byte a byte (enc, chave, nonce base e texto cifrado).
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { createCipheriv, createDecipheriv, createHmac, createPrivateKey, createPublicKey, diffieHellman } from "node:crypto";

const RFC = JSON.parse(readFileSync(new URL("../vectors/hpke-rfc9180-vetores.json", import.meta.url), "utf8"));
const B = (h) => Buffer.from(h, "hex");
const i2 = (n) => Buffer.from([n >> 8, n & 255]);
const hmac = (k, d) => createHmac("sha256", k).update(d).digest();
const extrair = (sal, ikm) => hmac(sal.length ? sal : Buffer.alloc(32), ikm);
const expandir = (prk, info, L) => {
  let t = Buffer.alloc(0), saida = Buffer.alloc(0);
  for (let i = 1; saida.length < L; i++) { t = hmac(prk, Buffer.concat([t, info, Buffer.from([i])])); saida = Buffer.concat([saida, t]); }
  return saida.subarray(0, L);
};
const lExtrair = (suite, sal, rotulo, ikm) => extrair(sal, Buffer.concat([Buffer.from("HPKE-v1"), suite, Buffer.from(rotulo), ikm]));
const lExpandir = (suite, prk, rotulo, info, L) => expandir(prk, Buffer.concat([i2(L), Buffer.from("HPKE-v1"), suite, Buffer.from(rotulo), info]), L);
const PKCS8 = B("302e020100300506032b656e04220420");
const SPKI = B("302a300506032b656e032100");
const priv = (sk) => createPrivateKey({ key: Buffer.concat([PKCS8, sk]), format: "der", type: "pkcs8" });
const pub = (pk) => createPublicKey({ key: Buffer.concat([SPKI, pk]), format: "der", type: "spki" });
const publicaDe = (sk) => createPublicKey(priv(sk)).export({ format: "der", type: "spki" }).subarray(-32);

function selar(v, aleatorioSk) {
  const kemSuite = Buffer.concat([Buffer.from("KEM"), i2(v.kem_id)]);
  const suite = Buffer.concat([Buffer.from("HPKE"), i2(v.kem_id), i2(v.kdf_id), i2(v.aead_id)]);
  const pkE = publicaDe(aleatorioSk);
  const pkR = B(v.pkRm);
  const dh = diffieHellman({ privateKey: priv(aleatorioSk), publicKey: pub(pkR) });
  const compartilhado = lExpandir(kemSuite, lExtrair(kemSuite, Buffer.alloc(0), "eae_prk", dh), "shared_secret", Buffer.concat([pkE, pkR]), 32);
  const vazio = Buffer.alloc(0);
  const ctx = Buffer.concat([Buffer.from([0]), lExtrair(suite, vazio, "psk_id_hash", vazio), lExtrair(suite, vazio, "info_hash", B(v.info))]);
  const segredo = lExtrair(suite, compartilhado, "secret", vazio);
  const nk = v.aead_id === 1 ? 16 : 32;
  return { enc: pkE, chave: lExpandir(suite, segredo, "key", ctx, nk), nonce: lExpandir(suite, segredo, "base_nonce", ctx, 12), nk };
}

for (const v of RFC.vetores) {
  const nome = v.aead_id === 1 ? "AES-128-GCM" : "AES-256-GCM";
  test(`RFC 9180 recalculado só com node:crypto (${nome}): enc, texto cifrado e abertura`, () => {
    const e = v.encryptions[0];
    const s = selar(v, B(v.skEm));
    assert.equal(s.enc.toString("hex"), v.enc, "enc");
    assert.equal(s.enc.toString("hex"), v.pkEm, "pkEm");
    const alg = `aes-${s.nk * 8}-gcm`;
    const c = createCipheriv(alg, s.chave, s.nonce);
    c.setAAD(B(e.aad));
    const ct = Buffer.concat([c.update(B(e.pt)), c.final(), c.getAuthTag()]);
    assert.equal(ct.toString("hex"), e.ct, `texto cifrado do RFC (${nome})`);
    const d = createDecipheriv(alg, s.chave, s.nonce);
    d.setAAD(B(e.aad));
    d.setAuthTag(B(e.ct).subarray(-16));
    assert.equal(Buffer.concat([d.update(B(e.ct).subarray(0, -16)), d.final()]).toString("hex"), e.pt, "abre");
  });
}

test("RFC 9180: os vetores incluem as duas suítes (AES-128 e AES-256-GCM)", () => {
  assert.deepEqual(RFC.vetores.map((v) => v.aead_id).sort(), [1, 2]);
});
