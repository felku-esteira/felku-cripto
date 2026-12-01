// KEM híbrido da 1.3 (src/kem-hibrido.ts, desenho em docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md).
// 1) ML-KEM-768/1024 da biblioteca contra os vetores ACVP do NIST (vectors/mlkem-nist-acvp-vetores.json).
// 2) Combinador, derivação do par e envelope recalculados por uma REFERÊNCIA INDEPENDENTE (node:crypto: X25519, SHA3-256, HKDF, AES-256-GCM).
// 3) Ida e volta, adulteração de CADA byte, rebaixamento recusado, versão/esquema desconhecido falha seguro, registro amarrado à mestra.
// 4) Formatos atuais intocados: magias distintas, leitores antigos recusam o novo e vice-versa.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { createCipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, hkdfSync } from "node:crypto";
import "./_registrar.mjs";

const K = await import("../src/kem-hibrido.ts");
const { ml_kem768, ml_kem1024 } = await import("@noble/post-quantum/ml-kem.js");
const NIST = JSON.parse(readFileSync(new URL("../vectors/mlkem-nist-acvp-vetores.json", import.meta.url), "utf8"));
const H = (h) => new Uint8Array(Buffer.from(h, "hex"));
const hex = (b) => Buffer.from(b).toString("hex");
const mestra = H("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
const outraMestra = H("ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
const ESQ = [K.ESQUEMA_X25519_MLKEM768, K.ESQUEMA_X25519_MLKEM1024];
const PQ = { [K.ESQUEMA_X25519_MLKEM768]: ml_kem768, [K.ESQUEMA_X25519_MLKEM1024]: ml_kem1024 };
const TAM = { [K.ESQUEMA_X25519_MLKEM768]: { pk: 1184, ct: 1088 }, [K.ESQUEMA_X25519_MLKEM1024]: { pk: 1568, ct: 1568 } };
const ROT = { [K.ESQUEMA_X25519_MLKEM768]: "ytem/kem/1/x25519-mlkem768", [K.ESQUEMA_X25519_MLKEM1024]: "ytem/kem/1/x25519-mlkem1024" };
const fixo = (b) => () => new Uint8Array(b); // aleatoriedade fixa SÓ para teste
const ALEA = H("a5".repeat(32) + "5a".repeat(32));
const codigo = (fn, c, msg) => assert.throws(fn, (e) => { assert.ok(e instanceof K.ErroPq, `${msg}: erro não é ErroPq (${e?.message})`); assert.equal(e.codigo, c, msg); return true; });
const falha = (fn, msg) => assert.throws(fn, (e) => { assert.ok(e instanceof K.ErroPq, `${msg}: erro não é ErroPq (${e?.message})`); return true; });

// ---- referência independente (node:crypto) ----------------------------------------------------------------------------------------
const PKCS8_X25519 = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_X25519 = Buffer.from("302a300506032b656e032100", "hex");
const rPriv = (sk) => createPrivateKey({ key: Buffer.concat([PKCS8_X25519, Buffer.from(sk)]), format: "der", type: "pkcs8" });
const rPub = (pk) => createPublicKey({ key: Buffer.concat([SPKI_X25519, Buffer.from(pk)]), format: "der", type: "spki" });
const rX25519Pub = (sk) => createPublicKey(rPriv(sk)).export({ format: "der", type: "spki" }).subarray(12);
const rDh = (sk, pk) => diffieHellman({ privateKey: rPriv(sk), publicKey: rPub(pk) });
const rHkdf = (ikm, sal, info, n) => Buffer.from(hkdfSync("sha256", Buffer.from(ikm), Buffer.from(sal), Buffer.from(info), n));
const rSha3 = (...p) => createHash("sha3-256").update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest();
const pref = (b) => Buffer.concat([Buffer.from([(b.length >> 8) & 255, b.length & 255]), Buffer.from(b)]);
const hex4 = (n) => n.toString(16).padStart(4, "0");

// ---- 1) NIST ACVP ---------------------------------------------------------------------------------------------------------------
for (const [nome, kem] of [["ML-KEM-768", ml_kem768], ["ML-KEM-1024", ml_kem1024]]) {
  const C = NIST.conjuntos[nome];
  test(`NIST ACVP ${nome}: keyGen (d || z) dá ek e dk oficiais`, () => {
    assert.ok(C.keyGen.length >= 5);
    for (const t of C.keyGen) {
      const { publicKey, secretKey } = kem.keygen(H(t.d + t.z));
      assert.equal(hex(publicKey), t.ek.toLowerCase(), `ek tc ${t.tcId}`);
      assert.equal(hex(secretKey), t.dk.toLowerCase(), `dk tc ${t.tcId}`);
    }
  });
  test(`NIST ACVP ${nome}: encapsulação com m fixo dá c e k oficiais`, () => {
    for (const t of C.encapsulation) {
      const r = kem.encapsulate(H(t.ek), H(t.m));
      assert.equal(hex(r.cipherText), t.c.toLowerCase(), `c tc ${t.tcId}`);
      assert.equal(hex(r.sharedSecret), t.k.toLowerCase(), `k tc ${t.tcId}`);
    }
  });
  test(`NIST ACVP ${nome}: decapsulação (válida e texto cifrado modificado = rejeição implícita) dá k oficial`, () => {
    assert.ok(C.decapsulation.some((t) => t.reason !== "valid decapsulation"), "há casos de texto cifrado modificado");
    for (const t of C.decapsulation) assert.equal(hex(kem.decapsulate(H(t.c), H(t.dk))), t.k.toLowerCase(), `k tc ${t.tcId} (${t.reason})`);
  });
  test(`NIST ACVP ${nome}: pública inválida (módulo) é recusada na encapsulação, pela biblioteca e pelo módulo`, () => {
    assert.ok(C.encapsulationKeyCheck.some((t) => !t.testPassed) && C.encapsulationKeyCheck.some((t) => t.testPassed));
    const esq = nome === "ML-KEM-768" ? K.ESQUEMA_X25519_MLKEM768 : K.ESQUEMA_X25519_MLKEM1024;
    const ekT = rX25519Pub(H("77".repeat(32)));
    for (const t of C.encapsulationKeyCheck) {
      const pub = { esquema: esq, keyId: 1, ekPq: H(t.ek), ekT: new Uint8Array(ekT), bruto: new Uint8Array(0) };
      if (t.testPassed) { kem.encapsulate(H(t.ek)); K.encapsular(pub); }
      else {
        assert.throws(() => kem.encapsulate(H(t.ek)), undefined, `biblioteca aceitou ek inválida tc ${t.tcId}`);
        codigo(() => K.encapsular(pub), "corrompido", `módulo aceitou ek inválida tc ${t.tcId}`);
      }
    }
  });
}

// ---- 2) referência independente ---------------------------------------------------------------------------------------------------
for (const esq of ESQ) {
  test(`esquema ${hex4(esq)}: par derivado da mestra = HKDF da referência; X25519 = node:crypto; tamanhos da tabela`, () => {
    const par = K.parDaMestra(mestra, esq, 1);
    const seed = rHkdf(mestra, "ytem/cripto/v1", `ytem/v3/kem/${hex4(esq)}/mlkem/1`, 64);
    const skT = rHkdf(mestra, "ytem/cripto/v1", `ytem/v3/kem/${hex4(esq)}/x25519/1`, 32);
    const { publicKey, secretKey } = PQ[esq].keygen(new Uint8Array(seed));
    assert.equal(hex(par.publica.ekPq), hex(publicKey));
    assert.equal(hex(par.dkPq), hex(secretKey));
    assert.equal(hex(par.skT), hex(skT));
    assert.equal(hex(par.publica.ekT), hex(rX25519Pub(skT)));
    assert.equal(par.publica.ekPq.length, TAM[esq].pk);
    assert.equal(par.publica.bruto.length, 12 + TAM[esq].pk + 32);
    assert.equal(hex(par.publica.bruto.subarray(0, 12)), hex(Buffer.concat([Buffer.from("YTPK"), Buffer.from([1, esq >> 8, esq & 255, 0, 0, 0, 0, 1])])));
    assert.equal(hex(K.lerPublica(par.publica.bruto).bruto), hex(par.publica.bruto));
    assert.equal(hex(K.parDaMestra(mestra, esq, 1).publica.bruto), hex(par.publica.bruto), "determinístico");
    assert.notEqual(hex(K.parDaMestra(mestra, esq, 2).publica.ekT), hex(par.publica.ekT), "outra geração, outro par");
    assert.notEqual(hex(K.parDaMestra(outraMestra, esq, 1).publica.ekPq), hex(par.publica.ekPq), "outra mestra, outro par");
  });

  test(`esquema ${hex4(esq)}: combinador universal = SHA3-256(ss_PQ||ss_T||ct_PQ||ct_T||ek_PQ||ek_T||rótulo) recalculado na referência`, () => {
    const par = K.parDaMestra(mestra, esq, 1);
    const { ct, ss } = K.encapsular(par.publica, { aleatorio: fixo(ALEA) });
    assert.equal(ct.length, TAM[esq].ct + 32);
    const ctPq = ct.subarray(0, TAM[esq].ct), ctT = ct.subarray(TAM[esq].ct);
    const pqRef = PQ[esq].encapsulate(par.publica.ekPq, ALEA.slice(0, 32)); // ML-KEM já validado pelo NIST acima
    assert.equal(hex(ctPq), hex(pqRef.cipherText));
    assert.equal(hex(ctT), hex(rX25519Pub(ALEA.slice(32))), "ct_T = pública da efêmera");
    const ssT = rDh(ALEA.slice(32), par.publica.ekT);
    const esperado = rSha3(pqRef.sharedSecret, ssT, ctPq, ctT, par.publica.ekPq, par.publica.ekT, Buffer.from(ROT[esq]));
    assert.equal(hex(ss), hex(esperado));
    assert.equal(hex(K.decapsular(par, ct)), hex(esperado), "decapsular dá o mesmo segredo");
  });

  test(`esquema ${hex4(esq)}: envelope YTKE recalculado byte a byte na referência (HKDF + AES-256-GCM do node:crypto)`, () => {
    const par = K.parDaMestra(mestra, esq, 7);
    const claro = H("11".repeat(32)), aad = Buffer.from("núcleo-do-objeto|user"), uso = "ytem/v3/selo/arquivo";
    const env = K.selarEnvelope(par.publica, { uso, aad, claro, aleatorio: fixo(ALEA) });
    assert.equal(env.length, K.tamanhoDoEnvelope(esq, 32));
    const cab = Buffer.concat([Buffer.from("YTKE"), Buffer.from([1, esq >> 8, esq & 255, 0, 0, 0, 0, 7])]);
    assert.equal(hex(env.subarray(0, 12)), hex(cab));
    const { ct, ss } = K.encapsular(par.publica, { aleatorio: fixo(ALEA) });
    assert.equal(hex(env.subarray(12, 12 + ct.length)), hex(ct));
    const okm = rHkdf(ss, "ytem/v3/selo", Buffer.concat([Buffer.from("ytem/v3/selo/aead"), pref(Buffer.from(uso)), cab]), 44);
    const c = createCipheriv("aes-256-gcm", okm.subarray(0, 32), okm.subarray(32, 44));
    c.setAAD(Buffer.concat([cab, pref(Buffer.from(uso)), pref(aad)]));
    const esperado = Buffer.concat([c.update(claro), c.final(), c.getAuthTag()]);
    assert.equal(hex(env.subarray(12 + ct.length)), hex(esperado));
    assert.equal(hex(K.abrirEnvelope(par, env, { uso, aad, politica: K.politicaExata(esq) })), hex(claro));
  });
}

// ---- 3) ida e volta, adulteração, rebaixamento, desconhecidos --------------------------------------------------------------------
test("ida e volta com aleatoriedade real, nos dois esquemas, com claro de 0, 32 e 1000 bytes", () => {
  for (const esq of ESQ) {
    const par = K.parDaMestra(mestra, esq, 1);
    for (const n of [0, 32, 1000]) {
      const claro = new Uint8Array(n).map((_, i) => i & 255);
      const a = K.selarEnvelope(par.publica, { uso: "ytem/v3/selo/meta", aad: H("0102"), claro });
      const b = K.selarEnvelope(par.publica, { uso: "ytem/v3/selo/meta", aad: H("0102"), claro });
      assert.notEqual(hex(a), hex(b), "duas selagens nunca são iguais");
      assert.equal(hex(K.abrirEnvelope(par, a, { uso: "ytem/v3/selo/meta", aad: H("0102"), politica: K.politicaExata(esq) })), hex(claro));
    }
  }
});

for (const esq of ESQ) {
  test(`esquema ${hex4(esq)}: inverter QUALQUER byte do envelope (cabeçalho, ct_PQ, ct_T, cifrado, tag) nunca abre`, () => {
    const par = K.parDaMestra(mestra, esq, 1);
    const ctx = { uso: "ytem/v3/selo/arquivo", aad: H("abcd"), politica: K.politicaExata(esq) };
    const env = K.selarEnvelope(par.publica, { ...ctx, claro: H("22".repeat(32)) });
    for (let i = 0; i < env.length; i++) {
      const x = env.slice(); x[i] ^= 0x01;
      falha(() => K.abrirEnvelope(par, x, ctx), `byte ${i} adulterado abriu`);
    }
    const esperados = { 0: "magia", 4: "versao", 7: "corrompido", 11: "geracao" };
    for (const [pos, c] of Object.entries(esperados)) { const x = env.slice(); x[pos] ^= 0x01; codigo(() => K.abrirEnvelope(par, x, ctx), c, `byte ${pos}`); }
    const ctPq = env.slice(); ctPq[12 + 5] ^= 0x80; codigo(() => K.abrirEnvelope(par, ctPq, ctx), "selo", "ct_PQ adulterado");
    const ctT = env.slice(); ctT[12 + TAM[esq].ct + 3] ^= 0x01; codigo(() => K.abrirEnvelope(par, ctT, ctx), "selo", "ct_T adulterado");
    const tag = env.slice(); tag[env.length - 1] ^= 0x01; codigo(() => K.abrirEnvelope(par, tag, ctx), "selo", "tag adulterado");
    codigo(() => K.abrirEnvelope(par, env.subarray(0, env.length - 1), ctx), "selo", "cortado 1 byte");
    codigo(() => K.abrirEnvelope(par, K.juntar(env, H("00")), ctx), "selo", "1 byte a mais");
    codigo(() => K.abrirEnvelope(par, env.subarray(0, 12 + TAM[esq].ct + 32 + 15), ctx), "corrompido", "sem espaço para o tag");
    codigo(() => K.abrirEnvelope(par, env, { ...ctx, uso: "ytem/v3/selo/meta" }), "selo", "uso trocado");
    codigo(() => K.abrirEnvelope(par, env, { ...ctx, aad: H("abce") }), "selo", "aad trocada (outro objeto)");
    codigo(() => K.abrirEnvelope(K.parDaMestra(outraMestra, esq, 1), env, ctx), "selo", "outra mestra");
    codigo(() => K.abrirEnvelope(K.parDaMestra(mestra, esq, 2), env, ctx), "geracao", "outra geração");
  });
}

test("rebaixamento: esquema fora da política, 'só clássico', política vazia ou permissiva demais, e troca de esquema no cabeçalho", () => {
  const p768 = K.parDaMestra(mestra, K.ESQUEMA_X25519_MLKEM768, 1), p1024 = K.parDaMestra(mestra, K.ESQUEMA_X25519_MLKEM1024, 1);
  const ctx = { uso: "ytem/v3/selo/arquivo", aad: H("") };
  const e768 = K.selarEnvelope(p768.publica, { ...ctx, claro: H("33".repeat(32)) });
  const e1024 = K.selarEnvelope(p1024.publica, { ...ctx, claro: H("33".repeat(32)) });
  codigo(() => K.abrirEnvelope(p768, e768, { ...ctx, politica: K.politicaExata(K.ESQUEMA_X25519_MLKEM1024) }), "rebaixamento", "768 quando a conta exige 1024");
  codigo(() => K.abrirEnvelope(p1024, e768, { ...ctx, politica: { aceitos: [K.ESQUEMA_X25519_MLKEM768, K.ESQUEMA_X25519_MLKEM1024] } }), "rebaixamento", "esquema diferente do par");
  const classico = e1024.slice(); classico[5] = 0x00; classico[6] = 0xf0;
  codigo(() => K.abrirEnvelope(p1024, classico, { ...ctx, politica: K.politicaExata(K.ESQUEMA_X25519_MLKEM1024) }), "rebaixamento", "cabeçalho dizendo 'só clássico'");
  codigo(() => K.abrirEnvelope(p1024, e1024, { ...ctx, politica: { aceitos: [] } }), "rebaixamento", "política vazia");
  codigo(() => K.abrirEnvelope(p1024, e1024, { ...ctx, politica: { aceitos: [K.ESQUEMA_X25519_MLKEM1024, K.ESQUEMA_SO_CLASSICO] } }), "rebaixamento", "política que aceita o clássico");
  codigo(() => K.politicaExata(K.ESQUEMA_SO_CLASSICO), "rebaixamento", "política exata do clássico");
  codigo(() => K.parDaMestra(mestra, K.ESQUEMA_SO_CLASSICO, 1), "rebaixamento", "ninguém gera par só clássico");
  const trocado = e1024.slice(); trocado[6] = 0x01; // 1024 rotulado como 768
  codigo(() => K.abrirEnvelope(p768, trocado, { ...ctx, politica: K.politicaExata(K.ESQUEMA_X25519_MLKEM768) }), "selo", "1024 rotulado como 768 nunca abre");
});

test("versão, magia, esquema desconhecido (inclusive o reservado do HQC) e cabeçalho curto falham seguro", () => {
  const par = K.parDaMestra(mestra, K.ESQUEMA_X25519_MLKEM1024, 1);
  const ctx = { uso: "u", aad: H(""), politica: K.politicaExata(K.ESQUEMA_X25519_MLKEM1024) };
  const env = K.selarEnvelope(par.publica, { uso: "u", aad: H(""), claro: H("44") });
  const v2 = env.slice(); v2[4] = 2; codigo(() => K.abrirEnvelope(par, v2, ctx), "versao", "versão 2");
  const v0 = env.slice(); v0[4] = 0; codigo(() => K.abrirEnvelope(par, v0, ctx), "versao", "versão 0");
  for (const id of [K.ESQUEMA_RESERVADO_HQC, 0x0000, 0x0003, 0x7777, 0xffff]) {
    const x = env.slice(); x[5] = id >> 8; x[6] = id & 255;
    codigo(() => K.abrirEnvelope(par, x, ctx), "esquema", `esquema ${hex4(id)}`);
    codigo(() => K.lerCabecalhoEnvelope(x), "esquema", `ler cabeçalho ${hex4(id)}`);
    codigo(() => K.parDaMestra(mestra, id, 1), "esquema", `par ${hex4(id)}`);
  }
  codigo(() => K.abrirEnvelope(par, env.subarray(0, 11), ctx), "cabecalho_curto", "11 bytes");
  codigo(() => K.abrirEnvelope(par, new Uint8Array(0), ctx), "cabecalho_curto", "vazio");
  const pk = par.publica.bruto.slice(); pk[4] = 9; codigo(() => K.lerPublica(pk), "versao", "pública versão 9");
  codigo(() => K.lerPublica(par.publica.bruto.subarray(0, par.publica.bruto.length - 1)), "corrompido", "pública cortada");
  codigo(() => K.parDaMestra(mestra.subarray(0, 31), K.ESQUEMA_X25519_MLKEM1024, 1), "chave_tamanho", "mestra de 31 bytes");
  codigo(() => K.parDaMestra(mestra, K.ESQUEMA_X25519_MLKEM1024, 0), "geracao", "key_id 0");
});

test("rótulos do combinador: distintos e nenhum é sufixo de outro (exigência do draft para separar domínios)", () => {
  const r = Object.values(ROT);
  for (const a of r) for (const b of r) if (a !== b) assert.ok(!a.endsWith(b), `${b} é sufixo de ${a}`);
  assert.deepEqual(K.esquemasConhecidos().sort(), [K.ESQUEMA_X25519_MLKEM768, K.ESQUEMA_X25519_MLKEM1024]);
  assert.equal(K.ESQUEMA_PADRAO, K.ESQUEMA_X25519_MLKEM1024, "padrão = maior nível (CIRG 30/11)");
});

test("registro da pública: compromisso amarrado à mestra, ao user_id e ao esquema; troca para outro esquema ou outra pública = selo_trocado", () => {
  const esq = K.ESQUEMA_X25519_MLKEM1024;
  const par = K.parDaMestra(mestra, esq, 1);
  const comp = K.compromissoDoRegistro(mestra, "u-1", par.publica);
  const ancora = rHkdf(mestra, "ytem/cripto/v1", "ytem/v1/ancora/1", 32);
  const esperado = createHmac("sha256", ancora).update(Buffer.concat([Buffer.from("ytem/v3/kem/registro"), pref(Buffer.from("u-1")), Buffer.from(par.publica.bruto)])).digest();
  assert.equal(hex(comp), hex(esperado), "compromisso = HMAC da referência");
  K.conferirRegistro(mestra, "u-1", { publica: par.publica.bruto, compromisso: comp }, { esquema: esq, keyId: 1 });
  codigo(() => K.conferirRegistro(mestra, "u-2", { publica: par.publica.bruto, compromisso: comp }, { esquema: esq, keyId: 1 }), "selo_trocado", "outro user_id");
  const p768 = K.parDaMestra(mestra, K.ESQUEMA_X25519_MLKEM768, 1);
  codigo(() => K.conferirRegistro(mestra, "u-1", { publica: p768.publica.bruto, compromisso: K.compromissoDoRegistro(mestra, "u-1", p768.publica) }, { esquema: esq, keyId: 1 }), "selo_trocado", "servidor troca para 768");
  const alheia = K.parDaMestra(outraMestra, esq, 1);
  codigo(() => K.conferirRegistro(mestra, "u-1", { publica: alheia.publica.bruto, compromisso: comp }, { esquema: esq, keyId: 1 }), "selo_trocado", "pública de outra mestra");
  const c2 = comp.slice(); c2[0] ^= 1;
  codigo(() => K.conferirRegistro(mestra, "u-1", { publica: par.publica.bruto, compromisso: c2 }, { esquema: esq, keyId: 1 }), "selo_trocado", "compromisso adulterado");
  codigo(() => K.conferirRegistro(mestra, "u-1", { publica: H("00"), compromisso: comp }, { esquema: esq, keyId: 1 }), "selo_trocado", "pública ilegível");
});

// ---- 4) formatos atuais intocados -------------------------------------------------------------------------------------------------
test("formatos atuais: magias distintas; o leitor v2 recusa o YTKE e o leitor novo recusa YTEC/YTRK/YTMD", async () => {
  const S = await import("../src/selo.ts");
  const par = K.parDaMestra(mestra, K.ESQUEMA_X25519_MLKEM1024, 1);
  const env = K.selarEnvelope(par.publica, { uso: "u", aad: H(""), claro: H("55".repeat(32)) });
  assert.throws(() => S.lerCabecalhoV2(env), (e) => e.codigo === "magia");
  const ctx = { uso: "u", aad: H(""), politica: K.politicaExata(K.ESQUEMA_X25519_MLKEM1024) };
  for (const m of ["YTEC", "YTRK", "YTMD", "YTPK"]) {
    const x = env.slice(); x.set(Buffer.from(m), 0);
    codigo(() => K.abrirEnvelope(par, x, ctx), "magia", m);
  }
  const { pk } = await S.parDeSelo(mestra, 1);
  assert.notEqual(hex(pk), hex(par.publica.ekT), "o X25519 do v3 não é o do selo v2 (contextos separados)");
});
