// YTEC v3 (src/ytec-v3.ts) e formatos YTPK/YTKE (src/kem-hibrido.ts). Desenho: docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md seção 3.5 e 12.
// 1) Escritor de REFERÊNCIA independente em node:crypto confere o objeto byte a byte; os vetores fixos (vectors/cripto-pq-vetores.json) idem.
// 2) Ida e volta, adulteração de CADA byte do núcleo, do tam_env, do envelope e dos blocos, com o código exato por campo.
// 3) Compromisso da chave (key commitment), envelope fora da AAD, reembrulho sem tocar nos blocos, rebaixamento, versão desconhecida, bytes extras.
// 4) Leitores atuais (YTEC v1/v2, YTRK, YTMD, HPKE) recusam o novo e o leitor novo recusa os atuais.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { createCipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, hkdfSync } from "node:crypto";
import "./_registrar.mjs";

const K = await import("../src/kem-hibrido.ts");
const Y = await import("../src/ytec-v3.ts");
const S = await import("../src/selo.ts");
const R = await import("../reference/referencia.mjs");
const { ml_kem768, ml_kem1024 } = await import("@noble/post-quantum/ml-kem.js");
const H = (h) => new Uint8Array(Buffer.from(h, "hex"));
const hex = (b) => Buffer.from(b).toString("hex");
const mestra = H("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
const ESQ = [K.ESQUEMA_X25519_MLKEM768, K.ESQUEMA_X25519_MLKEM1024];
const PQ = { [K.ESQUEMA_X25519_MLKEM768]: ml_kem768, [K.ESQUEMA_X25519_MLKEM1024]: ml_kem1024 };
const TAMCT = { [K.ESQUEMA_X25519_MLKEM768]: 1088 + 32, [K.ESQUEMA_X25519_MLKEM1024]: 1568 + 32 };
const ROT = { [K.ESQUEMA_X25519_MLKEM768]: "ytem/kem/1/x25519-mlkem768", [K.ESQUEMA_X25519_MLKEM1024]: "ytem/kem/1/x25519-mlkem1024" };
const fixo = (b) => () => new Uint8Array(b);
const ALEA = H("a5".repeat(32) + "5a".repeat(32));
const ALEA2 = H("3c".repeat(32) + "c3".repeat(32));
const CHAVE = H("c0".repeat(32));
const CHAVE2 = H("d1".repeat(32));
const NONCE = H("0102030405060708");
const USER = "u-1";
const codigo = (fn, c, msg) => assert.throws(fn, (e) => { assert.ok(e instanceof K.ErroPq, `${msg}: erro não é ErroPq (${e?.message})`); assert.equal(e.codigo, c, msg); return true; });
const falha = (fn, msg) => assert.throws(fn, (e) => { assert.ok(e instanceof K.ErroPq, `${msg}: erro não é ErroPq (${e?.message})`); return true; });
const plano = (n) => new Uint8Array(n).map((_, i) => (i * 7 + 3) & 255);
const pol = (esq) => K.politicaExata(esq);
const escrever = (esq, p, o = {}) => {
  const par = K.parDaMestra(mestra, esq, 1);
  return Y.escreverObjetoV3(p, { pub: par.publica, userId: USER, chaveArquivo: CHAVE, nonceBase: NONCE, log2: 6, aleatorio: fixo(ALEA), ...o });
};

// ---- referência independente (node:crypto) ----------------------------------------------------------------------------------------
const PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI = Buffer.from("302a300506032b656e032100", "hex");
const rPriv = (sk) => createPrivateKey({ key: Buffer.concat([PKCS8, Buffer.from(sk)]), format: "der", type: "pkcs8" });
const rPub = (pk) => createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(pk)]), format: "der", type: "spki" });
const rX25519Pub = (sk) => createPublicKey(rPriv(sk)).export({ format: "der", type: "spki" }).subarray(12);
const rDh = (sk, pk) => diffieHellman({ privateKey: rPriv(sk), publicKey: rPub(pk) });
const rHkdf = (ikm, sal, info, n) => Buffer.from(hkdfSync("sha256", Buffer.from(ikm), Buffer.from(sal), Buffer.from(info), n));
const pref = (b) => Buffer.concat([Buffer.from([(b.length >> 8) & 255, b.length & 255]), Buffer.from(b)]);
const hex4 = (n) => n.toString(16).padStart(4, "0");
const gcmRef = (chave, nonce, aad, pt) => { const c = createCipheriv("aes-256-gcm", Buffer.from(chave), Buffer.from(nonce)); c.setAAD(Buffer.from(aad)); return Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]); };
const u32b = (n) => Buffer.from([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);

// YTKE recalculado do zero (ML-KEM só na biblioteca, já validada pelo NIST em cripto-pq-kem.test.mjs; o resto é node:crypto).
function rEnvelope(par, esq, uso, aad, claro, alea) {
  const pq = PQ[esq].encapsulate(par.publica.ekPq, alea.slice(0, 32));
  const ctT = rX25519Pub(alea.slice(32));
  const ss = createHash("sha3-256").update(Buffer.concat([Buffer.from(pq.sharedSecret), rDh(alea.slice(32), par.publica.ekT), Buffer.from(pq.cipherText), ctT, Buffer.from(par.publica.ekPq), Buffer.from(par.publica.ekT), Buffer.from(ROT[esq])])).digest();
  const cab = Buffer.concat([Buffer.from("YTKE"), Buffer.from([1, esq >> 8, esq & 255, 0]), u32b(par.publica.keyId)]);
  const okm = rHkdf(ss, "ytem/v3/selo", Buffer.concat([Buffer.from("ytem/v3/selo/aead"), pref(Buffer.from(uso)), cab]), 44);
  const cifrado = gcmRef(okm.subarray(0, 32), okm.subarray(32, 44), Buffer.concat([cab, pref(Buffer.from(uso)), pref(aad)]), claro);
  return Buffer.concat([cab, Buffer.from(pq.cipherText), ctT, cifrado]);
}
// YTEC v3 recalculado do zero. `comp` e `chaveBlocos` existem para montar objetos de ATAQUE nos testes.
function rObjetoV3(par, esq, p, { chave = CHAVE, comp, chaveBlocos = chave, log2 = 6, alea = ALEA, nonce = NONCE, user = USER } = {}) {
  const pre = Buffer.concat([Buffer.from("YTEC"), Buffer.from([3, 0, log2, 0]), u32b(par.publica.keyId), Buffer.from(nonce)]);
  const nucleo = Buffer.concat([pre, comp ?? createHmac("sha256", Buffer.from(chave)).update(Buffer.concat([Buffer.from("ytem/v3/compromisso"), pre])).digest()]);
  const env = rEnvelope(par, esq, "ytem/v3/selo/arquivo", Buffer.concat([nucleo, Buffer.from(user)]), Buffer.from(chave), alea);
  const tam = 2 ** log2, n = Math.max(1, Math.ceil(p.length / tam));
  const blocos = [];
  for (let i = 0; i < n; i++) blocos.push(gcmRef(chaveBlocos, Buffer.concat([Buffer.from(nonce), u32b(i)]), Buffer.concat([nucleo, Buffer.from([i === n - 1 ? 1 : 0])]), Buffer.from(p.subarray(i * tam, (i + 1) * tam))));
  return Buffer.concat([nucleo, Buffer.from([(env.length >> 8) & 255, env.length & 255]), env, ...blocos]);
}

for (const esq of ESQ) {
  test(`esquema ${hex4(esq)}: objeto YTEC v3 do escritor = referência independente byte a byte (0, 1, 64, 150 bytes em blocos de 64)`, () => {
    const par = K.parDaMestra(mestra, esq, 1);
    for (const n of [0, 1, 64, 65, 150]) {
      const o = escrever(esq, plano(n));
      assert.equal(hex(o), hex(rObjetoV3(par, esq, plano(n))), `n=${n}`);
      assert.equal(hex(Y.abrirObjetoV3(o, { par, userId: USER, politica: pol(esq) })), hex(plano(n)), `volta n=${n}`);
    }
    const o = escrever(esq, plano(150));
    assert.equal(o.length, 54 + K.tamanhoDoEnvelope(esq, 32) + 3 * 16 + 150, "tamanho: núcleo + u16 + envelope + blocos + tags");
    assert.equal(hex(o.subarray(0, 8)), hex(Buffer.from([0x59, 0x54, 0x45, 0x43, 3, 0, 6, 0])), "magia, versão 3, tipo, log2, reservado");
    assert.equal(hex(o.subarray(12, 20)), hex(NONCE));
    assert.equal(hex(o.subarray(20, 52)), hex(createHmac("sha256", CHAVE).update(Buffer.concat([Buffer.from("ytem/v3/compromisso"), o.subarray(0, 20)])).digest()), "compromisso = HMAC(chave, rótulo || bytes 0-19)");
  });

  test(`esquema ${hex4(esq)}: ida e volta com aleatoriedade real, tipo miniatura e blocos de 4 MiB (log2 22) com claro pequeno`, () => {
    const par = K.parDaMestra(mestra, esq, 1);
    const a = Y.escreverObjetoV3(plano(100), { pub: par.publica, userId: USER, chaveArquivo: CHAVE, nonceBase: NONCE });
    const b = Y.escreverObjetoV3(plano(100), { pub: par.publica, userId: USER, chaveArquivo: CHAVE, nonceBase: NONCE });
    assert.notEqual(hex(a), hex(b), "duas escritas nunca são iguais (envelope novo)");
    assert.equal(hex(a.subarray(0, 52)), hex(b.subarray(0, 52)), "o núcleo é determinístico dado chave e nonce");
    assert.equal(hex(Y.abrirObjetoV3(a, { par, userId: USER, politica: pol(esq) })), hex(plano(100)));
    const m = escrever(esq, plano(10), { tipo: 1 });
    assert.equal(m[5], 1);
    assert.equal(hex(Y.abrirObjetoV3(m, { par, userId: USER, politica: pol(esq) })), hex(plano(10)));
    const e = Y.lerEstruturaV3(a);
    assert.equal(e.esquema, esq); assert.equal(e.keyIdEnvelope, 1); assert.equal(e.tamEnv, K.tamanhoDoEnvelope(esq, 32)); assert.equal(e.inicioBlocos, 54 + e.tamEnv);
  });

  test(`esquema ${hex4(esq)}: inverter QUALQUER byte do núcleo, do tam_env, do envelope e dos blocos nunca abre; código exato por campo`, () => {
    const par = K.parDaMestra(mestra, esq, 1);
    const ctx = { par, userId: USER, politica: pol(esq) };
    const o = escrever(esq, plano(20));
    const ini = 54 + K.tamanhoDoEnvelope(esq, 32);
    for (let i = 0; i < o.length; i++) { const x = o.slice(); x[i] ^= 0x01; falha(() => Y.abrirObjetoV3(x, ctx), `byte ${i} adulterado abriu`); }
    const esperado = (pos, bit, c) => { const x = o.slice(); x[pos] ^= bit; codigo(() => Y.abrirObjetoV3(x, ctx), c, `byte ${pos} ^ ${bit}`); };
    for (let i = 0; i < 4; i++) esperado(i, 0x01, "magia");
    esperado(4, 0x01, "versao"); // 3 -> 2
    esperado(5, 0x80, "bloco"); esperado(6, 0x80, "bloco"); esperado(7, 0x01, "bloco");
    for (let i = 8; i < 20; i++) esperado(i, 0x01, "selo"); // key_id e nonce base: entram na AAD do envelope
    for (let i = 20; i < 52; i++) esperado(i, 0x01, "selo"); // compromisso no núcleo: entra na AAD do envelope
    esperado(52, 0x80, "corrompido"); esperado(53, 0x01, "corrompido"); // tam_env fora do exato
    for (let i = 54; i < 58; i++) esperado(i, 0x01, "magia"); // YTKE
    esperado(58, 0x01, "versao");
    esperado(59, 0x01, "esquema"); esperado(60, 0x01, "esquema"); esperado(61, 0x01, "corrompido");
    esperado(65, 0x01, "geracao");
    for (let i = 66; i < ini; i++) esperado(i, 0x01, "selo"); // ct_PQ, ct_T, cifrado e tag
    for (let i = ini; i < o.length; i++) esperado(i, 0x01, "bloco"); // bloco, inclusive a tag
  });

  test(`esquema ${hex4(esq)}: compromisso da chave (key commitment): envelope válido de OUTRA chave, com blocos consistentes, é recusado`, () => {
    const par = K.parDaMestra(mestra, esq, 1);
    const ctx = { par, userId: USER, politica: pol(esq) };
    // Atacante: a pública é pública, então ele sela uma chave CHAVE2 com AAD correta e cifra os blocos com CHAVE2, mas mantém o compromisso da CHAVE.
    const comp = createHmac("sha256", Buffer.from(CHAVE)).update(Buffer.concat([Buffer.from("ytem/v3/compromisso"), Buffer.from("YTEC"), Buffer.from([3, 0, 6, 0]), u32b(1), Buffer.from(NONCE)])).digest();
    const atacado = rObjetoV3(par, esq, plano(70), { chave: CHAVE2, comp });
    assert.equal(hex(Y.abrirObjetoV3(rObjetoV3(par, esq, plano(70), { chave: CHAVE2 }), ctx)), hex(plano(70)), "controle: com o compromisso certo da CHAVE2 abre");
    codigo(() => Y.abrirObjetoV3(atacado, ctx), "compromisso", "envelope de outra chave com compromisso da primeira");
    // Blocos de uma chave, envelope de outra: nunca abre (o compromisso confere com o envelope, e os blocos falham).
    codigo(() => Y.abrirObjetoV3(rObjetoV3(par, esq, plano(70), { chave: CHAVE, chaveBlocos: CHAVE2 }), ctx), "bloco", "blocos de outra chave");
  });

  test(`esquema ${hex4(esq)}: o envelope NÃO está na AAD dos blocos; reembrulho troca só o envelope e os blocos ficam byte a byte iguais`, () => {
    const par = K.parDaMestra(mestra, esq, 1);
    const o = escrever(esq, plano(150));
    const e = Y.lerEstruturaV3(o);
    // Cenário real: trocar 768 por 1024 (ou o contrário), geração nova.
    const novoEsq = esq === K.ESQUEMA_X25519_MLKEM768 ? K.ESQUEMA_X25519_MLKEM1024 : K.ESQUEMA_X25519_MLKEM768;
    const parNovo = K.parDaMestra(mestra, novoEsq, 2);
    const envNovo = Y.novoEnvelopeParaObjeto(o, { par, userId: USER, politica: pol(esq), novaPublica: parNovo.publica, aleatorio: fixo(ALEA2) });
    const o2 = Y.reembrulhar(o, envNovo, { aceitos: [novoEsq] });
    const e2 = Y.lerEstruturaV3(o2);
    assert.equal(hex(o2.subarray(e2.inicioBlocos)), hex(o.subarray(e.inicioBlocos)), "blocos byte a byte iguais");
    assert.equal(hex(o2.subarray(0, 52)), hex(o.subarray(0, 52)), "núcleo igual");
    assert.equal(e2.esquema, novoEsq); assert.equal(e2.keyIdEnvelope, 2);
    assert.notEqual(e2.tamEnv, e.tamEnv, "o tamanho do envelope muda com o esquema");
    assert.equal(hex(Y.abrirObjetoV3(o2, { par: parNovo, userId: USER, politica: pol(novoEsq) })), hex(plano(150)), "abre com o par novo");
    assert.equal(o2.length, 54 + e2.tamEnv + (o.length - e.inicioBlocos));
    codigo(() => Y.abrirObjetoV3(o2, { par, userId: USER, politica: pol(esq) }), "rebaixamento", "o par antigo não abre o objeto reembrulhado");
    // Reembrulhar para o MESMO esquema também mantém os blocos.
    const envMesmo = Y.novoEnvelopeParaObjeto(o, { par, userId: USER, politica: pol(esq), novaPublica: par.publica, aleatorio: fixo(ALEA2) });
    const o3 = Y.reembrulhar(o, envMesmo, pol(esq));
    assert.equal(hex(o3.subarray(Y.lerEstruturaV3(o3).inicioBlocos)), hex(o.subarray(e.inicioBlocos)));
    assert.notEqual(hex(o3), hex(o), "envelope novo, objeto novo");
    assert.equal(hex(Y.abrirObjetoV3(o3, { par, userId: USER, politica: pol(esq) })), hex(plano(150)));
    // O envelope é amarrado ao objeto e ao dono: envelope de outro objeto ou de outro user_id não abre.
    const outro = escrever(esq, plano(150), { nonceBase: H("1111111111111111") });
    const trocado = Y.reembrulhar(o, Y.lerEstruturaV3(outro).envelope, pol(esq)); // servidor mau cola o envelope de outro objeto
    codigo(() => Y.abrirObjetoV3(trocado, { par, userId: USER, politica: pol(esq) }), "selo", "envelope movido entre objetos");
    codigo(() => Y.abrirObjetoV3(o, { par, userId: "u-2", politica: pol(esq) }), "selo", "outro user_id");
  });
}

test("reembrulho: nunca abre nem exige chave; recusa envelope novo malformado, 'só clássico', esquema fora da política e esquema desconhecido", () => {
  const p768 = K.parDaMestra(mestra, K.ESQUEMA_X25519_MLKEM768, 1), p1024 = K.parDaMestra(mestra, K.ESQUEMA_X25519_MLKEM1024, 1);
  const o = escrever(K.ESQUEMA_X25519_MLKEM1024, plano(150));
  const env768 = Y.lerEstruturaV3(escrever(K.ESQUEMA_X25519_MLKEM768, plano(1))).envelope;
  const env1024 = Y.lerEstruturaV3(o).envelope;
  codigo(() => Y.reembrulhar(o, env768, pol(K.ESQUEMA_X25519_MLKEM1024)), "rebaixamento", "servidor exige 1024 e recebe 768");
  codigo(() => Y.reembrulhar(o, env1024, { aceitos: [] }), "rebaixamento", "política vazia");
  codigo(() => Y.reembrulhar(o, env1024, { aceitos: [K.ESQUEMA_X25519_MLKEM1024, K.ESQUEMA_SO_CLASSICO] }), "rebaixamento", "política que aceita o clássico");
  const classico = env1024.slice(); classico[5] = 0x00; classico[6] = 0xf0;
  codigo(() => Y.reembrulhar(o, classico, pol(K.ESQUEMA_X25519_MLKEM1024)), "rebaixamento", "envelope 'só clássico'");
  const hqc = env1024.slice(); hqc[5] = 0x01; hqc[6] = 0x01;
  codigo(() => Y.reembrulhar(o, hqc, pol(K.ESQUEMA_X25519_MLKEM1024)), "esquema", "esquema reservado do HQC");
  codigo(() => Y.reembrulhar(o, K.juntar(env1024, H("00")), pol(K.ESQUEMA_X25519_MLKEM1024)), "corrompido", "envelope novo com byte a mais");
  codigo(() => Y.reembrulhar(o, env1024.subarray(0, env1024.length - 1), pol(K.ESQUEMA_X25519_MLKEM1024)), "corrompido", "envelope novo cortado");
  const v2 = env1024.slice(); v2[4] = 2;
  codigo(() => Y.reembrulhar(o, v2, pol(K.ESQUEMA_X25519_MLKEM1024)), "versao", "envelope novo de versão desconhecida");
  codigo(() => Y.reembrulhar(o.subarray(0, 40), env1024, pol(K.ESQUEMA_X25519_MLKEM1024)), "cabecalho_curto", "objeto cortado");
  void p768; void p1024;
});

test("rebaixamento no leitor: política exata, 'só clássico' no envelope do objeto, política vazia ou permissiva demais", () => {
  const e768 = K.ESQUEMA_X25519_MLKEM768, e1024 = K.ESQUEMA_X25519_MLKEM1024;
  const par768 = K.parDaMestra(mestra, e768, 1), par1024 = K.parDaMestra(mestra, e1024, 1);
  const o768 = escrever(e768, plano(20)), o1024 = escrever(e1024, plano(20));
  codigo(() => Y.abrirObjetoV3(o768, { par: par768, userId: USER, politica: pol(e1024) }), "rebaixamento", "conta exige 1024 e o objeto é 768 (servidor rebaixou)");
  codigo(() => Y.abrirObjetoV3(o768, { par: par1024, userId: USER, politica: { aceitos: [e768, e1024] } }), "rebaixamento", "esquema diferente do par");
  codigo(() => Y.abrirObjetoV3(o1024, { par: par1024, userId: USER, politica: { aceitos: [] } }), "rebaixamento", "política vazia");
  codigo(() => Y.abrirObjetoV3(o1024, { par: par1024, userId: USER, politica: { aceitos: [e1024, K.ESQUEMA_SO_CLASSICO] } }), "rebaixamento", "política que aceita o clássico");
  const classico = o1024.slice(); classico[59] = 0x00; classico[60] = 0xf0;
  codigo(() => Y.abrirObjetoV3(classico, { par: par1024, userId: USER, politica: pol(e1024) }), "rebaixamento", "envelope do objeto diz 'só clássico'");
  codigo(() => Y.lerEstruturaV3(classico), "rebaixamento", "a estrutura já recusa o 'só clássico'");
  const mentira = o1024.slice(); mentira[60] = 0x01; // 1024 rotulado como 768: tamanho não bate
  codigo(() => Y.lerEstruturaV3(mentira), "corrompido", "esquema mentindo sobre o tamanho");
  assert.equal(hex(Y.abrirObjetoV3(o768, { par: par768, userId: USER, politica: pol(e768) })), hex(plano(20)), "controle: política certa abre");
});

test("versão desconhecida falha seguro; v1 e v2 caem em 'versao' no leitor v3; magias de outros formatos caem em 'magia'", () => {
  const esq = K.ESQUEMA_X25519_MLKEM1024;
  const par = K.parDaMestra(mestra, esq, 1);
  const ctx = { par, userId: USER, politica: pol(esq) };
  const o = escrever(esq, plano(20));
  for (const v of [0, 1, 2, 4, 5, 255]) { const x = o.slice(); x[4] = v; codigo(() => Y.abrirObjetoV3(x, ctx), "versao", `versão ${v}`); codigo(() => Y.lerEstruturaV3(x), "versao", `estrutura versão ${v}`); }
  for (const m of ["YTRK", "YTMD", "YTKE", "YTPK", "ZZZZ"]) { const x = o.slice(); x.set(Buffer.from(m), 0); codigo(() => Y.abrirObjetoV3(x, ctx), "magia", m); }
  codigo(() => Y.abrirObjetoV3(new Uint8Array(0), ctx), "cabecalho_curto", "vazio");
  codigo(() => Y.abrirObjetoV3(o.subarray(0, 4), ctx), "cabecalho_curto", "4 bytes");
  codigo(() => Y.abrirObjetoV3(o.subarray(0, 53), ctx), "cabecalho_curto", "sem o tam_env");
  // YTEC v1 e v2 reais, gerados pela referência atual.
  const nonceEnv = Buffer.alloc(12, 9);
  const cab1 = R.montarCabecalho({ mestra: Buffer.from(mestra), chaveArquivo: Buffer.from(CHAVE), nonceBase: Buffer.from(NONCE), nonceEnvelope: nonceEnv, log2: 6 });
  const v1 = R.cifrar(plano(30), { cabecalho: cab1, chaveArquivo: Buffer.from(CHAVE) });
  codigo(() => Y.abrirObjetoV3(new Uint8Array(v1), ctx), "versao", "objeto YTEC v1");
  const { pk, sk } = R.parDeSelo(Buffer.from(mestra), 1);
  const cab2 = R.montarCabecalhoV2({ pkSelo: pk, chaveArquivo: Buffer.from(CHAVE), nonceBase: Buffer.from(NONCE), log2: 6, skE: Buffer.alloc(32, 7) });
  const v2 = R.cifrarV2(plano(30), { cabecalho: cab2, chaveArquivo: Buffer.from(CHAVE) });
  codigo(() => Y.abrirObjetoV3(new Uint8Array(v2), ctx), "versao", "objeto YTEC v2");
  // E os leitores atuais recusam o v3.
  assert.throws(() => R.lerCabecalho(Buffer.from(o)), /versao/, "leitor v1 de referência");
  assert.throws(() => R.abrirCabecalhoV2(Buffer.from(o), sk), /versao/, "leitor v2 de referência");
  assert.throws(() => S.lerCabecalhoV2(o), (e) => e.codigo === "versao", "leitor v2 do app");
  assert.throws(() => R.decifrar(Buffer.from(o), Buffer.from(mestra)), /versao/, "decifrar v1 de referência");
  void sk;
});

test("campos truncados e bytes extras: cada prefixo do cabeçalho e do envelope, byte a mais no envelope, no tam_env, no objeto", () => {
  const esq = K.ESQUEMA_X25519_MLKEM768;
  const par = K.parDaMestra(mestra, esq, 1);
  const ctx = { par, userId: USER, politica: pol(esq) };
  const o = escrever(esq, plano(20));
  const ini = Y.lerEstruturaV3(o).inicioBlocos;
  for (let n = 0; n < ini; n++) falha(() => Y.abrirObjetoV3(o.subarray(0, n), ctx), `prefixo de ${n} bytes abriu`);
  for (let n = 0; n < 54; n++) assert.ok(["cabecalho_curto", "magia", "versao"].includes((() => { try { Y.abrirObjetoV3(o.subarray(0, n), ctx); } catch (e) { return e.codigo; } })()), `prefixo ${n}`);
  for (let n = 54; n < ini; n++) codigo(() => Y.abrirObjetoV3(o.subarray(0, n), ctx), "corrompido", `envelope cortado em ${n}`);
  codigo(() => Y.abrirObjetoV3(o.subarray(0, ini), ctx), "bloco", "sem nenhum bloco");
  codigo(() => Y.abrirObjetoV3(o.subarray(0, ini + 15), ctx), "bloco", "bloco menor que a tag");
  // byte a mais DENTRO do envelope (com tam_env ajustado): a estrutura é estrita
  const env = Y.lerEstruturaV3(o).envelope;
  const mais = K.juntar(o.subarray(0, 52), H(hex4(env.length + 1)), env, H("00"), o.subarray(ini));
  codigo(() => Y.abrirObjetoV3(mais, ctx), "corrompido", "envelope com 1 byte a mais e tam_env ajustado");
  const menos = K.juntar(o.subarray(0, 52), H(hex4(env.length - 1)), env.subarray(0, env.length - 1), o.subarray(ini));
  codigo(() => Y.abrirObjetoV3(menos, ctx), "corrompido", "envelope com 1 byte a menos e tam_env ajustado");
  codigo(() => K.lerEnvelope(K.juntar(env, H("00")), 32), "corrompido", "lerEnvelope: 1 byte a mais");
  codigo(() => K.lerEnvelope(env.subarray(0, env.length - 1), 32), "corrompido", "lerEnvelope: 1 byte a menos");
  assert.equal(hex(K.lerEnvelope(env, 32).cab), hex(env.subarray(0, 12)), "controle: envelope exato lê");
  // byte a mais no fim do objeto, e blocos reordenados ou cortados na fronteira
  codigo(() => Y.abrirObjetoV3(K.juntar(o, H("00")), ctx), "bloco", "byte a mais no fim do objeto");
  const multi = escrever(esq, plano(150)); // 3 blocos de 64 (+16)
  const im = Y.lerEstruturaV3(multi).inicioBlocos;
  codigo(() => Y.abrirObjetoV3(multi.subarray(0, im + 80), ctx), "bloco", "cortado na fronteira do 1º bloco (final fingido)");
  codigo(() => Y.abrirObjetoV3(multi.subarray(0, im + 160), ctx), "bloco", "cortado na fronteira do 2º bloco");
  const b0 = multi.subarray(im, im + 80), b1 = multi.subarray(im + 80, im + 160), b2 = multi.subarray(im + 160);
  codigo(() => Y.abrirObjetoV3(K.juntar(multi.subarray(0, im), b1, b0, b2), ctx), "bloco", "blocos reordenados");
  codigo(() => Y.abrirObjetoV3(K.juntar(multi.subarray(0, im), b0, b0, b2), ctx), "bloco", "bloco repetido");
  codigo(() => Y.abrirObjetoV3(K.juntar(multi.subarray(0, im), b0, b2), ctx), "bloco", "bloco removido do meio");
});

test("YTPK v1: serialização estrita (truncada, byte a mais, versão, reservado, esquema) e 'só clássico' nunca é pública válida", () => {
  for (const esq of ESQ) {
    const par = K.parDaMestra(mestra, esq, 3);
    const b = par.publica.bruto;
    assert.equal(b.length, 12 + (esq === K.ESQUEMA_X25519_MLKEM768 ? 1184 : 1568) + 32);
    assert.equal(hex(b.subarray(0, 12)), hex(Buffer.from([0x59, 0x54, 0x50, 0x4b, 1, esq >> 8, esq & 255, 0, 0, 0, 0, 3])));
    const lida = K.lerPublica(b);
    assert.equal(lida.esquema, esq); assert.equal(lida.keyId, 3); assert.equal(hex(lida.bruto), hex(b));
    for (let n = 0; n < b.length; n += 37) falha(() => K.lerPublica(b.subarray(0, n)), `YTPK cortada em ${n}`);
    codigo(() => K.lerPublica(b.subarray(0, b.length - 1)), "corrompido", "1 byte a menos");
    codigo(() => K.lerPublica(K.juntar(b, H("00"))), "corrompido", "1 byte a mais");
    for (const v of [0, 2, 255]) { const x = b.slice(); x[4] = v; codigo(() => K.lerPublica(x), "versao", `versão ${v}`); }
    const r = b.slice(); r[7] = 1; codigo(() => K.lerPublica(r), "corrompido", "reservado");
    const c = b.slice(); c[5] = 0; c[6] = 0xf0; codigo(() => K.lerPublica(c), "rebaixamento", "pública 'só clássico'");
    const h = b.slice(); h[5] = 1; h[6] = 1; codigo(() => K.lerPublica(h), "esquema", "pública do esquema reservado");
    const m = b.slice(); m[0] = 0x59; m[3] = 0x45; codigo(() => K.lerPublica(m), "magia", "magia trocada");
  }
});

test("YTKE v1: parse estrito (lerEnvelope) e id de esquema de 16 bits: só 0001 e 0002 são lidos, os 65534 outros falham seguro", () => {
  const esq = K.ESQUEMA_X25519_MLKEM1024, par = K.parDaMestra(mestra, esq, 1);
  const env = K.selarEnvelope(par.publica, { uso: "ytem/v3/selo/arquivo", aad: H(""), claro: CHAVE, aleatorio: fixo(ALEA) });
  const lido = K.lerEnvelope(env, 32);
  assert.equal(lido.esquema, esq); assert.equal(lido.keyId, 1); assert.equal(lido.ct.length, 1600); assert.equal(lido.cifrado.length, 48);
  let aceitos = 0, rebaixados = 0;
  for (let id = 0; id <= 0xffff; id++) {
    const x = env.slice(); x[5] = id >> 8; x[6] = id & 255;
    try { K.lerEnvelope(x, 32); aceitos++; } catch (e) { assert.ok(e instanceof K.ErroPq); if (e.codigo === "rebaixamento") { rebaixados++; assert.equal(id, 0xf0); } else if (id === esq) assert.fail("esquema válido recusado"); else assert.ok(e.codigo === "esquema" || e.codigo === "corrompido", `id ${id}: ${e.codigo}`); }
  }
  assert.equal(rebaixados, 1, "só o 00F0 é rebaixamento");
  assert.equal(aceitos, 1, "só o esquema verdadeiro passa a estrutura (o 0001 falha por tamanho)");
});

test("YTEC v3 não mexe nos formatos atuais: magias e leitores v2 do app e HPKE continuam funcionando", async () => {
  const { pk, sk } = await S.parDeSelo(mestra, 1);
  const cab = await S.montarCabecalhoV2({ pkSelo: pk, keyId: 1, chaveArquivo: CHAVE, nonceBase: NONCE, log2: 6, skE: new Uint8Array(32).fill(5) });
  const obj = await S.cifrarObjetoV2(plano(70), cab, CHAVE);
  assert.equal(hex(await S.decifrarObjetoV2(obj, sk)), hex(plano(70)), "v2 intacto");
  assert.equal(obj[4], 2);
  const p = K.parDaMestra(mestra, K.ESQUEMA_X25519_MLKEM1024, 1);
  codigo(() => Y.abrirObjetoV3(obj, { par: p, userId: USER, politica: pol(K.ESQUEMA_X25519_MLKEM1024) }), "versao", "leitor v3 recusa v2");
  await assert.rejects(() => S.decifrarObjetoV2(escrever(K.ESQUEMA_X25519_MLKEM1024, plano(5)), sk), (e) => e.codigo === "versao", "leitor v2 recusa v3");
  assert.equal(Y.VERSAO_YTEC_V3, 3);
  assert.equal(Y.TAM_NUCLEO, 52);
});

test("vetores fixos (vectors/cripto-pq-vetores.json): ida e volta com valores fixos, referência independente e negativos", () => {
  const V = JSON.parse(readFileSync(new URL("../vectors/cripto-pq-vetores.json", import.meta.url), "utf8"));
  assert.ok(V.casos.length >= 4);
  for (const c of V.casos) {
    const esq = c.esquema;
    const par = K.parDaMestra(H(c.mestra), esq, c.keyId);
    assert.equal(hex(par.publica.bruto), c.ytpk, `${c.nome}: YTPK`);
    assert.equal(createHash("sha256").update(par.publica.bruto).digest("hex"), c.ytpkSha256);
    const env = K.selarEnvelope(par.publica, { uso: "ytem/v3/selo/arquivo", aad: H(c.aadEnvelope), claro: H(c.chaveArquivo), aleatorio: fixo(H(c.aleatorio)) });
    assert.equal(hex(env), c.ytkeArquivo, `${c.nome}: YTKE`);
    assert.equal(hex(rEnvelope(par, esq, "ytem/v3/selo/arquivo", Buffer.from(c.aadEnvelope, "hex"), Buffer.from(c.chaveArquivo, "hex"), H(c.aleatorio))), c.ytkeArquivo, `${c.nome}: YTKE na referência`);
    const o = Y.escreverObjetoV3(H(c.plano), { pub: par.publica, userId: c.userId, chaveArquivo: H(c.chaveArquivo), nonceBase: H(c.nonceBase), log2: c.log2, aleatorio: fixo(H(c.aleatorio)) });
    assert.equal(hex(o), c.objeto, `${c.nome}: objeto YTEC v3`);
    assert.equal(hex(rObjetoV3(par, esq, H(c.plano), { chave: H(c.chaveArquivo), log2: c.log2, alea: H(c.aleatorio), nonce: H(c.nonceBase), user: c.userId })), c.objeto, `${c.nome}: objeto na referência`);
    assert.equal(createHash("sha256").update(o).digest("hex"), c.objetoSha256);
    assert.equal(hex(Y.abrirObjetoV3(H(c.objeto), { par, userId: c.userId, politica: pol(esq) })), c.plano, `${c.nome}: volta`);
    for (const n of c.negativos) {
      const x = H(c.objeto); const nx = n.pos === "fim+1" ? K.juntar(x, H("00")) : (x[n.pos] ^= n.xor, x);
      codigo(() => Y.abrirObjetoV3(nx, { par, userId: c.userId, politica: pol(esq) }), n.codigo, `${c.nome}: negativo ${n.nome}`);
    }
  }
});
