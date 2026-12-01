// Seção `selo` de vectors/cripto-vetores.json (YTEC versão 2). Entradas FIXAS; saídas da referência (reference/referencia.mjs, só node:crypto).
// Swift, Kotlin e o módulo TS (src/selo.ts) têm de reproduzir CADA campo. Chamado por gerar-vetores.mjs.
const hex = (b) => Buffer.from(b).toString("hex");

export function gerarSelo({ R, mestra, seq, padrao }) {
  const userId = "11111111-2222-4333-8444-555555555555";
  const chaveArquivo = seq(32, 0x40);
  const nonceBase = seq(8, 0xd0);
  const skE = seq(32, 0x80); // efêmera FIXA (só nos vetores)
  const skE2 = seq(32, 0x90);
  const pares = Object.fromEntries([1, 2].map((k) => {
    const { sk, pk } = R.parDeSelo(mestra, k);
    return [k, { sk: hex(sk), pk: hex(pk), compromisso: hex(R.compromisso(mestra, userId, k, pk)) }];
  }));
  const par1 = R.parDeSelo(mestra, 1);
  const cab = (log2, tipo = 0) => R.montarCabecalhoV2({ pkSelo: par1.pk, keyId: 1, chaveArquivo, nonceBase, tipo, log2, skE });
  const caso = (nome, plano, log2) => {
    const c = cab(log2);
    const obj = R.cifrarV2(plano, { cabecalho: c, chaveArquivo });
    return { nome, log2, tamanhoPlano: plano.length, planoHex: plano.length <= 300 ? hex(plano) : undefined, cabecalhoHex: hex(c), tamanhoObjeto: obj.length, sha256Objeto: R.sha256Hex(obj), ...(obj.length <= 700 ? { objetoHex: hex(obj) } : {}) };
  };
  const sel = R.hpkeSelar(par1.pk, Buffer.from("ytem/v2/selo/arquivo"), Buffer.from("aad de teste"), chaveArquivo, skE);
  const meta = JSON.stringify({ v: 1, nome: "IMG_0002.HEIC", data: "2026-11-27T09:00:00.000Z", tipo: "foto", mime: "image/heic", largura: null, altura: null, duracaoMs: null, tamanhoOriginal: 2048, origem: "arquivos", caminhoRelativo: "Fotos/2026", sha256Original: "ab".repeat(32) });
  const blob = R.selarMetaV2(meta, { pkSelo: par1.pk, keyId: 1, skE: skE2 });
  const dedupSha = Buffer.from("ab".repeat(32), "hex");
  const cabBase = cab(6);
  // negativos: cada um precisa FALHAR ao abrir com a chave certa (ou com a errada, onde dito)
  const obj64 = R.cifrarV2(padrao(130), { cabecalho: cabBase, chaveArquivo });
  const outraMestra = seq(32, 0x55);
  const flip = (b, i) => { const c = Buffer.from(b); c[i] ^= 1; return c; };
  const negativos = [
    { nome: "enc_com_um_bit_trocado", objetoHex: hex(flip(obj64, 20)), mestraHex: hex(mestra) },
    { nome: "tag_da_chave_selada_adulterada", objetoHex: hex(flip(obj64, 99)), mestraHex: hex(mestra) },
    { nome: "key_id_do_cabecalho_alterado", objetoHex: hex(flip(obj64, 11)), mestraHex: hex(mestra) },
    { nome: "mestra_errada", objetoHex: hex(obj64), mestraHex: hex(outraMestra) },
    { nome: "cabecalho_de_outro_objeto", objetoHex: hex(Buffer.concat([R.montarCabecalhoV2({ pkSelo: par1.pk, keyId: 1, chaveArquivo: seq(32, 0x60), nonceBase: seq(8, 0xe0), log2: 6, skE: skE2 }), obj64.subarray(100)])), mestraHex: hex(mestra) },
    { nome: "bloco_final_cortado", objetoHex: hex(obj64.subarray(0, obj64.length - 82)), mestraHex: hex(mestra) },
    { nome: "publica_de_terceiro", objetoHex: hex(R.cifrarV2(padrao(10), { cabecalho: R.montarCabecalhoV2({ pkSelo: R.parDeSelo(outraMestra, 1).pk, keyId: 1, chaveArquivo, nonceBase, log2: 6, skE }), chaveArquivo })), mestraHex: hex(mestra) },
  ];
  return {
    descricao: "YTEC versão 2: par de selo derivado da mestra, compromisso, selagem HPKE com efêmera fixa, objetos inteiros, meta selada e negativos. Gerado por reference/gerar-vetores-selo.mjs.",
    entradas: { userId, chaveArquivoHex: hex(chaveArquivo), nonceBaseHex: hex(nonceBase), skEHex: hex(skE), skE2Hex: hex(skE2) },
    pares,
    selagem: { pkHex: hex(par1.pk), infoUtf8: "ytem/v2/selo/arquivo", aadUtf8: "aad de teste", claroHex: hex(chaveArquivo), skEHex: hex(skE), encHex: hex(sel.enc), cifradoHex: hex(sel.cifrado) },
    objetos: [
      caso("v2_vazio", Buffer.alloc(0), 6),
      caso("v2_um_byte", Buffer.from([0x7a]), 6),
      caso("v2_64_exatos", padrao(64), 6),
      caso("v2_65", padrao(65), 6),
      caso("v2_tres_blocos", padrao(64 * 2 + 10), 6),
    ],
    meta: { json: meta, keyId: 1, skE2Hex: hex(skE2), blobHex: hex(blob), blobBase64: blob.toString("base64") },
    hashSha: { sha256OriginalHex: hex(dedupSha), hashShaContaHex: hex(R.hashShaConta(dedupSha, mestra, 1)) },
    negativos,
  };
}
