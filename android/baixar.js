// O APK fica no site em pedaços criptografados (AES-GCM). A senha nunca sai do
// aparelho: ela só serve para gerar a chave que abre os pedaços aqui.
const $ = (id) => document.getElementById(id);
const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
const texto = (s) => new TextEncoder().encode(s);

function avisar(msg, erro) {
  $('aviso').textContent = msg;
  $('aviso').className = erro ? 'erro' : '';
}

// Maiúscula, acento, espaço e hífen não importam.
const limpar = (s) => s.normalize('NFD').toLowerCase().replace(/[^a-z0-9]/g, '');

async function chave(senha, info) {
  const base = await crypto.subtle.importKey('raw', texto(limpar(senha)), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: bytes(info.sal), iterations: info.voltas },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}

const abrir = (k, iv, rotulo, dados) => crypto.subtle.decrypt(
  { name: 'AES-GCM', iv: bytes(iv), additionalData: texto(rotulo) }, k, dados);

async function buscar(url, aoReceber) {
  const r = await fetch(url);
  if (!r.ok) throw new Error('http ' + r.status);
  if (!r.body) return r.arrayBuffer();
  const pedacos = [];
  const leitor = r.body.getReader();
  for (;;) {
    const { done, value } = await leitor.read();
    if (done) break;
    pedacos.push(value);
    aoReceber(value.length);
  }
  return new Blob(pedacos).arrayBuffer();
}

$('form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!window.crypto || !crypto.subtle) {
    avisar('Este navegador não consegue abrir o arquivo. Use o Chrome.', true);
    return;
  }
  $('botao').disabled = true;
  try {
    avisar('Conferindo a senha…');
    const r = await fetch('arquivo/info.json', { cache: 'no-store' });
    if (!r.ok) throw new Error('http ' + r.status);
    const info = await r.json();
    const k = await chave($('senha').value, info);
    try {
      await abrir(k, info.prova.iv, info.build + ':prova', bytes(info.prova.dados));
    } catch (_) {
      avisar('Senha errada. Confira e tente de novo.', true);
      return;
    }
    $('barra').hidden = false;
    let recebido = 0;
    const partes = [];
    for (let i = 0; i < info.partes.length; i++) {
      const p = info.partes[i];
      const fechado = await buscar('arquivo/' + p.nome, (n) => {
        recebido += n;
        $('barra').value = recebido / info.tamanho;
        avisar('Baixando… ' + Math.min(100, Math.floor(100 * recebido / info.tamanho)) + '%');
      });
      partes.push(new Blob([await abrir(k, p.iv, info.build + ':' + i, fechado)]));
    }
    const apk = new Blob(partes, { type: 'application/vnd.android.package-archive' });
    if (apk.size !== info.tamanho) throw new Error('tamanho');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(apk);
    a.download = 'Cifrei.apk';
    document.body.appendChild(a);
    a.click();
    a.remove();
    avisar('Pronto! Abra o Cifrei.apk nos downloads do celular.');
  } catch (_) {
    avisar('O download falhou. Confira a internet e tente de novo. Se continuar, abra esta página no Chrome.', true);
  } finally {
    $('botao').disabled = false;
  }
});

fetch('arquivo/info.json', { cache: 'no-store' })
  .then((r) => r.json())
  .then((i) => { $('versao').textContent = 'Versão ' + i.versao + ', para Android 7 ou mais novo.'; })
  .catch(() => {});
