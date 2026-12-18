// MiniPasskey - QR dialog + self-contained ISO/IEC 18004 QR encoder (ECC M, V1-V10).
// Validates FIDO:/ URI strictly, renders onto <canvas> (no SVG, no innerHTML).
'use strict';

const STATUS = {
  starting: 'Preparing QR code…',
  waiting: 'Scan this QR code with your phone camera…',
  connecting: 'Phone detected nearby. Connecting…',
  connected: 'Connected. Confirm on your phone.',
  restarting: 'Connection interrupted. Showing a new code…',
  'card-waiting': 'Touch the card and enter your PIN.',
  'card-reading': 'Talking to the card…',
};

// ================================================== ISO/IEC 18004 QR (ECC M)
// Table: [version, dataCW, ecPerBlk, g1Blks, g1Data, g2Blks, g2Data, alignCenters]
const QR_SPEC = [
  [1,  16, 10, 1, 16, 0,  0, []],
  [2,  28, 16, 1, 28, 0,  0, [6, 18]],
  [3,  44, 26, 1, 44, 0,  0, [6, 22]],
  [4,  64, 18, 2, 32, 0,  0, [6, 26]],
  [5,  86, 24, 2, 43, 0,  0, [6, 30]],
  [6, 108, 16, 4, 27, 0,  0, [6, 34]],
  [7, 124, 18, 4, 31, 0,  0, [6, 22, 38]],
  [8, 154, 22, 2, 38, 2, 39, [6, 24, 42]],
  [9, 182, 22, 3, 36, 2, 37, [6, 26, 46]],
  [10, 216, 26, 4, 43, 1, 44, [6, 28, 50]],
];
const ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) {
  GF_EXP[i] = GF_EXP[i + 255] = x;
  GF_LOG[x] = i;
  x = (x << 1) ^ (x & 0x80 ? 0x11d : 0);
}
const gfMul = (a, b) => (a && b ? GF_EXP[GF_LOG[a] + GF_LOG[b]] : 0);

function rsEncode(data, ecLen) {
  let gen = [1];
  for (let i = 0; i < ecLen; i++) {
    const next = new Array(gen.length + 1).fill(0);
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= gfMul(gen[j], GF_EXP[i]);
    }
    gen = next;
  }
  const rem = new Uint8Array(ecLen);
  for (const byte of data) {
    const factor = byte ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecLen - 1] = 0;
    for (let j = 0; j < ecLen; j++) rem[j] ^= gfMul(gen[j + 1], factor);
  }
  return rem;
}

function encodeFidoBits(uri, ver) {
  // Split "FIDO:/" (alphanumeric) + trailing digits (numeric) for minimal QR size.
  const m = /^(FIDO:\/)(\d+)$/.exec(uri);
  if (!m) throw new Error('invalid FIDO URI');
  const bits = [];
  const push = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  const alnCntBits = ver < 10 ? 9 : 11;
  const numCntBits = ver < 10 ? 10 : 12;

  // Segment 1: Alphanumeric "FIDO:/"
  push(0b0010, 4);
  push(m[1].length, alnCntBits);
  for (let i = 0; i < m[1].length; i += 2) {
    const a = ALNUM.indexOf(m[1][i]);
    if (i + 1 < m[1].length) push(a * 45 + ALNUM.indexOf(m[1][i + 1]), 11);
    else push(a, 6);
  }
  // Segment 2: Numeric digits
  const digits = m[2];
  push(0b0001, 4);
  push(digits.length, numCntBits);
  for (let i = 0; i < digits.length; i += 3) {
    const chunk = digits.slice(i, i + 3);
    push(parseInt(chunk, 10), chunk.length === 3 ? 10 : chunk.length === 2 ? 7 : 4);
  }
  return bits;
}

function buildQrMatrix(uri) {
  let spec = null, bits = null;
  for (const s of QR_SPEC) {
    const b = encodeFidoBits(uri, s[0]);
    if (b.length <= s[1] * 8) { spec = s; bits = b; break; }
  }
  if (!spec) throw new Error('FIDO URI exceeds QR capacity');
  const [ver, totalData, ecLen, g1B, g1D, g2B, g2D, aligns] = spec;

  // Pad data bit stream to totalData codewords
  const capBits = totalData * 8;
  for (let i = 0; i < 4 && bits.length < capBits; i++) bits.push(0);
  while (bits.length & 7) bits.push(0);
  const dataCW = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    dataCW.push(v);
  }
  for (let i = 0; dataCW.length < totalData; i++) dataCW.push(i & 1 ? 0x11 : 0xec);

  // Split blocks, compute RS EC, interleave
  const blocks = [], ecs = [];
  let off = 0;
  for (let i = 0; i < g1B; i++) { blocks.push(dataCW.slice(off, off + g1D)); off += g1D; }
  for (let i = 0; i < g2B; i++) { blocks.push(dataCW.slice(off, off + g2D)); off += g2D; }
  for (const blk of blocks) ecs.push(rsEncode(blk, ecLen));

  const stream = [];
  const maxD = Math.max(g1D, g2D);
  for (let i = 0; i < maxD; i++) for (const b of blocks) if (i < b.length) stream.push(b[i]);
  for (let i = 0; i < ecLen; i++) for (const e of ecs) stream.push(e[i]);

  // Build function-pattern skeleton
  const size = ver * 4 + 17;
  const grid = Array.from({ length: size }, () => new Uint8Array(size));
  const func = Array.from({ length: size }, () => new Uint8Array(size));
  const setF = (r, c, v) => { if (r >= 0 && c >= 0 && r < size && c < size) { grid[r][c] = v ? 1 : 0; func[r][c] = 1; } };

  for (const [fr, fc] of [[0, 0], [0, size - 7], [size - 7, 0]]) {
    for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) {
      const dark = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 &&
        (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
      setF(fr + dr, fc + dc, dark);
    }
  }
  for (let i = 8; i < size - 8; i++) { setF(6, i, (i & 1) === 0); setF(i, 6, (i & 1) === 0); }
  setF(size - 8, 8, 1); // dark module
  for (const ar of aligns) for (const ac of aligns) {
    if (func[ar][ac]) continue;
    for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) {
      setF(ar + dr, ac + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
    }
  }
  // Reserve format info & version info (V >= 7)
  for (let i = 0; i <= 8; i++) {
    if (!func[8][i]) setF(8, i, 0);
    if (!func[i][8]) setF(i, 8, 0);
  }
  for (let i = 0; i < 8; i++) setF(8, size - 1 - i, 0);
  for (let i = 0; i < 7; i++) setF(size - 1 - i, 8, 0);
  if (ver >= 7) {
    let rem = ver;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const vbits = (ver << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const b = (vbits >>> i) & 1;
      setF(Math.floor(i / 3), size - 11 + (i % 3), b);
      setF(size - 11 + (i % 3), Math.floor(i / 3), b);
    }
  }

  // Place data bits in upward/downward 2-column zigzag
  let bitIdx = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (!func[r][c]) {
          const byte = stream[bitIdx >>> 3] || 0;
          grid[r][c] = (byte >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
      }
    }
  }

  // Evaluate masks 0..7 and pick lowest penalty
  const maskFn = [
    (r, c) => (r + c) % 2 === 0,
    (r, c) => r % 2 === 0,
    (r, c) => c % 3 === 0,
    (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
    (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
    (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
    (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
  ];
  let best = null, bestScore = Infinity;
  for (let m = 0; m < 8; m++) {
    const g = grid.map((row, r) => row.map((v, c) => (!func[r][c] && maskFn[m](r, c) ? v ^ 1 : v)));
    // Write ECC-M (00) + mask format bits
    let rem = m;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const fmt = ((m << 10) | rem) ^ 0x5412;
    for (let i = 0; i <= 5; i++) g[8][i] = (fmt >>> (14 - i)) & 1;
    g[8][7] = (fmt >>> 8) & 1;
    g[8][8] = (fmt >>> 7) & 1;
    g[7][8] = (fmt >>> 6) & 1;
    for (let i = 0; i <= 5; i++) g[5 - i][8] = (fmt >>> (5 - i)) & 1;
    for (let i = 0; i < 8; i++) g[8][size - 1 - i] = (fmt >>> i) & 1;
    for (let i = 0; i < 7; i++) g[size - 1 - i][8] = (fmt >>> (14 - i)) & 1;

    // Penalty: runs + 2x2 blocks + dark balance
    let score = 0, dark = 0;
    for (let r = 0; r < size; r++) {
      let runR = 1, runC = 1;
      for (let c = 0; c < size; c++) {
        dark += g[r][c];
        if (c > 0) {
          if (g[r][c] === g[r][c - 1]) runR++;
          else { if (runR >= 5) score += runR - 2; runR = 1; }
          if (g[c][r] === g[c - 1][r]) runC++;
          else { if (runC >= 5) score += runC - 2; runC = 1; }
        }
        if (r + 1 < size && c + 1 < size && g[r][c] === g[r][c + 1] && g[r][c] === g[r + 1][c] && g[r][c] === g[r + 1][c + 1]) {
          score += 3;
        }
      }
      if (runR >= 5) score += runR - 2;
      if (runC >= 5) score += runC - 2;
    }
    score += Math.floor(Math.abs(dark * 100 / (size * size) - 50) / 5) * 10;
    if (score < bestScore) { bestScore = score; best = g; }
  }
  return best;
}

function drawQr(canvas, uri) {
  const mat = buildQrMatrix(uri);
  const quiet = 4, total = mat.length + quiet * 2;
  const scale = Math.max(4, Math.floor(260 / total));
  canvas.width = canvas.height = total * scale;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#000000';
  for (let r = 0; r < mat.length; r++) {
    for (let c = 0; c < mat.length; c++) {
      if (mat[r][c]) ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
    }
  }
}

// ================================================== Dialog controller

if (typeof browser !== 'undefined' && typeof document !== 'undefined') {
  const $ = (id) => document.getElementById(id);
  let lastFido = null;
  const port = browser.runtime.connect({ name: 'minipasskey-dlg' });

  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'close') { window.close(); return; }
    if (msg.type !== 'update') return;

    const creating = msg.cmd === 'create';
    $('heading').textContent = creating ? 'Create a passkey' : 'Use a passkey';
    document.title = `${creating ? 'Create passkey' : 'Sign in'} · ${msg.rpId || ''}`;
    $('rp').textContent = msg.rpId || '';
    $('origin').textContent = msg.origin || '';
    const warn = $('frame-warn');
    if (msg.topOrigin) {
      warn.textContent = `Cross-origin iframe embedded in ${msg.topOrigin}`;
      warn.hidden = false;
    } else {
      warn.hidden = true;
    }

    if (typeof msg.fido === 'string' && msg.fido !== lastFido && /^FIDO:\/\d{40,400}$/.test(msg.fido)) {
      lastFido = msg.fido;
      drawQr($('qr'), msg.fido);
    }
    $('status').textContent = msg.detail || STATUS[msg.state] || msg.state || '';

    const onCard = typeof msg.state === 'string' && msg.state.indexOf('card-') === 0;
    document.querySelector('.qr-box').hidden = onCard;
    const cardBox = $('card-box');
    const card = msg.card && msg.card.available ? msg.card : null;
    cardBox.hidden = !card || onCard;
    $('card-reader').textContent = card ? String(card.reader || 'connected reader') : '';
    $('use-card').disabled = !card;
  });

  port.onDisconnect.addListener(() => window.close());
  $('cancel').addEventListener('click', () => port.postMessage({ type: 'cancel' }));
  $('use-key').addEventListener('click', () => port.postMessage({ type: 'useSecurityKey' }));
  $('use-card').addEventListener('click', () => port.postMessage({ type: 'useCard' }));
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') port.postMessage({ type: 'cancel' }); });
}
