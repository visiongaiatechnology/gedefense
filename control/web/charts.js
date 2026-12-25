'use strict';

const history = { rx: [], tx: [], max: 90 };

export function appendTraffic(rx, tx) {
  history.rx.push(Number.isFinite(rx) ? Math.max(0, rx) : 0);
  history.tx.push(Number.isFinite(tx) ? Math.max(0, tx) : 0);
  if (history.rx.length > history.max) history.rx.shift();
  if (history.tx.length > history.max) history.tx.shift();
}

function line(ctx, values, width, height, maximum, color) {
  if (values.length < 2) return;
  ctx.beginPath();
  values.forEach((value, index) => {
    const x = (index / (history.max - 1)) * width;
    const y = height - (value / maximum) * (height - 24) - 12;
    if (index === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.strokeStyle = color;
  ctx.lineWidth = 2;
  ctx.shadowColor = color;
  ctx.shadowBlur = 10;
  ctx.stroke();
  ctx.shadowBlur = 0;
}

function hexToRgba(hex, alpha) {
  const m = /^#?([0-9a-f]{6})$/i.exec((hex || '').trim());
  if (!m) return `rgba(167, 139, 250, ${alpha})`;
  const n = parseInt(m[1], 16);
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}

export function drawTraffic(canvas) {
  if (!(canvas instanceof HTMLCanvasElement)) return;
  const ratio = Math.max(1, globalThis.devicePixelRatio || 1);
  const rect = canvas.getBoundingClientRect();
  const width = Math.max(320, Math.floor(rect.width));
  const height = Math.max(220, Math.floor(rect.height));
  if (canvas.width !== width * ratio || canvas.height !== height * ratio) {
    canvas.width = width * ratio;
    canvas.height = height * ratio;
  }
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const cs = getComputedStyle(document.documentElement);
  const accent1 = cs.getPropertyValue('--v7-accent').trim() || '#a78bfa';
  const accent2 = cs.getPropertyValue('--v7-accent-2').trim() || '#dfc498';
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);
  ctx.strokeStyle = 'rgba(255, 255, 255, .055)';
  ctx.lineWidth = 1;
  for (let y = 12; y < height; y += Math.max(34, height / 6)) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }
  const maximum = Math.max(1, ...history.rx, ...history.tx);
  const fill = ctx.createLinearGradient(0, 0, 0, height);
  fill.addColorStop(0, hexToRgba(accent1, 0.16));
  fill.addColorStop(1, hexToRgba(accent1, 0));
  if (history.rx.length > 1) {
    ctx.beginPath();
    history.rx.forEach((value, index) => {
      const x = (index / (history.max - 1)) * width;
      const y = height - (value / maximum) * (height - 24) - 12;
      if (index === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.lineTo(((history.rx.length - 1) / (history.max - 1)) * width, height);
    ctx.lineTo(0, height);
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.fill();
  }
  line(ctx, history.rx, width, height, maximum, accent1);
  line(ctx, history.tx, width, height, maximum, accent2);
}
