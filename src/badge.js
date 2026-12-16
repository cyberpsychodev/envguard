/**
 * Dynamic Cyberpsychosis Security Score SVG Badge Generator (`envguard badge`).
 */

/**
 * Render a crisp shields-style SVG badge for a 0-100 envguard security score.
 * @param {number} score
 * @param {{ label?: string, leaks?: number }} [options]
 * @returns {string}
 */
export function generateScoreBadge(score, options = {}) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const label = options.label || 'envguard score';
  const valueText = `${clamped}/100`;
  const accent = clamped >= 85 ? '#05ffa1' : clamped >= 60 ? '#facc15' : '#ff2a6d';
  const accentText = clamped >= 60 ? '#03050a' : '#ffffff';

  const leftWidth = Math.max(96, label.length * 7.2 + 18);
  const rightWidth = Math.max(66, valueText.length * 7.8 + 18);
  const totalWidth = Math.round(leftWidth + rightWidth);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="24" role="img" aria-label="${label}: ${valueText}">
  <title>${label}: ${valueText}</title>
  <rect width="${totalWidth}" height="24" rx="5" fill="#070b14"/>
  <rect x="${Math.round(leftWidth)}" width="${Math.round(rightWidth)}" height="24" rx="5" fill="${accent}"/>
  <rect x="${Math.round(leftWidth)}" width="5" height="24" fill="${accent}"/>
  <rect x="0.5" y="0.5" width="${totalWidth - 1}" height="23" rx="4.5" fill="none" stroke="#ffffff" stroke-opacity="0.14"/>
  <g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11" font-weight="700" text-anchor="middle">
    <text x="${Math.round(leftWidth / 2)}" y="16" fill="#e2e8f0">${label}</text>
    <text x="${Math.round(leftWidth + rightWidth / 2)}" y="16" fill="${accentText}">${valueText}</text>
  </g>
</svg>
`;
}
