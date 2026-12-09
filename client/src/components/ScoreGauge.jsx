const RADIUS = 64;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

function colorFor(score) {
  if (score >= 80) return '#2fd39b';
  if (score >= 65) return '#f2b545';
  if (score >= 50) return '#ff9a4d';
  return '#ff5c6c';
}

export default function ScoreGauge({ score, grade }) {
  const offset = CIRCUMFERENCE - (Math.min(100, Math.max(0, score)) / 100) * CIRCUMFERENCE;

  return (
    <div className="gauge">
      <svg width="160" height="160" viewBox="0 0 160 160">
        <circle cx="80" cy="80" r={RADIUS} className="gauge-track" strokeWidth="12" fill="none" />
        <circle
          cx="80"
          cy="80"
          r={RADIUS}
          stroke={colorFor(score)}
          strokeWidth="12"
          fill="none"
          strokeLinecap="round"
          strokeDasharray={CIRCUMFERENCE}
          strokeDashoffset={offset}
          transform="rotate(-90 80 80)"
        />
      </svg>
      <div className="gauge-label">
        <span className="gauge-score">{score}</span>
        <span className="gauge-grade">grade {grade}</span>
      </div>
    </div>
  );
}
